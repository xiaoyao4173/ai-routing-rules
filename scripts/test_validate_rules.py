#!/usr/bin/env python3
"""Unit tests covering positive and negative cases for validate_rules.py."""

from __future__ import annotations

import shutil
import tempfile
import unittest
from pathlib import Path

from validate_rules import validate_repo


TEMPLATE_ROOT = Path(__file__).resolve().parent.parent


class ValidateRulesTestCase(unittest.TestCase):
    def _make_temp_repo(
        self,
        fast_yaml: str = "payload:\n  - '+.youtube.com'\n  - '+.googlevideo.com'\n",
        strict_yaml: str = "payload:\n  - '+.claude.ai'\n  - '+.openai.com'\n  - '+.google.com'\n  - '+.copilot.github.com'\n",
        allowlist_yaml: str = "allowed_airport_fast_subdomains: []\n",
        extra_files: dict[str, bytes | str] | None = None,
    ) -> Path:
        tmp = Path(tempfile.mkdtemp(prefix="rules_val_test_"))
        self.addCleanup(shutil.rmtree, tmp, True)
        (tmp / "airport-fast.yaml").write_bytes(fast_yaml.encode("utf-8"))
        (tmp / "isp-strict.yaml").write_bytes(strict_yaml.encode("utf-8"))
        (tmp / "ci-allowlist.yaml").write_bytes(allowlist_yaml.encode("utf-8"))
        if extra_files:
            for rel, content in extra_files.items():
                target = tmp / rel
                target.parent.mkdir(parents=True, exist_ok=True)
                if isinstance(content, bytes):
                    target.write_bytes(content)
                else:
                    target.write_bytes(content.encode("utf-8"))
        return tmp

    def _codes(self, repo: Path) -> set[str]:
        return {v.code for v in validate_repo(repo)}

    # --- Positive cases ---

    def test_template_repo_passes_cleanly(self) -> None:
        violations = validate_repo(TEMPLATE_ROOT)
        self.assertEqual(
            violations,
            [],
            msg="Expected template repo to pass with zero violations:\n"
            + "\n".join(v.format() for v in violations),
        )

    def test_valid_behavior_domain_variants(self) -> None:
        repo = self._make_temp_repo(
            fast_yaml=(
                "payload:\n"
                "  - '+.youtube.com'\n"
                "  - '.example-cdn.net'\n"
                "  - '*.media-host.org'\n"
                "  - 'exact.download.net'\n"
            ),
            strict_yaml=(
                "payload:\n"
                "  - '+.google'\n"
                "  - '+.google.com'\n"
                "  - '+.claude.ai'\n"
            ),
        )
        self.assertEqual(validate_repo(repo), [])

    def test_case_d_non_blacklisted_subdomain_allowed_when_in_allowlist(self) -> None:
        repo = self._make_temp_repo(
            fast_yaml="payload:\n  - '+.dl.example-media.org'\n",
            strict_yaml="payload:\n  - '+.example-media.org'\n",
            allowlist_yaml="allowed_airport_fast_subdomains:\n  - '+.dl.example-media.org'\n",
        )
        self.assertEqual(validate_repo(repo), [])

    # --- Negative cases: Encoding & YAML structure ---

    def test_rejects_utf8_bom(self) -> None:
        repo = self._make_temp_repo()
        raw = b"\xef\xbb\xbfpayload:\n  - '+.youtube.com'\n"
        (repo / "airport-fast.yaml").write_bytes(raw)
        self.assertIn("ERR_UTF8_BOM", self._codes(repo))

    def test_rejects_duplicate_yaml_keys(self) -> None:
        repo = self._make_temp_repo(
            fast_yaml=(
                "payload:\n"
                "  - '+.youtube.com'\n"
                "payload:\n"
                "  - '+.netflix.com'\n"
            )
        )
        self.assertIn("ERR_YAML_DUPLICATE_KEY", self._codes(repo))

    def test_rejects_yaml_anchor_and_recursive_alias(self) -> None:
        repo = self._make_temp_repo(
            fast_yaml="payload: &loop\n  - '+.youtube.com'\n  - *loop\n"
        )
        self.assertIn("ERR_YAML_ALIAS", self._codes(repo))

    def test_rejects_extra_top_level_key(self) -> None:
        repo = self._make_temp_repo(
            fast_yaml="payload:\n  - '+.youtube.com'\nrules:\n  - 'MATCH,DIRECT'\n"
        )
        self.assertIn("ERR_TOP_LEVEL_KEY", self._codes(repo))

    def test_rejects_empty_payload_and_non_string_items(self) -> None:
        repo_empty = self._make_temp_repo(fast_yaml="payload: []\n")
        self.assertIn("ERR_INVALID_PAYLOAD", self._codes(repo_empty))

        repo_non_str = self._make_temp_repo(fast_yaml="payload:\n  - true\n  - 12345\n")
        self.assertIn("ERR_NON_STRING_ITEM", self._codes(repo_non_str))

    # --- Negative cases: behavior: domain syntax & intra-file checks ---

    def test_rejects_classic_rule_prefixes(self) -> None:
        for bad in (
            "DOMAIN-SUFFIX,youtube.com",
            "DOMAIN,claude.ai",
            "DOMAIN-KEYWORD,openai",
            "GEOSITE,cn",
        ):
            with self.subTest(bad=bad):
                repo = self._make_temp_repo(fast_yaml=f"payload:\n  - '{bad}'\n")
                self.assertIn("ERR_CLASSIC_RULE_PREFIX", self._codes(repo))

    def test_rejects_urls_ports_paths_and_whitespace(self) -> None:
        cases = [
            ("https://youtube.com", "ERR_DOMAIN_URL"),
            ("youtube.com/watch", "ERR_DOMAIN_URL"),
            ("youtube.com:443", "ERR_DOMAIN_PORT"),
            ("+.youtube.com ", "ERR_DOMAIN_WHITESPACE"),
            ("+.you tube.com", "ERR_DOMAIN_WHITESPACE"),
        ]
        for bad, expected_code in cases:
            with self.subTest(bad=bad):
                repo = self._make_temp_repo(fast_yaml=f"payload:\n  - '{bad}'\n")
                self.assertIn(expected_code, self._codes(repo))

    def test_rejects_intra_file_duplicate_and_redundant_entries(self) -> None:
        repo_dup = self._make_temp_repo(
            fast_yaml="payload:\n  - '+.youtube.com'\n  - '+.YouTube.com'\n"
        )
        self.assertIn("ERR_INTRA_DUPLICATE", self._codes(repo_dup))

        repo_red = self._make_temp_repo(
            fast_yaml="payload:\n  - '+.youtube.com'\n  - '+.music.youtube.com'\n"
        )
        self.assertIn("ERR_INTRA_REDUNDANT", self._codes(repo_red))

    # --- Negative cases: cross-set conflicts & hard-locked high-risk domains ---

    def test_rejects_case_a_exact_cross_set_duplicate(self) -> None:
        repo = self._make_temp_repo(
            fast_yaml="payload:\n  - '+.claude.ai'\n",
            strict_yaml="payload:\n  - '+.claude.ai'\n",
        )
        self.assertIn("ERR_CROSS_DUPLICATE", self._codes(repo))

    def test_rejects_case_b_broad_fast_swallows_strict(self) -> None:
        repo = self._make_temp_repo(
            fast_yaml="payload:\n  - '+.google.com'\n",
            strict_yaml="payload:\n  - '+.ai.google.com'\n",
        )
        self.assertIn("ERR_CROSS_SHADOWING", self._codes(repo))

    def test_rejects_case_c_broad_fast_shadows_narrow_strict(self) -> None:
        repo = self._make_temp_repo(
            fast_yaml="payload:\n  - '+.github.com'\n",
            strict_yaml="payload:\n  - '+.copilot.github.com'\n",
        )
        self.assertIn("ERR_CROSS_SHADOWING", self._codes(repo))

    def test_rejects_case_d_without_allowlist(self) -> None:
        repo = self._make_temp_repo(
            fast_yaml="payload:\n  - '+.dl.example-media.org'\n",
            strict_yaml="payload:\n  - '+.example-media.org'\n",
            allowlist_yaml="allowed_airport_fast_subdomains: []\n",
        )
        self.assertIn("ERR_CROSS_SUBDOMAIN_NOT_ALLOWLISTED", self._codes(repo))

    def test_blocks_allowlist_on_hard_locked_high_risk_domains(self) -> None:
        high_risk_pairs = [
            ("+.static.claude.ai", "+.claude.ai"),
            ("+.cdn.openai.com", "+.openai.com"),
            ("+.js.stripe.com", "+.stripe.com"),
            ("+.challenges.cloudflare.com", "+.cloudflare.com"),
        ]
        for fast_sub, strict_parent in high_risk_pairs:
            with self.subTest(fast_sub=fast_sub):
                repo = self._make_temp_repo(
                    fast_yaml=f"payload:\n  - '{fast_sub}'\n",
                    strict_yaml=f"payload:\n  - '{strict_parent}'\n",
                    allowlist_yaml=f"allowed_airport_fast_subdomains:\n  - '{fast_sub}'\n",
                )
                codes = self._codes(repo)
                self.assertIn("ERR_ALLOWLIST_HIGH_RISK_LOCKED", codes)
                self.assertIn("ERR_HIGH_RISK_LOCKED", codes)

    # --- Negative cases: repo-wide leak guard ---

    def test_leak_guard_rejects_ipv4_and_ipv6(self) -> None:
        repo_v4 = self._make_temp_repo(extra_files={"notes.md": "exit node 203.0.113.10\n"})
        self.assertIn("ERR_LEAK_IPV4", self._codes(repo_v4))

        repo_v6 = self._make_temp_repo(extra_files={"notes.md": "leak 2001:db8::1\n"})
        self.assertIn("ERR_LEAK_IPV6", self._codes(repo_v6))

    def test_leak_guard_rejects_proxy_uri_and_subscription(self) -> None:
        repo_socks = self._make_temp_repo(
            extra_files={"notes.txt": "socks5://user:pass@proxy.example.invalid:1080\n"}
        )
        self.assertIn("ERR_LEAK_PROXY_URI", self._codes(repo_socks))

        repo_sub = self._make_temp_repo(
            extra_files={
                "notes.txt": "https://sub.example.invalid/api/subscribe?token=myfake12345\n"
            }
        )
        self.assertIn("ERR_LEAK_SUBSCRIPTION", self._codes(repo_sub))

    def test_leak_guard_rejects_sensitive_clash_keys(self) -> None:
        repo = self._make_temp_repo(
            extra_files={"accidental-clash.yaml": "proxies:\n  - name: test\n    password: fake\n"}
        )
        self.assertIn("ERR_LEAK_SENSITIVE_KEY", self._codes(repo))

    def test_leak_guard_rejects_tokens_and_high_entropy_secrets(self) -> None:
        fake_ghp = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5"
        repo_tok = self._make_temp_repo(extra_files={"token.txt": fake_ghp + "\n"})
        self.assertIn("ERR_LEAK_SECRET_TOKEN", self._codes(repo_tok))

        fake_hex = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
        repo_hex = self._make_temp_repo(extra_files={"secret.txt": fake_hex + "\n"})
        self.assertIn("ERR_LEAK_HIGH_ENTROPY", self._codes(repo_hex))

    def test_leak_guard_rejects_local_personal_paths(self) -> None:
        repo_win = self._make_temp_repo(extra_files={"path.txt": "C:\\Users\\alice\\config.json\n"})
        self.assertIn("ERR_LEAK_LOCAL_PATH", self._codes(repo_win))

        repo_mac = self._make_temp_repo(extra_files={"path.txt": "/Users/alice/config.json\n"})
        self.assertIn("ERR_LEAK_LOCAL_PATH", self._codes(repo_mac))


if __name__ == "__main__":
    unittest.main()
