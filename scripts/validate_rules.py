#!/usr/bin/env python3
"""Static validator and secret/IP leak guard for Mihomo pure-domain rule-providers.

Enforces four CI security gates on the standalone Public GitHub rules repo:
  1. UTF-8 without BOM + strict duplicate-key-forbidding YAML (no aliases) + exact top-level schema.
  2. Strict Mihomo `behavior: domain` entry validation + intra-file duplicate/redundancy check.
  3. Cross-set conflict & shadowing analysis between `airport-fast.yaml` and `isp-strict.yaml`
     with controlled `ci-allowlist.yaml` support and a hard-locked high-risk domain blacklist.
  4. Repo-wide zero-secret / zero-IP / zero-subscription / zero-local-path leak guard.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import math
import re
import sys
from collections import Counter
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Iterable

import yaml


# Core high-risk domains that may NEVER be offloaded to airport-fast,
# even if someone tries to register them (or their subdomains) in ci-allowlist.yaml.
HIGH_RISK_LOCKED_DOMAINS: frozenset[str] = frozenset(
    {
        "anthropic.com",
        "claude.ai",
        "claude.com",
        "openai.com",
        "chatgpt.com",
        "stripe.com",
        "stripe.network",
        "cloudflare.com",
        "arkoselabs.com",
        "funcaptcha.com",
        "auth0.com",
        "hcaptcha.com",
        "recaptcha.net",
    }
)

CLASSIC_RULE_PREFIXES: tuple[str, ...] = (
    "DOMAIN,",
    "DOMAIN-SUFFIX,",
    "DOMAIN-KEYWORD,",
    "DOMAIN-REGEX,",
    "DOMAIN-WILDCARD,",
    "IP-CIDR,",
    "IP-CIDR6,",
    "IP-SUFFIX,",
    "IP-ASN,",
    "SRC-IP-CIDR,",
    "GEOIP,",
    "GEOSITE,",
    "PROCESS-NAME,",
    "PROCESS-PATH,",
    "DST-PORT,",
    "SRC-PORT,",
    "IN-PORT,",
    "IN-TYPE,",
    "NETWORK,",
    "UID,",
    "RULE-SET,",
    "SUB-RULE,",
    "MATCH,",
)

LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
TLD_RE = re.compile(r"^(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})$")

# Leak-guard regexes
IPV4_CANDIDATE_RE = re.compile(
    r"(?<![A-Za-z0-9_.])((?:\d{1,3}\.){3}\d{1,3})(?![A-Za-z0-9_.])"
)
IPV6_CANDIDATE_RE = re.compile(
    r"(?<![A-Za-z0-9_:])((?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4})(?![A-Za-z0-9_:])"
)
PROXY_URI_RE = re.compile(
    r"(?i)\b(?:socks5h?|socks4a?|ss|ssr|vmess|vless|trojan|hysteria2?|tuic|anytls|wireguard)://"
)
SUBSCRIPTION_RE = re.compile(
    r"(?i)(?:(?:subscribe|sub)\?[^\s'\"#]*(?:token|flag|key|secret|auth)=|"
    r"[?&](?:token|api_key|apikey|access_token|auth_token|secret|password|passwd)=[^\s&'\"#]{4,})"
)
SENSITIVE_KEY_RE = re.compile(
    r"""(?i)^\s*(?:-\s*)?["']?(?:proxies|proxy-providers|password|username|uuid|secret|server|external-controller)["']?\s*:"""
)
KNOWN_SECRET_RE = re.compile(
    r"(?:\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|"
    r"\bgithub_pat_[A-Za-z0-9_]{20,}\b|"
    r"\bsk-(?:ant-)?[A-Za-z0-9_-]{20,}\b|"
    r"\bAKIA[0-9A-Z]{16}\b|"
    r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----|"
    r"\bBearer\s+[A-Za-z0-9._\-]{16,})"
)
HEX_SECRET_RE = re.compile(r"(?<![A-Za-z0-9_/-])([0-9a-fA-F]{32,})(?![A-Za-z0-9_/-])")
MIXED_TOKEN_RE = re.compile(r"(?<![A-Za-z0-9_./:-])([A-Za-z0-9+/_-]{32,}=*)(?![A-Za-z0-9_./:-])")
WIN_USER_PATH_RE = re.compile(r"""(?i)(?:^|[\s"'`=(])[A-Z]:[\\/]+Users[\\/][^\s"'`]+""")
POSIX_USER_PATH_RE = re.compile(r"""(?:^|[\s"'`=(])/(?:Users|home)/[A-Za-z0-9._-]+""")
WORKFLOW_USES_PIN_RE = re.compile(r"^\s*-?\s*uses:\s*[A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+@[0-9a-fA-F]{40}\b")

LEAK_GUARD_SKIP_DIRS: frozenset[str] = frozenset({".git", "__pycache__", ".venv", "venv"})
LEAK_GUARD_SKIP_RELPATHS: frozenset[str] = frozenset(
    {
        "scripts/validate_rules.py",
        "scripts/test_validate_rules.py",
    }
)

ALLOWED_YAML_TAGS: frozenset[str] = frozenset(
    {
        "tag:yaml.org,2002:map",
        "tag:yaml.org,2002:seq",
        "tag:yaml.org,2002:str",
        "tag:yaml.org,2002:int",
        "tag:yaml.org,2002:float",
        "tag:yaml.org,2002:bool",
        "tag:yaml.org,2002:null",
    }
)


@dataclass(frozen=True)
class Violation:
    file: str
    line: int
    code: str
    message: str

    def format(self) -> str:
        return f"[{self.code}] {self.file}:{self.line}: {self.message}"


@dataclass(frozen=True)
class DomainEntry:
    raw: str
    kind: str  # EXACT | PLUS_DOT | DOT | STAR_DOT
    base: str  # lowercased domain without prefix
    rev_labels: tuple[str, ...]
    file: str
    line: int


def _shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def _is_under_domain(domain: str, ancestor: str) -> bool:
    return domain == ancestor or domain.endswith("." + ancestor)


def is_under_locked_domain(domain: str) -> str | None:
    """Return the matched high-risk locked domain if domain equals or is beneath it."""
    for locked in sorted(HIGH_RISK_LOCKED_DOMAINS):
        if _is_under_domain(domain, locked):
            return locked
    return None


def entry_covers(parent: DomainEntry, child: DomainEntry) -> bool:
    """Return True iff every hostname matched by `child` is already matched by `parent`."""
    if len(parent.rev_labels) > len(child.rev_labels):
        return False
    if child.rev_labels[: len(parent.rev_labels)] != parent.rev_labels:
        return False

    depth = len(child.rev_labels) - len(parent.rev_labels)
    if parent.kind == "PLUS_DOT":
        return True
    if parent.kind == "DOT":
        if depth >= 1:
            return True
        return child.kind in ("DOT", "STAR_DOT")
    if parent.kind == "STAR_DOT":
        if depth == 0 and child.kind == "STAR_DOT":
            return True
        if depth == 1 and child.kind == "EXACT":
            return True
        return False
    if parent.kind == "EXACT":
        return depth == 0 and child.kind == "EXACT"
    return False


def entries_intersect(a: DomainEntry, b: DomainEntry) -> bool:
    """Return True iff there exists at least one hostname matched by both `a` and `b`."""
    if len(a.rev_labels) <= len(b.rev_labels):
        shorter, longer = a, b
    else:
        shorter, longer = b, a

    if longer.rev_labels[: len(shorter.rev_labels)] != shorter.rev_labels:
        return False

    depth = len(longer.rev_labels) - len(shorter.rev_labels)
    if depth == 0:
        if shorter.kind == "EXACT":
            return longer.kind in ("EXACT", "PLUS_DOT")
        if longer.kind == "EXACT":
            return shorter.kind in ("EXACT", "PLUS_DOT")
        return True
    if depth == 1:
        if shorter.kind in ("PLUS_DOT", "DOT"):
            return True
        if shorter.kind == "STAR_DOT":
            return longer.kind in ("EXACT", "PLUS_DOT")
        return False
    # depth >= 2
    return shorter.kind in ("PLUS_DOT", "DOT")


def read_utf8_no_bom(path: Path, rel_path: str, violations: list[Violation]) -> str | None:
    try:
        raw_bytes = path.read_bytes()
    except OSError as exc:
        violations.append(Violation(rel_path, 1, "ERR_IO", f"Failed to read file: {exc}"))
        return None

    if raw_bytes.startswith(b"\xef\xbb\xbf"):
        violations.append(
            Violation(
                rel_path,
                1,
                "ERR_UTF8_BOM",
                "File contains a UTF-8 BOM (EF BB BF). Save as UTF-8 without BOM.",
            )
        )
        raw_bytes = raw_bytes[3:]
    elif raw_bytes.startswith((b"\xff\xfe", b"\xfe\xff")):
        violations.append(
            Violation(
                rel_path,
                1,
                "ERR_ENCODING",
                "File uses UTF-16/UTF-32 BOM. Save as UTF-8 without BOM.",
            )
        )
        return None

    try:
        return raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        violations.append(
            Violation(
                rel_path,
                1,
                "ERR_ENCODING",
                f"Invalid UTF-8 encoding: {exc}",
            )
        )
        return None


def _check_node_tree(node: yaml.Node, rel_path: str, violations: list[Violation]) -> None:
    if node.tag not in ALLOWED_YAML_TAGS:
        violations.append(
            Violation(
                rel_path,
                node.start_mark.line + 1,
                "ERR_YAML_TAG",
                f"Disallowed YAML tag '{node.tag}'. Only standard scalar/list/map types are permitted.",
            )
        )
    if isinstance(node, yaml.MappingNode):
        seen: dict[str, int] = {}
        for key_node, val_node in node.value:
            key_line = key_node.start_mark.line + 1
            if not isinstance(key_node, yaml.ScalarNode):
                violations.append(
                    Violation(
                        rel_path,
                        key_line,
                        "ERR_YAML_KEY",
                        "Complex non-scalar YAML mapping keys are forbidden.",
                    )
                )
            else:
                key_name = key_node.value
                if key_name in seen:
                    violations.append(
                        Violation(
                            rel_path,
                            key_line,
                            "ERR_YAML_DUPLICATE_KEY",
                            f"Duplicate YAML key '{key_name}' (first defined on line {seen[key_name]}).",
                        )
                    )
                else:
                    seen[key_name] = key_line
            _check_node_tree(val_node, rel_path, violations)
    elif isinstance(node, yaml.SequenceNode):
        for item_node in node.value:
            _check_node_tree(item_node, rel_path, violations)


def parse_strict_yaml_node(text: str, rel_path: str, violations: list[Violation]) -> yaml.Node | None:
    # Pass 1: inspect raw YAML event stream to reject anchors/aliases BEFORE any expansion.
    has_alias_error = False
    try:
        for event in yaml.parse(text, Loader=yaml.SafeLoader):
            if isinstance(event, yaml.AliasEvent):
                violations.append(
                    Violation(
                        rel_path,
                        event.start_mark.line + 1,
                        "ERR_YAML_ALIAS",
                        f"YAML alias '*{event.anchor}' is forbidden in rule files.",
                    )
                )
                has_alias_error = True
            elif hasattr(event, "anchor") and event.anchor is not None:
                violations.append(
                    Violation(
                        rel_path,
                        event.start_mark.line + 1,
                        "ERR_YAML_ALIAS",
                        f"YAML anchor '&{event.anchor}' is forbidden in rule files.",
                    )
                )
                has_alias_error = True
    except yaml.YAMLError as exc:
        line = getattr(getattr(exc, "problem_mark", None), "line", 0) + 1
        violations.append(Violation(rel_path, line, "ERR_YAML_SYNTAX", f"YAML parse error: {exc}"))
        return None

    if has_alias_error:
        return None

    # Pass 2: compose node tree with line numbers and enforce unique keys.
    try:
        root = yaml.compose(text, Loader=yaml.SafeLoader)
    except yaml.YAMLError as exc:
        line = getattr(getattr(exc, "problem_mark", None), "line", 0) + 1
        violations.append(Violation(rel_path, line, "ERR_YAML_SYNTAX", f"YAML compose error: {exc}"))
        return None

    if root is None:
        violations.append(Violation(rel_path, 1, "ERR_YAML_STRUCTURE", "YAML document is empty."))
        return None

    _check_node_tree(root, rel_path, violations)
    return root


def parse_domain_entry(
    raw: str, rel_path: str, line: int, violations: list[Violation]
) -> DomainEntry | None:
    if not raw:
        violations.append(Violation(rel_path, line, "ERR_DOMAIN_EMPTY", "Empty domain entry."))
        return None

    if any(ch.isspace() for ch in raw):
        violations.append(
            Violation(
                rel_path,
                line,
                "ERR_DOMAIN_WHITESPACE",
                f"Domain entry {raw!r} contains whitespace. Strip all spaces/tabs.",
            )
        )
        return None

    upper = raw.upper()
    for prefix in CLASSIC_RULE_PREFIXES:
        if upper.startswith(prefix):
            parts = raw.split(",")
            hint = ""
            if prefix in ("DOMAIN-SUFFIX,", "DOMAIN,") and len(parts) >= 2 and parts[1]:
                suggested = f"+.{parts[1]}" if prefix == "DOMAIN-SUFFIX," else parts[1]
                hint = f" In behavior: domain, write '{suggested}' instead."
            violations.append(
                Violation(
                    rel_path,
                    line,
                    "ERR_CLASSIC_RULE_PREFIX",
                    f"Classic rule syntax {raw!r} is forbidden in behavior: domain files.{hint}",
                )
            )
            return None

    if "," in raw:
        violations.append(
            Violation(
                rel_path,
                line,
                "ERR_CLASSIC_RULE_PREFIX",
                f"Comma found in {raw!r}. behavior: domain accepts pure domain patterns only.",
            )
        )
        return None

    if "://" in raw or "/" in raw or "?" in raw or "#" in raw:
        violations.append(
            Violation(
                rel_path,
                line,
                "ERR_DOMAIN_URL",
                f"URL/path syntax {raw!r} is invalid in behavior: domain. Remove protocol, path, query, and fragment.",
            )
        )
        return None

    if ":" in raw:
        violations.append(
            Violation(
                rel_path,
                line,
                "ERR_DOMAIN_PORT",
                f"Colon/port syntax {raw!r} is invalid in behavior: domain. Remove port or IPv6 literal.",
            )
        )
        return None

    if raw.startswith("+."):
        kind = "PLUS_DOT"
        rest = raw[2:]
    elif raw.startswith("*."):
        kind = "STAR_DOT"
        rest = raw[2:]
    elif raw.startswith("."):
        kind = "DOT"
        rest = raw[1:]
    else:
        kind = "EXACT"
        rest = raw

    if not rest or rest.startswith(".") or rest.endswith(".") or ".." in rest:
        violations.append(
            Violation(
                rel_path,
                line,
                "ERR_DOMAIN_SYNTAX",
                f"Malformed domain pattern {raw!r}.",
            )
        )
        return None

    if any(ch in rest for ch in ("*", "+", "@")):
        violations.append(
            Violation(
                rel_path,
                line,
                "ERR_DOMAIN_SYNTAX",
                f"Invalid wildcard or special character inside domain body {raw!r}.",
            )
        )
        return None

    base = rest.lower()
    try:
        ipaddress.IPv4Address(base)
        violations.append(
            Violation(
                rel_path,
                line,
                "ERR_DOMAIN_IP",
                f"IPv4 address {raw!r} is forbidden in behavior: domain rule files.",
            )
        )
        return None
    except ValueError:
        pass

    if len(base) > 253:
        violations.append(
            Violation(
                rel_path,
                line,
                "ERR_DOMAIN_SYNTAX",
                f"Domain {raw!r} exceeds 253-character DNS limit.",
            )
        )
        return None

    labels = base.split(".")
    if kind == "EXACT" and len(labels) < 2:
        violations.append(
            Violation(
                rel_path,
                line,
                "ERR_DOMAIN_SYNTAX",
                f"Bare single-label exact domain {raw!r} is invalid. For TLD matching use '+.{base}'.",
            )
        )
        return None

    for label in labels:
        if not LABEL_RE.match(label):
            violations.append(
                Violation(
                    rel_path,
                    line,
                    "ERR_DOMAIN_SYNTAX",
                    f"Invalid DNS label {label!r} in {raw!r}.",
                )
            )
            return None

    tld = labels[-1]
    if not TLD_RE.match(tld):
        violations.append(
            Violation(
                rel_path,
                line,
                "ERR_DOMAIN_SYNTAX",
                f"Invalid TLD {tld!r} in {raw!r}.",
            )
        )
        return None

    return DomainEntry(
        raw=raw,
        kind=kind,
        base=base,
        rev_labels=tuple(reversed(labels)),
        file=rel_path,
        line=line,
    )


def load_rule_file(path: Path, rel_path: str, violations: list[Violation]) -> list[DomainEntry]:
    if not path.is_file():
        violations.append(Violation(rel_path, 1, "ERR_MISSING_FILE", f"Required rule file '{rel_path}' is missing."))
        return []

    text = read_utf8_no_bom(path, rel_path, violations)
    if text is None:
        return []

    root = parse_strict_yaml_node(text, rel_path, violations)
    if root is None:
        return []

    if not isinstance(root, yaml.MappingNode):
        violations.append(
            Violation(
                rel_path,
                root.start_mark.line + 1,
                "ERR_YAML_STRUCTURE",
                "Top-level YAML must be a mapping containing only the 'payload' key.",
            )
        )
        return []

    top_map: dict[str, tuple[yaml.Node, yaml.Node]] = {}
    for k_node, v_node in root.value:
        if isinstance(k_node, yaml.ScalarNode):
            top_map[k_node.value] = (k_node, v_node)

    extra_keys = sorted(k for k in top_map if k != "payload")
    for extra in extra_keys:
        k_node = top_map[extra][0]
        violations.append(
            Violation(
                rel_path,
                k_node.start_mark.line + 1,
                "ERR_TOP_LEVEL_KEY",
                f"Unexpected top-level key '{extra}'. Rule files must contain ONLY 'payload'.",
            )
        )

    if "payload" not in top_map:
        violations.append(
            Violation(
                rel_path,
                1,
                "ERR_MISSING_PAYLOAD",
                "Missing required top-level key 'payload'.",
            )
        )
        return []

    payload_node = top_map["payload"][1]
    if not isinstance(payload_node, yaml.SequenceNode) or len(payload_node.value) == 0:
        violations.append(
            Violation(
                rel_path,
                payload_node.start_mark.line + 1,
                "ERR_INVALID_PAYLOAD",
                "'payload' must be a non-empty YAML list of domain strings.",
            )
        )
        return []

    entries: list[DomainEntry] = []
    for item_node in payload_node.value:
        item_line = item_node.start_mark.line + 1
        if not isinstance(item_node, yaml.ScalarNode) or item_node.tag != "tag:yaml.org,2002:str":
            violations.append(
                Violation(
                    rel_path,
                    item_line,
                    "ERR_NON_STRING_ITEM",
                    f"Payload item must be a string scalar (got tag '{item_node.tag}'). Quote domain strings.",
                )
            )
            continue
        parsed = parse_domain_entry(item_node.value, rel_path, item_line, violations)
        if parsed is not None:
            entries.append(parsed)

    # Intra-file duplicate and redundant parent/child checks
    seen_exact: dict[tuple[str, str], DomainEntry] = {}
    deduped: list[DomainEntry] = []
    for entry in entries:
        key = (entry.kind, entry.base)
        if key in seen_exact:
            prev = seen_exact[key]
            violations.append(
                Violation(
                    rel_path,
                    entry.line,
                    "ERR_INTRA_DUPLICATE",
                    f"Duplicate entry {entry.raw!r} (already listed on line {prev.line} as {prev.raw!r}).",
                )
            )
        else:
            seen_exact[key] = entry
            deduped.append(entry)

    for i, a in enumerate(deduped):
        for j, b in enumerate(deduped):
            if i == j:
                continue
            if entry_covers(a, b):
                violations.append(
                    Violation(
                        rel_path,
                        b.line,
                        "ERR_INTRA_REDUNDANT",
                        f"Redundant entry {b.raw!r} is already covered by {a.raw!r} on line {a.line}.",
                    )
                )

    return deduped


def load_allowlist(path: Path, rel_path: str, violations: list[Violation]) -> set[tuple[str, str]]:
    if not path.is_file():
        return set()

    text = read_utf8_no_bom(path, rel_path, violations)
    if text is None:
        return set()

    root = parse_strict_yaml_node(text, rel_path, violations)
    if root is None:
        return set()

    if not isinstance(root, yaml.MappingNode):
        violations.append(
            Violation(
                rel_path,
                root.start_mark.line + 1,
                "ERR_ALLOWLIST_STRUCTURE",
                "ci-allowlist.yaml must be a YAML mapping containing only 'allowed_airport_fast_subdomains'.",
            )
        )
        return set()

    top_map: dict[str, tuple[yaml.Node, yaml.Node]] = {}
    for k_node, v_node in root.value:
        if isinstance(k_node, yaml.ScalarNode):
            top_map[k_node.value] = (k_node, v_node)

    for extra in sorted(k for k in top_map if k != "allowed_airport_fast_subdomains"):
        violations.append(
            Violation(
                rel_path,
                top_map[extra][0].start_mark.line + 1,
                "ERR_ALLOWLIST_KEY",
                f"Unexpected key '{extra}' in ci-allowlist.yaml.",
            )
        )

    if "allowed_airport_fast_subdomains" not in top_map:
        violations.append(
            Violation(
                rel_path,
                1,
                "ERR_ALLOWLIST_STRUCTURE",
                "Missing required key 'allowed_airport_fast_subdomains' in ci-allowlist.yaml.",
            )
        )
        return set()

    seq_node = top_map["allowed_airport_fast_subdomains"][1]
    if not isinstance(seq_node, yaml.SequenceNode):
        violations.append(
            Violation(
                rel_path,
                seq_node.start_mark.line + 1,
                "ERR_ALLOWLIST_STRUCTURE",
                "'allowed_airport_fast_subdomains' must be a YAML list (use [] when empty).",
            )
        )
        return set()

    allowed: set[tuple[str, str]] = set()
    for item_node in seq_node.value:
        item_line = item_node.start_mark.line + 1
        if not isinstance(item_node, yaml.ScalarNode) or item_node.tag != "tag:yaml.org,2002:str":
            violations.append(
                Violation(
                    rel_path,
                    item_line,
                    "ERR_NON_STRING_ITEM",
                    "Allowlist entries must be string scalars.",
                )
            )
            continue
        parsed = parse_domain_entry(item_node.value, rel_path, item_line, violations)
        if parsed is None:
            continue
        locked = is_under_locked_domain(parsed.base)
        if locked is not None:
            violations.append(
                Violation(
                    rel_path,
                    item_line,
                    "ERR_ALLOWLIST_HIGH_RISK_LOCKED",
                    f"Allowlist entry {parsed.raw!r} falls under hard-locked high-risk domain '{locked}' and is permanently forbidden.",
                )
            )
            continue
        allowed.add((parsed.kind, parsed.base))

    return allowed


def check_cross_set_conflicts(
    fast_entries: list[DomainEntry],
    strict_entries: list[DomainEntry],
    allowlist: set[tuple[str, str]],
    violations: list[Violation],
) -> None:
    """Detect conflicts where airport-fast (rule #3) shadows isp-strict (rule #4)."""
    for fast in fast_entries:
        for strict in strict_entries:
            if not entries_intersect(fast, strict):
                continue

            # Case A: identical base domain overlap
            if fast.base == strict.base:
                violations.append(
                    Violation(
                        fast.file,
                        fast.line,
                        "ERR_CROSS_DUPLICATE",
                        f"Conflict [Case A]: airport-fast entry {fast.raw!r} overlaps isp-strict entry "
                        f"{strict.raw!r} ({strict.file}:{strict.line}). High-risk traffic would leak to airport.",
                    )
                )
                continue

            # Case B / C: airport-fast is a broader ancestor domain swallowing/shadowing narrower isp-strict
            if len(fast.rev_labels) < len(strict.rev_labels):
                violations.append(
                    Violation(
                        fast.file,
                        fast.line,
                        "ERR_CROSS_SHADOWING",
                        f"Conflict [Case B/C]: broad airport-fast rule {fast.raw!r} swallows/shadows narrower "
                        f"isp-strict rule {strict.raw!r} ({strict.file}:{strict.line}). Permanently forbidden.",
                    )
                )
                continue

            # Case D: airport-fast is a narrower subdomain beneath broader isp-strict parent
            locked_fast = is_under_locked_domain(fast.base)
            locked_strict = is_under_locked_domain(strict.base)
            locked = locked_fast or locked_strict
            if locked is not None:
                violations.append(
                    Violation(
                        fast.file,
                        fast.line,
                        "ERR_HIGH_RISK_LOCKED",
                        f"Conflict [Case D - Locked]: airport-fast subdomain {fast.raw!r} under isp-strict "
                        f"{strict.raw!r} ({strict.file}:{strict.line}) belongs to hard-locked high-risk domain "
                        f"'{locked}' and cannot be allowlisted.",
                    )
                )
                continue

            if (fast.kind, fast.base) not in allowlist:
                violations.append(
                    Violation(
                        fast.file,
                        fast.line,
                        "ERR_CROSS_SUBDOMAIN_NOT_ALLOWLISTED",
                        f"Conflict [Case D]: airport-fast subdomain {fast.raw!r} intercepts traffic under "
                        f"isp-strict {strict.raw!r} ({strict.file}:{strict.line}). Register {fast.raw!r} in "
                        f"ci-allowlist.yaml only if verified as pure-static media CDN.",
                    )
                )


def _iter_repo_files(repo_root: Path) -> Iterable[tuple[Path, str]]:
    for path in sorted(repo_root.rglob("*")):
        if not path.is_file():
            continue
        rel = path.relative_to(repo_root)
        if any(part in LEAK_GUARD_SKIP_DIRS for part in rel.parts):
            continue
        rel_posix = rel.as_posix()
        if rel_posix in LEAK_GUARD_SKIP_RELPATHS:
            continue
        yield path, rel_posix


def scan_repo_for_leaks(repo_root: Path, violations: list[Violation]) -> None:
    for path, rel_posix in _iter_repo_files(repo_root):
        try:
            raw_bytes = path.read_bytes()
        except OSError as exc:
            violations.append(Violation(rel_posix, 1, "ERR_IO", f"Failed to read file: {exc}"))
            continue

        if b"\x00" in raw_bytes:
            violations.append(
                Violation(
                    rel_posix,
                    1,
                    "ERR_BINARY_FILE",
                    "Unexpected binary file detected in pure-domain rules repository.",
                )
            )
            continue

        if raw_bytes.startswith(b"\xef\xbb\xbf"):
            # Avoid duplicate BOM violation if already checked by YAML loader
            if rel_posix not in ("airport-fast.yaml", "isp-strict.yaml", "ci-allowlist.yaml"):
                violations.append(
                    Violation(
                        rel_posix,
                        1,
                        "ERR_UTF8_BOM",
                        "File contains a UTF-8 BOM. Save as UTF-8 without BOM.",
                    )
                )
            raw_bytes = raw_bytes[3:]

        try:
            text = raw_bytes.decode("utf-8")
        except UnicodeDecodeError as exc:
            if rel_posix not in ("airport-fast.yaml", "isp-strict.yaml", "ci-allowlist.yaml"):
                violations.append(Violation(rel_posix, 1, "ERR_ENCODING", f"Invalid UTF-8 encoding: {exc}"))
            continue

        is_workflow = rel_posix.startswith(".github/workflows/") and rel_posix.endswith((".yml", ".yaml"))

        for line_no, line in enumerate(text.splitlines(), start=1):
            # 1. IPv4 literals
            for m in IPV4_CANDIDATE_RE.finditer(line):
                candidate = m.group(1)
                try:
                    ipaddress.IPv4Address(candidate)
                except ValueError:
                    continue
                violations.append(
                    Violation(
                        rel_posix,
                        line_no,
                        "ERR_LEAK_IPV4",
                        "IPv4 address literal detected. Never commit IP addresses to the Public rules repo.",
                    )
                )

            # 2. IPv6 literals
            for m in IPV6_CANDIDATE_RE.finditer(line):
                candidate = m.group(1)
                if candidate == "::":
                    continue
                try:
                    ipaddress.IPv6Address(candidate)
                except ValueError:
                    continue
                violations.append(
                    Violation(
                        rel_posix,
                        line_no,
                        "ERR_LEAK_IPV6",
                        "IPv6 address literal detected. Never commit IP addresses to the Public rules repo.",
                    )
                )

            # 3. Proxy share URIs
            if PROXY_URI_RE.search(line):
                violations.append(
                    Violation(
                        rel_posix,
                        line_no,
                        "ERR_LEAK_PROXY_URI",
                        "Proxy share URI scheme detected (socks5/ss/vmess/vless/trojan/hysteria/tuic/wireguard).",
                    )
                )

            # 4. Subscription URLs / secret query parameters
            if SUBSCRIPTION_RE.search(line):
                violations.append(
                    Violation(
                        rel_posix,
                        line_no,
                        "ERR_LEAK_SUBSCRIPTION",
                        "Subscription or credential query parameter detected.",
                    )
                )

            # 5. Clash / Mihomo sensitive config keys
            if SENSITIVE_KEY_RE.search(line):
                violations.append(
                    Violation(
                        rel_posix,
                        line_no,
                        "ERR_LEAK_SENSITIVE_KEY",
                        "Sensitive proxy/credential YAML key detected (proxies/proxy-providers/password/username/uuid/secret/server).",
                    )
                )

            # 6. Known secret tokens / private keys
            if KNOWN_SECRET_RE.search(line):
                violations.append(
                    Violation(
                        rel_posix,
                        line_no,
                        "ERR_LEAK_SECRET_TOKEN",
                        "Credential token, Bearer secret, or private key header detected.",
                    )
                )

            # 7. High-entropy secret literals
            if not (is_workflow and WORKFLOW_USES_PIN_RE.match(line)):
                flagged_entropy = False
                for m in HEX_SECRET_RE.finditer(line):
                    tok = m.group(1)
                    if any(c.isdigit() for c in tok) and any(c.isalpha() for c in tok) and _shannon_entropy(tok) >= 3.0:
                        violations.append(
                            Violation(
                                rel_posix,
                                line_no,
                                "ERR_LEAK_HIGH_ENTROPY",
                                "High-entropy hexadecimal secret literal detected (>= 32 hex chars).",
                            )
                        )
                        flagged_entropy = True
                        break
                if not flagged_entropy:
                    for m in MIXED_TOKEN_RE.finditer(line):
                        tok = m.group(1)
                        has_u = any(c.isupper() for c in tok)
                        has_l = any(c.islower() for c in tok)
                        has_d = any(c.isdigit() for c in tok)
                        if has_u and has_l and has_d and _shannon_entropy(tok) >= 3.8:
                            violations.append(
                                Violation(
                                    rel_posix,
                                    line_no,
                                    "ERR_LEAK_HIGH_ENTROPY",
                                    "High-entropy token/secret string detected.",
                                )
                            )
                            break

            # 8. Local personal absolute paths
            if WIN_USER_PATH_RE.search(line) or POSIX_USER_PATH_RE.search(line):
                violations.append(
                    Violation(
                        rel_posix,
                        line_no,
                        "ERR_LEAK_LOCAL_PATH",
                        "Local personal directory path (Windows Users or macOS/Linux home) detected.",
                    )
                )


def validate_repo(repo_root: Path) -> list[Violation]:
    violations: list[Violation] = []
    fast_entries = load_rule_file(repo_root / "airport-fast.yaml", "airport-fast.yaml", violations)
    strict_entries = load_rule_file(repo_root / "isp-strict.yaml", "isp-strict.yaml", violations)
    allowlist = load_allowlist(repo_root / "ci-allowlist.yaml", "ci-allowlist.yaml", violations)

    check_cross_set_conflicts(fast_entries, strict_entries, allowlist, violations)
    scan_repo_for_leaks(repo_root, violations)
    return violations


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Validate Mihomo pure-domain rule-providers and guard against conflicts and secret leaks."
    )
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=Path(__file__).resolve().parent.parent,
        help="Path to the rules repository root (default: parent of scripts/).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit validation report as structured JSON.",
    )
    args = parser.parse_args(argv)

    repo_root = args.repo_root.resolve()
    violations = validate_repo(repo_root)

    if args.json:
        report = {
            "ok": len(violations) == 0,
            "violation_count": len(violations),
            "violations": [asdict(v) for v in violations],
        }
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        if violations:
            print(f"FAILED: {len(violations)} rule validation violation(s) found:", file=sys.stderr)
            for v in violations:
                print(f"  - {v.format()}", file=sys.stderr)
        else:
            print("OK: All rule files passed syntax, behavior:domain, cross-set conflict, and leak-guard checks.")

    return 0 if not violations else 1


if __name__ == "__main__":
    raise SystemExit(main())
