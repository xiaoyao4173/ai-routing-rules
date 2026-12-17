# AI 隔离分流纯域名规则仓（Public Rule-Providers Repo）

本目录是跨端同步规则仓库的独立脚手架，供桌面端（Windows / macOS Clash Verge Rev）与移动端通过 `raw.githubusercontent.com` 每小时自动拉取纯域名规则集。

## 为什么采用独立 Public 仓库（ADR-02）

- 本仓库**只托管公开纯域名列表**（`airport-fast.yaml`、`isp-strict.yaml`），不含任何节点地址、端口、账号、密钥、订阅链接或个人路径。
- 使用 **Public 仓库**可让桌面端与移动端直接拉取 `raw.githubusercontent.com` 链接，无需在 Mihomo 配置中明文存放 GitHub Personal Access Token。
- 内置 GitHub Actions CI（`.github/workflows/validate-rules.yml`）在每次 `push` 与 `pull_request` 时强制运行四重检查，防止误提交语法错误、高风控域名被机场规则截流，或意外泄露节点地址与凭据。

## 文件说明

| 文件 | 用途 |
| :--- | :--- |
| `airport-fast.yaml` | 高带宽视频流、游戏与大文件下载纯域名（命中单跳 `高速机场出口`，排在 `isp-strict` 之前） |
| `isp-strict.yaml` | 高风控 AI、鉴权、人机验证、支付网关与 IP 检测纯域名（死锁 `静态ISP出口`） |
| `ci-allowlist.yaml` | 受控子域豁免白名单（默认空；高风控核心黑名单域永远不可豁免） |
| `scripts/validate_rules.py` | 4 重静态安全校验引擎（UTF-8 无 BOM + 禁重复键 YAML + `behavior: domain` + 跨集遮蔽冲突 + 全仓防泄密扫描） |
| `scripts/test_validate_rules.py` | 正向与负向单元测试套件 |
| `.github/workflows/validate-rules.yml` | GitHub Actions 自动化门禁流水线 |

## 初始化为独立 Public 仓库

1. 在 GitHub 上新建一个 **Public** 空仓库（例如 `ai-routing-rules`）。
2. 将本目录（`rules-repo-template/`）全部内容复制到新仓库根目录并推送至 `main` 分支：
   ```bash
   git init -b main
   git add .
   git commit -m "init: pure-domain rule-providers with CI guard"
   git remote add origin https://github.com/<YOUR_GITHUB_USER>/<YOUR_PUBLIC_RULES_REPO>.git
   git push -u origin main
   ```
3. 在 GitHub 仓库的 **Actions** 页确认 `Validate Mihomo Domain Rules` 工作流全绿。
4. 在本地工具集 `local/env-config.json` 中填写 `rule_providers.github_owner` 与 `rule_providers.github_repo`。

## 本地预检命令

每次编辑规则文件后、提交前，建议在本地先执行校验与单元测试：

```bash
python scripts/validate_rules.py
python -m unittest discover -s scripts -p "test_*.py" -v
```

## 安全红线

- **绝对禁止**在本仓库任何文件中写入静态 ISP 地址、端口、登录凭据、机场订阅链接、代理分享链接或本机个人目录路径。
- **绝对禁止**在 `airport-fast.yaml` 中加入宽泛父域（如 `+.google.com`、`+.cloudflare.com`、`+.github.com`）导致 `isp-strict.yaml` 中的高风控域名被截流失效。
- 推送更新至 GitHub 后，`raw.githubusercontent.com` 存在约 5 分钟 CDN 缓存延迟；如需立刻生效，等待数分钟后在 Clash Verge 规则集面板手动刷新，或运行 `doctor --refresh-rules`。
