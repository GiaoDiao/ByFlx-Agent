# ByFlx Agent

Official public release repository for **ByFlx Agent** (`byflx.com`) — lightweight, non-root, offline-Ed25519-verified node agent for the ByFlx global traffic-sharing network.

> **前置要求 / Prerequisite**
> 本项目已禁用无密钥自动注册（Keyless auto-registration is disabled）。
> 部署前请先前往 [https://byflx.com](https://byflx.com) 注册账号并获取您的 32 位 `BYFLX_KEY`。

---

## 一键安装 / Quick Install

### Linux / macOS（非 Root systemd 沙箱运行）

```bash
curl -fsSL https://github.com/GiaoDiao/ByFlx-Agent/releases/latest/download/install-agent.sh | \
  sudo bash -s -- --server "wss://edge.byflx.com/ws/agent" --key "<YOUR_32_CHAR_BYFLX_KEY>"
```

常用可选参数：
- `--port 49152`：入站 TLS 数据面端口（设为 `0` 进入纯出站 NAT 模式）
- `--open-firewall`：自动放行 `ufw` / `firewalld` 对应 TCP 端口
- `--daily-gb 3 --monthly-gb 60 --max-bw-mbps 20`：本地硬配额与带宽上限
- `--upgrade`：无损热升级二进制（保留现有密钥与配置）
- `--uninstall` / `--purge`：卸载服务（`--purge` 同时清除配置与密钥）

### Windows（PowerShell 管理员运行，LocalService 低权后台任务）

```powershell
irm https://github.com/GiaoDiao/ByFlx-Agent/releases/latest/download/install-agent.ps1 -OutFile install-agent.ps1
.\install-agent.ps1 -Server "wss://edge.byflx.com/ws/agent" -Key "<YOUR_32_CHAR_BYFLX_KEY>" -Port 49152 -OpenFirewall
```

---

## 支持平台与产物 / Supported Platforms & Release Artifacts

每次发布均通过 GitHub Actions 自动构建 6 平台纯静态二进制（`CGO_ENABLED=0`），并附带完整的完整性校验文件：

| Platform | Archive |
| --- | --- |
| Linux x86_64 | `byflx-agent-linux-amd64.tar.gz` |
| Linux ARM64 | `byflx-agent-linux-arm64.tar.gz` |
| Linux ARMv7 | `byflx-agent-linux-armv7.tar.gz` |
| macOS Intel | `byflx-agent-darwin-amd64.tar.gz` |
| macOS Apple Silicon | `byflx-agent-darwin-arm64.tar.gz` |
| Windows x86_64 | `byflx-agent-windows-amd64.zip` |

附加安全与安装产物：
- `SHA256SUMS`：全部 6 平台归档的 SHA-256 摘要清单
- `manifest.json`：机器可读的跨平台版本与哈希元数据
- `manifest.json.sig`：离线 Ed25519 私钥签发的域隔离签名（域前缀 `BYTETIDE_AGENT_MANIFEST_V1:`）
- `install-agent.sh` / `install-agent.ps1`：发布时已自动注入仓库地址与官方验签公钥的一键安装脚本

---

## 远程自升级与离线验签 / Remote Self-Upgrade & Verification

- **内置公钥锚定**：正式版二进制编译时通过 `-ldflags` 固化 `ReleasePubKey1Hex`（以及可选的轮换公钥 `ReleasePubKey2Hex`），并锁定下载仓库为 `GiaoDiao/ByFlx-Agent`。
- **本地命令行升级**：
  ```bash
  byflx-agent -upgrade
  ```
- **控制台一键升级**：支持从 ByFlx 用户控制台远程下发升级指令；Agent 收到指令后会独立从 GitHub Releases 拉取 `manifest.json` + `manifest.json.sig`，校验离线 Ed25519 签名、仓库锁定、防降级版本号、归档 SHA-256 及 `-version` 冒烟自检，通过后原子切换二进制并在连续启动失败时自动回滚 `.bak`。

---

## 维护者一次性配置与发版指南 / Maintainer Release Setup

正式版发布工作流（`.github/workflows/release-agent.yml`）采用 **Fail-Closed 安全门禁**：未配置签名密钥或私/公钥不匹配时会自动阻断正式版发布。

### 1. 本地离线生成 Ed25519 签发密钥对（仅需执行一次）

```bash
cd agent
go run ./cmd/sign-release -keygen -key-out release-signing.key -pub-out release-signing.pub
```

> 请妥善离线保管 `release-signing.key`（严禁提交到任何 Git 仓库！）。

### 2. 在 GitHub 仓库配置 Secret 与 Variable

打开仓库 **Settings → Secrets and variables → Actions**：

1. **Secrets → Repository secrets**，新建：
   - Name: `AGENT_RELEASE_SIGNING_KEY`
   - Value: `release-signing.key` 文件中的十六进制私钥内容
2. **Variables → Repository variables**，新建：
   - Name: `AGENT_RELEASE_PUBKEY_1`
   - Value: `release-signing.pub` 文件中的 64 位十六进制公钥
   - （可选密钥轮换时新增 `AGENT_RELEASE_PUBKEY_2`，填入下一代公钥）

### 3. 从主仓同步并推送 Tag 自动发版

在主研发仓执行同步脚本，确认测试与变更无误后提交并推送 `vX.Y.Z` tag，GitHub Actions 将自动完成测试、6 平台编译、Ed25519 签名/反向自验签并发布 GitHub Release（同时自动更新 `releases/latest`）：

```powershell
# 仅同步与本地实测（不提交、不推送）
powershell -ExecutionPolicy Bypass -File scripts/sync-agent-release.ps1

# 确认无误后在 ByFlxAgent 仓库提交并打 tag 推送（示例 v1.8.0）
git -C "../ByFlxAgent" add -A
git -C "../ByFlxAgent" commit -m "release: v1.8.0"
git -C "../ByFlxAgent" tag -a v1.8.0 -m "ByFlx Agent v1.8.0"
git -C "../ByFlxAgent" push origin main v1.8.0
```
