# ByFlx Agent

Official public release repository for **ByFlx Agent** (`byflx.com`) — lightweight, non-root, offline-Ed25519-verified node agent for the ByFlx global traffic-sharing network.

> **前置要求 / Prerequisite**
> 本项目已禁用无密钥自动注册（Keyless auto-registration is disabled）。
> 部署前请先前往 [https://byflx.com](https://byflx.com) 注册账号并获取您的 32 位 `BYFLX_KEY`。

---

## 一键安装 / Quick Install

### Linux / macOS

从 GitHub Release 下载与你的二进制版本对应的安装器。在 root 终端执行，普通账号可用 sudo bash 执行最后一步。

```bash
curl -fsSL --proto '=https' --proto-redir '=https' \
  https://github.com/GiaoDiao/ByFlx-Agent/releases/latest/download/install-agent.sh -o install-agent.sh &&
  bash ./install-agent.sh --key '<YOUR_32_CHAR_BYFLX_KEY>' --port 49152
```

支持 systemd 的 Linux 会自动启动低权限服务。Alpine/OpenRC、其他无 systemd 的 Linux 以及 macOS 可用 `/opt/byflx/agent run` 前台启动，Ctrl+C 停止。要后台常驻，可以在支持 Linux 容器的 Docker 主机上运行 Compose。

全新安装目录为 `/opt/byflx`。systemd 可以用 `./agent start`、`./agent stop`、`./agent restart`、`./agent status` 和 `./agent logs --follow` 管理。`./agent uninstall` 保留节点身份，`./agent purge` 同时清除配置和节点数据。

### Windows

在管理员 PowerShell 中运行。安装器按系统架构选择 x64 或 ARM64 工件，并通过计划任务运行。

```powershell
Invoke-WebRequest -UseBasicParsing https://github.com/GiaoDiao/ByFlx-Agent/releases/latest/download/install-agent.ps1 -OutFile install-agent.ps1
.\install-agent.ps1 -Server 'wss://edge.byflx.com/ws/agent' -Key '<YOUR_32_CHAR_BYFLX_KEY>' -Port 49152 -OpenFirewall
```

### Docker / Docker Compose

镜像发布在 [GitHub Container Registry](https://github.com/GiaoDiao/ByFlx-Agent/pkgs/container/byflx-agent)。Linux 主机和启用 Linux 容器的 Windows/macOS Docker Desktop 都可以通过 Compose 部署。宿主机需要 Docker Engine 或 Docker Desktop，以及 Compose v2。

已有 `install-agent.sh` 时，在 Linux 或 macOS 上使用 `--docker`，安装目录为 `/opt/byflx/docker`，管理入口仍是 `/opt/byflx/agent`。

```bash
bash ./install-agent.sh --docker --key '<YOUR_32_CHAR_BYFLX_KEY>' --port 49152
/opt/byflx/agent status
```

也可以使用仓库的 `compose.yaml`。在同目录创建 `agent.env`，填入 `BYFLX_KEY=<YOUR_32_CHAR_BYFLX_KEY>`，Linux/macOS 建议设为 `0600`。随后运行 `docker compose up -d`。容器以 UID 10001 运行，节点身份保存在命名卷。`docker compose pull && docker compose up -d` 更新镜像，`docker compose down` 停止并保留身份。

`--port 0` 以纯出站方式安装。桥接模式开放端口后，还要放行宿主机防火墙和云安全组。网页若修改容器监听端口，需要同步修改 Docker 的端口映射并重建容器。配置 `BYFLX_AGENT_IMAGE` 可固定镜像版本。

## 支持平台

| 运行方式 | 支持的架构 | 安装入口 |
| --- | --- | --- |
| Linux 原生 | x86_64、ARM64、ARMv7、x86 32 位、RISC-V 64 位 | Bash |
| macOS 原生 | Intel、Apple Silicon | Bash |
| Windows 原生 | x64、ARM64 | PowerShell |
| Docker Linux 镜像 | amd64、arm64、arm/v7 | Docker Compose |

原生发布保留 `manifest.json`、`SHA256SUMS` 和正式版 Ed25519 签名。未提供 BSD、Android、iOS、Windows 32 位或 ARMv6 原生工件。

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

### 3. 提交与发布

推送 `main` 后，GitHub Actions 自动测试、构建并推送 `ghcr.io/giaodiao/byflx-agent:main` 和对应的 `sha-*` 镜像。推送正式版本标签会额外发布版本镜像和 `latest`，并触发签名后的原生 GitHub Release。预发行标签保留自己的镜像标签。若 GHCR 将首次创建的包设为私有，在 Package settings 将可见性设置为 Public 后即可匿名拉取。
