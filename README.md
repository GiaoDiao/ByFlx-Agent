# ByFlx Agent

Official public release repository for **ByFlx Agent** (`byflx.com`) — lightweight, non-root, offline-Ed25519-verified node agent for the ByFlx global traffic-sharing network.

> **前置要求 / Prerequisite**
> 本项目已禁用无密钥自动注册（Keyless auto-registration is disabled）。
> 部署前请先前往 [https://byflx.com](https://byflx.com) 注册账号并获取您的 32 位 `BYFLX_KEY`。

---

## 一键安装 / Quick Install

Agent 通过标准 `wss://` 连接主站，安装时使用账号的 `BYFLX_KEY`。节点身份由 Agent 自动生成并保存。

### Linux / macOS

从 GitHub Release 下载与你的二进制版本对应的安装器。在 root 终端执行，普通账号可用 sudo bash 执行最后一步。

```bash
curl -fsSL --proto '=https' --proto-redir '=https' \
  https://github.com/GiaoDiao/ByFlx-Agent/releases/latest/download/install-agent.sh -o install-agent.sh &&
  bash ./install-agent.sh --key '<YOUR_32_CHAR_BYFLX_KEY>' --port 49152
```

支持 systemd 的 Linux 会自动启动低权限服务。Alpine/OpenRC、其他无 systemd 的 Linux 以及 macOS 可用 `/opt/byflx/agent run` 前台启动，Ctrl+C 停止。也可以通过 Docker 在后台运行。

全新安装目录为 `/opt/byflx`。systemd 可以用 `./agent start`、`./agent stop`、`./agent restart`、`./agent status` 和 `./agent logs --follow` 管理。`./agent uninstall` 保留节点身份，`./agent purge` 同时清除配置和节点数据。

### Windows

在管理员 PowerShell 中运行。安装器按系统架构选择 x64 或 ARM64 工件，并通过计划任务运行。

```powershell
Invoke-WebRequest -UseBasicParsing https://github.com/GiaoDiao/ByFlx-Agent/releases/latest/download/install-agent.ps1 -OutFile install-agent.ps1
.\install-agent.ps1 -Server 'wss://edge.byflx.com/ws/agent' -Key '<YOUR_32_CHAR_BYFLX_KEY>' -Port 49152 -OpenFirewall
```

### Docker

可按版本号拉取指定版本，或用 `latest` 拉取最新正式版。

```bash
docker pull ghcr.io/giaodiao/byflx-agent:v1.8.1
docker pull ghcr.io/giaodiao/byflx-agent:latest
```

在运行 Linux 容器的 Docker 主机执行以下命令。把 `<YOUR_32_CHAR_BYFLX_KEY>` 替换成你的账号密钥。Docker 会自动拉取镜像并启动容器。Windows PowerShell 可将命令合并为一行，去掉每行末尾的反斜杠。

```bash
docker run -d --name byflx-agent --restart unless-stopped \
  --read-only --cap-drop ALL --security-opt no-new-privileges:true \
  --memory 192m --pids-limit 128 \
  --env 'BYFLX_KEY=<YOUR_32_CHAR_BYFLX_KEY>' \
  --publish 49152:49152/tcp --volume byflx-agent-data:/data \
  ghcr.io/giaodiao/byflx-agent:v1.8.1
```

- 容器内的程序路径为 `/byflx-agent`，数据目录为 `/data`。默认数据卷是 `byflx-agent-data`，用 `docker volume inspect --format '{{.Mountpoint}}' byflx-agent-data` 查看实际存储位置。Docker Desktop 将数据卷存放在 Linux 虚拟机内。
- Linux 若要把数据放在指定的宿主机目录，可先以 root 运行 `install -d -m 0700 -o 10001 -g 10001 /opt/byflx/docker/data`，再将安装命令中的 `--volume byflx-agent-data:/data` 改为 `--volume /opt/byflx/docker/data:/data`。已有节点升级时应继续挂载原来的数据卷或目录，以保留节点身份。
- 查看运行状态用 `docker ps -a --filter name=byflx-agent`，查看日志用 `docker logs -f byflx-agent`。使用 `docker start byflx-agent`、`docker stop byflx-agent` 和 `docker restart byflx-agent` 管理容器。
- 升级镜像时，用 `docker stop byflx-agent` 和 `docker rm byflx-agent` 移除旧容器，再用目标版本的镜像重跑安装命令，并沿用原来的端口和数据挂载。

直连节点需在宿主机防火墙和云安全组放行映射的 TCP 端口。只需出站连接时，删除 `--publish 49152:49152/tcp`，并添加 `--env LISTEN_PORT=0 --env ADVERTISE_PORT=0`。网页若修改容器监听端口，需要在重建容器时同步调整端口映射。

已用 Compose 部署的节点可继续从原安装目录管理。使用 `install-agent.sh --docker` 安装的节点默认在 `/opt/byflx/docker`，管理入口为 `/opt/byflx/agent`。

## 查看 Agent 保存的账号接入密钥

- Linux / macOS 安装目录内执行 `./agent show-key`。手动运行的 Agent 可以执行 `./byflx-agent -show-key -data-dir /path/to/data`。
- Docker 执行 `docker exec byflx-agent /byflx-agent -show-key`。
- Windows 在管理员 PowerShell 执行 `& "$env:ProgramData\ByFlx\bin\byflx-agent.exe" -show-key -data-dir "$env:ProgramData\ByFlx\data"`。自定义安装时使用实际的程序和数据路径。

命令会在当前终端显示本机保存的完整密钥。主站重置过账号密钥时，本机显示的是已保存的值。

## 支持平台

| 运行方式 | 支持的架构 | 安装入口 |
| --- | --- | --- |
| Linux 原生 | x86_64、ARM64、ARMv7、x86 32 位、RISC-V 64 位 | Bash |
| macOS 原生 | Intel、Apple Silicon | Bash |
| Windows 原生 | x64、ARM64 | PowerShell |
| Docker Linux 镜像 | amd64、arm64、arm/v7 | `docker run` |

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

推送 `main` 或提交拉取请求时，GitHub Actions 会测试 Agent 并检查容器能否启动。推送 Git 版本标签后，工作流会将同名标签发布到 GHCR，例如 `ghcr.io/giaodiao/byflx-agent:v1.8.1`，并触发原生 GitHub Release。正式版本也更新 `latest`，预发行版本使用自己的版本标签，例如 `v1.8.1-rc.1`。若 GHCR 将首次创建的包设为私有，在 Package settings 将可见性设置为 Public 后即可匿名拉取。
