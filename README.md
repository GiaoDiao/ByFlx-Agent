# ByFlx Agent

Official public release repository for **ByFlx Agent** (`byflx.com`) — lightweight, non-root, offline-Ed25519-verified node agent for the ByFlx global traffic-sharing network.

> **前置要求 / Prerequisite**
> 安装请使用控制台生成的 7 位一次性票据（区分大小写，含英文字母和数字），不接受长期账号密钥安装。
> 部署前请先前往 [https://byflx.com](https://byflx.com) 注册账号，并从控制台复制本次安装命令。

---

## 一键安装 / Quick Install

1. 在 [ByFlx 控制台](https://byflx.com/console) 点击「复制安装命令」。
2. 在目标机器的终端粘贴并执行一次。使用 root 或有 sudo / doas 权限的账号，无需手填版本、服务器、端口或限额。
3. 在控制台确认节点上线。7 位票据有效期为 10 分钟，仅用于绑定一个节点。安装另一台机器、重新安装或票据过期时，请重新生成命令。请勿公开分享。

首次绑定时从主站继承「节点配置与套装 → 新节点默认配置」，包括带宽、日/月流量、单包上限、任务间隔和升级推送偏好。可在节点管理中单独修改限额。仅保存默认值不会覆盖已有节点。

### 原生安装网络向导

原生安装会先检测 IPv4、IPv6、双栈和 NAT。公网主机自动使用平台默认 TCP 端口；NAT 主机也可以直接连续按回车接受默认端口，默认按“公网端口 = 本机监听端口”保存。需要端口映射时填写“公网端口:本机端口”，例如 45871:30000；没有入站映射时填写 0，以仅出站模式运行。安装器不会修改防火墙、安全组或服务商端口映射。

安装后可在 /opt/byflx 执行 ./agent 打开中文管理菜单，选择“修改端口”或“网络检测”。用户控制台的节点“安全与端口”区域也可以修改本机监听端口和公网映射端口；已由控制台托管的端口以主站配置为准。

### 自动适配

| 环境 | 安装方式 | 架构 |
| --- | --- | --- |
| Linux | systemd 或 OpenRC | x86_64、ARM64、ARMv7、x86 32 位、RISC-V 64 位 |
| macOS | launchd | Intel、Apple Silicon |
| Docker / NAS | 直接运行 Docker 容器，或由自动安装脚本使用 Compose | Linux amd64、arm64、arm/v7 |

原生安装使用 GitHub 正式版 `latest`，校验 Ed25519 签名和 SHA-256。终端需要 curl 或 wget 和 Bash（Alpine 可自动补装 Bash）。缺少解包或验签工具时，支持的 Linux 包管理器会安装必要依赖。macOS 在系统 OpenSSL 不支持验签时需要 Python 3。

没有可用系统服务的 Linux 主机，以及识别到 Docker 的群晖、QNAP，自动安装脚本优先使用已安装的 Docker Compose。脚本不会安装 Docker 引擎，也不会迁移手动创建的容器或数据卷。

### 网络与虚拟化

KVM、LXC 按实际系统服务与网络能力接入，不需要为 Agent 配置域名或 Cloudflare。主站负责撮合，任务流量只在两台 Agent 之间直连。双栈节点会向同一主站发起短连接，独立验证另一协议族。只有双方有共同的 IPv4 或 IPv6 路径，且至少一端通过入站探测时才能配对。NAT 节点可主动连接并收发数据；两个仅出站节点不能互连。

Docker 默认仅出站，IPv6 取决于容器网络。受限 LXC 需具备可用的服务管理器或 Docker 环境。纯 IPv6 主机还需能访问 GitHub Releases 或 GHCR；下载源仅提供 IPv4 时需具备 DNS64/NAT64 等下载路径。

### Docker 直接安装

控制台的「Docker 安装」命令直接运行 `ghcr.io/giaodiao/byflx-agent:latest`，不需要 Bash 或 Compose。使用有 Docker 权限的账号执行。容器名为 `byflx-agent`，身份和配额保存在命名卷 `byflx-data`，挂载到 `/data`。使用 `docker logs byflx-agent` 查看状态，使用 `docker restart byflx-agent` 重启。直接安装不会创建 `/opt/byflx/agent`，不要与脚本安装混用。

`BYFLX_TICKET` 请使用控制台提供的安装票据，不要使用账号登录密钥。命令历史及 Docker 容器配置可能保留该值，请勿公开分享。成功绑定后，保留数据卷正常重启无需重新生成票据。旧版 `BF...` 票据仍可识别。

### 查看状态与管理

Agent 通过 P2P 直连进行传输，连接双方的操作系统和网络管理员可以看到对端地址。常规任务失败日志仅记录任务标识、角色、失败阶段和原因类别；入站拒绝按地址族和原因汇总，不列出网段。`status.json` 仅供运行用户和系统管理员读取。机器所有者仍可使用 `./agent logs`（Docker 或 systemd）查看服务事件和安全告警。更新不会清理历史日志。

安装目录为 `/opt/byflx`。进入该目录后执行 `./agent status` 查看状态，`./agent restart` 重启，`./agent upgrade` 升级。`./agent uninstall` 保留配置及身份；`./agent purge` 会删除节点数据。安装退出码 `0` 表示已确认上线，`2` 表示服务已安装但尚未确认上线，其他非零值请查看错误提示。票据失效时重新从控制台复制命令。

## 远程自升级与离线验签 / Remote Self-Upgrade & Verification

原生安装会询问是否允许主站下发自动升级任务，默认不允许。回车、拒绝、输入结束或无人值守均不授权。输入 `y` 或 `是` 才授权。无人值守安装显式选择：Bash 用 `--allow-remote-upgrade` / `--no-remote-upgrade`，PowerShell 用 `-AllowRemoteUpgrade` / `-NoRemoteUpgrade`。授权不会开启定时下载。

- 允许后，节点所有者可在「用户控制台 → 机器详情 → 远程升级」确认下发；平台推送还受用户的升级推送偏好限制。平台配置和强制升级均不能覆盖本机拒绝。
- 不授权也可手动升级。Linux 在本机运行 `byflx-agent upgrade`（旧版用 `/opt/byflx/agent upgrade`），由管理脚本使用已有数据目录并重启服务。Windows 默认安装在管理员 PowerShell 运行 `& "$env:ProgramData\ByFlx\bin\byflx-agent.exe" upgrade`，成功后重启 ByFlxAgent 计划任务；自定义数据目录应使用 `-upgrade -data-dir <目录>`。Docker 按原方式升级镜像，macOS 共享 nobody 服务账户仅支持本机升级。
- 升级保留身份和本机授权。旧安装器自动写入的允许值不代表同意；没有明确授权标记、没有内置发布公钥或旧版不支持新授权协议时，不开放远程升级。不要用全新覆盖安装代替手动升级，覆盖会清空原节点数据。

- **内置公钥锚定**：正式版二进制编译时通过 `-ldflags` 固化 `ReleasePubKey1Hex`（以及可选的轮换公钥 `ReleasePubKey2Hex`），并锁定下载仓库为 `GiaoDiao/ByFlx-Agent`。
- **本地命令行升级**：
  ```bash
  cd /opt/byflx && ./agent upgrade
  ```
  原生安装从 GitHub `releases/latest/download` 下载并校验平台包；Docker Compose 拉取 `latest` 镜像重建容器，保留数据卷。
- **控制台一键升级**：支持从 ByFlx 用户控制台远程下发升级指令；Agent 收到指令后会独立从 GitHub Releases 拉取 `manifest.json` + `manifest.json.sig`，校验离线 Ed25519 签名、仓库锁定、防降级版本号、归档 SHA-256 及 `-version` 冒烟自检，通过后原子切换二进制并在连续启动失败时自动回滚 `.bak`。
- **升级范围**：主站的升级推送只适用于已授权且支持自升级的原生节点，容器需在宿主机更新镜像。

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

推送 `main` 或提交拉取请求时，GitHub Actions 会测试 Agent 并检查容器能否启动。推送 Git 版本标签后，工作流会将同名标签发布到 GHCR，并更新 `latest` 正式版标签。预发行版本使用自己的版本标签，例如 `v1.8.4-rc.1`。若 GHCR 将首次创建的包设为私有，在 Package settings 将可见性设置为 Public 后即可匿名拉取。
