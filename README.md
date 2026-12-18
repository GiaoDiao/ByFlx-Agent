# ByFlx Agent

Official public release repository for **ByFlx Agent** (`byflx.com`) — lightweight, non-root, offline-Ed25519-verified node agent for the ByFlx global traffic-sharing network.

> **前置要求 / Prerequisite**
> 本项目使用控制台签发的一次性安装票据（`bt1_...`），不接受长期账号密钥安装。
> 部署前请先前往 [https://byflx.com](https://byflx.com) 注册账号，并从控制台复制本次安装命令。

---

## 一键安装 / Quick Install

1. 在 [ByFlx 控制台](https://byflx.com/console) 点击「复制安装命令」。
2. 在目标机器的终端粘贴并执行一次。使用 root 或有 sudo / doas 权限的账号，无需手填版本、服务器、端口或限额。
3. 在控制台确认节点上线。命令含有 15 分钟有效的一次性票据，请勿公开分享。成功绑定后自动删除票据，重连使用本机节点身份。

首次绑定时从主站继承「节点配置与套装 → 新节点默认配置」，包括带宽、日/月流量、单包上限、任务间隔和升级推送偏好。可在节点管理中单独修改限额。仅保存默认值不会覆盖已有节点。

### 自动适配

| 环境 | 安装方式 | 架构 |
| --- | --- | --- |
| Linux | systemd 或 OpenRC | x86_64、ARM64、ARMv7、x86 32 位、RISC-V 64 位 |
| macOS | launchd | Intel、Apple Silicon |
| Docker / NAS | Docker Compose 插件或独立的 docker-compose | Linux amd64、arm64、arm/v7 |

原生安装使用 GitHub 正式版 `latest`，校验 Ed25519 签名和 SHA-256。终端需要 curl 或 wget 和 Bash（Alpine 可自动补装 Bash）。缺少解包或验签工具时，支持的 Linux 包管理器会安装必要依赖。macOS 在系统 OpenSSL 不支持验签时需要 Python 3。

没有可用系统服务的 Linux 主机，以及识别到 Docker 的群晖、QNAP，优先使用已安装的 Docker Compose。也可在复制命令前勾选「仅用 Docker」。脚本不会安装 Docker 引擎。容器使用 `ghcr.io/giaodiao/byflx-agent:latest`，只建立出站连接，节点身份保存在 Compose 数据卷中。脚本重装时沿用已有部署方式，不自动迁移手动创建的容器或数据卷。

### 查看状态与管理

Agent 通过 P2P 直连进行传输，连接双方的操作系统和网络管理员可以看到对端地址。常规任务失败日志仅记录任务标识、角色、失败阶段和原因类别；入站拒绝按地址族和原因汇总，不列出网段。`status.json` 仅供运行用户和系统管理员读取。机器所有者仍可使用 `./agent logs`（Docker 或 systemd）查看服务事件和安全告警。更新不会清理历史日志。

安装目录为 `/opt/byflx`。进入该目录后执行 `./agent status` 查看状态，`./agent restart` 重启，`./agent upgrade` 升级。`./agent uninstall` 保留配置及身份；`./agent purge` 会删除节点数据。安装退出码 `0` 表示已确认上线，`2` 表示服务已安装但尚未确认上线，其他非零值请查看错误提示。票据失效时重新从控制台复制命令。

## 远程自升级与离线验签 / Remote Self-Upgrade & Verification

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
