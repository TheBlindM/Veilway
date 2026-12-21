<p align="right">
  <strong>简体中文</strong> · <a href="./README.en.md">English</a>
</p>

<p align="center">
  <img src="./assets/readme/hero.gif" width="100%" alt="Veilway：面向 AI Agent 的零凭据原生协议访问网关——让 Agent 通过本机回环隧道直连 PostgreSQL、MySQL、Redis、HTTP 与 SSH，把密码与私钥永远留在网关身后。">
</p>

<p align="center">
  <a href="./LICENSE"><img src="https://img.shields.io/badge/License-Apache_2.0-18181b.svg" alt="License: Apache-2.0"></a>
  <a href="https://github.com/TheBlindM/Veilway/actions/workflows/check.yml"><img src="https://github.com/TheBlindM/Veilway/actions/workflows/check.yml/badge.svg" alt="CI Check"></a>
  <a href="https://github.com/TheBlindM/Veilway/pkgs/container/veilway"><img src="https://img.shields.io/badge/GHCR-ghcr.io%2Ftheblindm%2Fveilway-2563eb.svg" alt="GHCR Package: ghcr.io/theblindm/veilway"></a>
  <a href="https://github.com/TheBlindM/Veilway/releases/latest"><img src="https://img.shields.io/badge/Release-v0.1.0-059669.svg" alt="Release v0.1.0"></a>
</p>

**Veilway** 位于 Coding Agent（Claude Code、Codex、Cursor、Windsurf 及任意 MCP 客户端）与真实基础设施之间。Agent 在本机回环地址打开经密码学鉴权的本地隧道，直接使用**未经修改的原生工具**（`psql`、`mysql`、`redis-cli`、`curl`、`ssh` 与各语言官方驱动）干活；而数据库密码、API Token、SSH 私钥与动态签发的 5 分钟 Vault SSH 证书**全程封存在网关内存**，绝不进入模型上下文、`.env` 或本机磁盘。

<p align="center">
  <img src="./assets/readme/before-after.svg" width="100%" alt="传统明文凭据直连与 Veilway 零凭据原生隧道对比：从 .env 和私钥暴露失控，升级为本机回环零凭据隧道与网关侧护栏审计。">
</p>

<p align="center">
  <img src="./docs/assets/architecture-zh.png" width="100%" alt="Veilway 工作原理架构图：Agent 工作站仅持非导出 P-256 设备身份与短期 DPoP 隧道证明，经 Veilway 网关完成通道护栏、凭据代填与只读旁路审计后访问五大上游协议。">
</p>

<p align="center">
  <img src="./assets/readme/section-proof.svg" width="100%" alt="01 真实界面与旁路审计：一眼看清每一次 Agent 原生连接">
</p>

<p align="center">
  <img src="./docs/assets/overview-live-feed.png" width="100%" alt="Veilway 总览拓扑与实时活动流：实时观测已配对设备在五种原生协议上的连接拓扑及 ok、blocked、error 判定流。">
</p>

**实时拓扑与 SSE 活动流** — 在同一视图查看每台已登记 Agent 设备正在访问哪些上游应用，实时捕获 `ok`、`blocked` 与 `error` 三态协议操作及延迟分布。

<p align="center">
  <img src="./docs/assets/application-secretless-policy.png" width="100%" alt="SSH 应用零凭据绑定与通道边界策略：支持内联加密凭据或 5 分钟动态 Vault SSH CA 证书，默认关闭 SFTP 与端口转发。">
</p>

**零凭据绑定与默认关闭的通道护栏** — 给应用绑定内联加密凭据或 HashiCorp Vault / OpenBao 动态 5 分钟 SSH 证书；`Allow SFTP file transfer`、端口转发、Agent 转发等高危通道全部独立可控且默认关闭。

<p align="center">
  <img src="./docs/assets/session-timeline-replay.png" width="100%" alt="连接会话活动时间线与仅下行终端录像回放：支持协议时间线检索与网页终端倍速回放，绝不采集客户端上行击键。">
</p>

**协议时间线与仅下行终端录像回放** — 逐条检索 SQL、脱敏 Redis 命令、HTTP 请求与 SSH 通道记录，并在浏览器内直接倍速回放交互终端画面（支持导出 `.cast`），**严格仅录制遮蔽后的下行输出，绝不采集客户端击键**。

<p align="center">
  <img src="./assets/readme/section-quickstart.svg" width="100%" alt="02 30 秒免克隆上手：无需登录，一条 Docker 命令直拉启动">
</p>

官方多架构镜像（`linux/amd64` / `linux/arm64`）已公开托管于 `ghcr.io/theblindm/veilway:latest`，**无需登录镜像仓库、无需克隆源码**（客户端工作站仅需安装 **Node.js 22+**）。

### 1. 启动 Veilway 网关

**方式一 · 单条 `docker run` 最快体验**

```sh
export VEILWAY_MASTER_KEY="$(openssl rand -hex 32)"
printf '⚠️  请立即将主密钥存入密码管理器备份: %s\n' "$VEILWAY_MASTER_KEY"

docker run -d --name veilway \
  -p 127.0.0.1:8080:8080 \
  -e VEILWAY_MASTER_KEY="$VEILWAY_MASTER_KEY" \
  -v veilway-data:/data \
  ghcr.io/theblindm/veilway:latest
```

**方式二 · `docker compose up -d` 加固自托管（推荐，默认开启只读根文件系统与权限最小化）**

```sh
mkdir veilway && cd veilway
curl -fsSLO https://raw.githubusercontent.com/TheBlindM/Veilway/main/compose.yaml

printf 'VEILWAY_MASTER_KEY=%s\n' "$(openssl rand -hex 32)" > .env
chmod 600 .env
printf '⚠️  主密钥已写入 %s/.env —— 请立即异机备份至密码管理器！\n' "$PWD"

docker compose up -d
```

> [!CAUTION]
> **请务必立即异机备份主密钥 `VEILWAY_MASTER_KEY`（丢失不可恢复）**
> - Veilway 绝不会把 `VEILWAY_MASTER_KEY` 写入 `/data` 持久卷；一旦宿主机 `.env` 丢失或损毁，所有已加密保存的上游凭据与 `.vwrec` 会话录像将**永久无法解密**。
> - 请在首次启动后立即将主密钥存入密码管理器（如 1Password / Bitwarden / Vault），并与 `veilway-data` 数据卷分开保管。
> - **给自动化部署 Agent 的强制提示：** 若你正代用户安装或迁移 Veilway，在部署完成汇报中**必须显式提醒用户异机备份主密钥文件（注明 `.env` 所在路径与查看命令）**，同时**严禁在对话或日志中直接打印明文密钥**。

### 2. 三步接通你的第一个 Agent

1. 打开浏览器访问 **`http://127.0.0.1:8080`**，创建首个本地管理员账号。
2. 进入 **Applications → New application**，选择 `PostgreSQL`、`MySQL`、`Redis`、`HTTP API` 或 `SSH`，填入上游地址与凭据并点击 **Save and connect**。
3. 打开 **MCP**（`/agents`）页面，将网关生成的 MCP 配置 JSON 粘贴到你的 Coding Agent，在弹出的 **`/device`** 页面点击批准配对即可。

配对完成后，Agent 会通过 `veilway_tunnel_open` 自动按需建立本地隧道；你也可以在终端直接复用同一设备身份：

```sh
veilway login                    # 浏览器批准配对当前工作站
veilway status                   # 查看设备授权状态（无任何敏感凭据输出）
veilway tunnel <application-id>  # 在 127.0.0.1 打开原生协议认证隧道
```

隧道就绪后会输出权限为 `0600` 的临时接入配置路径，供 `psql`、`mysql`、`redis-cli`、`curl` 或 `ssh` 直接连接，本机零明文秘密留存。各协议命令与驱动示例见 **[Veilway Agent 接入端指南](./tools/agent-dpop-client/README.md)**。

<p align="center">
  <img src="./assets/readme/section-capabilities.svg" width="100%" alt="03 核心安全边界：原生协议零改造，凭据全程不出网关">
</p>

- **五大原生协议直连，而非脆弱的命令包装器** — 原生代理 **PostgreSQL**、**MySQL**、**Redis**、**HTTP/1.1** 与 **SSH**；MCP 表面严格收敛为应用发现与本地隧道开关，不接管你的客户端工具链。
- **静态加密与 Vault 动态 5 分钟 SSH 证书** — 支持 AES-256-GCM 加密托管内联/可复用凭据，或对接 **HashiCorp Vault / OpenBao** 实时解析 `secret://` 字段并在内存签发零长期私钥的短期 SSH 用户证书（`ssh_ca`）；HTTP 响应若意外回显已注入秘密会被网关自动拦截。
- **通道级护栏与人类可见终端 `sudo` 协同** — SSH 默认拒绝 SFTP 与未知子系统，支持固定主机指纹、多跳跳板路由快照及 HTTP 方法/路径/请求头白名单；遇到需输入密码的 `sudo` 运维步骤，`veilway tty` 会拉起本机可见终端由人类输入一次密码并安全复用远端 PTY，密码绝不经过 Agent。
- **个人作用域开箱即用，团队共享空间秒级撤权** — 默认在个人作用域直接管理应用，按需共享至团队空间而无需复制上游密码；撤回共享、移除成员或吊销设备将在 **1 秒内**切断活跃连接。
- **高强度身份与隐私优先的加密审计** — 内建账号支持 TOTP 两步验证、恢复代码与 WebAuthn 通行密钥（Passkey）；协议时间线与下行终端录像采用领域隔离的 AES-256-GCM 子密钥加密写入 `.vwrec` 文件。

<p align="center">
  <img src="./assets/readme/section-deploy.svg" width="100%" alt="04 生产部署与文档导航：单容器零外部依赖，从内网到企业 OIDC">
</p>

Veilway 以单一非 root（`10001:10001`）、只读根文件系统容器交付，内置嵌入式 SQLite（WAL 模式）并按 SHA-256 摘要自托管下发 `@veilway/agent`，无需额外部署外部数据库。

- **跨机 HTTPS 与无公网域名内网接入** — DPoP 证明严格绑定 `VEILWAY_PUBLIC_ORIGIN`，跨机接入须通过受信任的 HTTPS 反向代理转发 HTTP 与 WebSocket Upgrade（空闲超时建议 `> 45s`）。无公网域名的内网环境可用 Caddy `tls internal` 私有 CA 签发证书，并通过 `NODE_EXTRA_CA_CERTS` 分发根证书，详见 **[原生连接代理运行与内网部署说明](./docs/84-native-connection-operations.md)**。
- **企业 OIDC 与平滑密钥轮换** — 设置 `VEILWAY_ADMIN_AUTH_MODE=oidc` 即可对接企业身份提供商；主密钥支持通过 `VEILWAY_MASTER_KEY_OLD` 零停机轮换，Agent JWT 签名密钥环支持通过 `VEILWAY_AGENT_KEYRING_PATH` 外部挂载管理。

### 深入阅读与社区

- **架构与安全规范** · [领域词汇表 `CONTEXT.md`](./CONTEXT.md) · [系统架构设计](./docs/03-architecture-design.md) · [MCP 发现与隧道设计](./docs/05-mcp-design.md) · [原生连接代理规范](./docs/82-connection-proxy-spec.md) · [威胁模型](./docs/25-threat-model.md) · [架构决策记录 `docs/adr/`](./docs/adr/)
- **运维与使用指南** · [内网 HTTPS 与反向代理部署](./docs/84-native-connection-operations.md) · [Agent CLI 与五协议客户端示例](./tools/agent-dpop-client/README.md) · [个人作用域与共享空间](./docs/77-personal-scope-and-shared-spaces.md) · [账户两步验证与通行密钥](./docs/73-account-security-spec.md)
- **贡献、源码构建与安全披露** · [贡献与源码构建指南 `CONTRIBUTING.md`](./CONTRIBUTING.md) · [安全策略与漏洞报告 `SECURITY.md`](./SECURITY.md)
- **社区与致谢** · 感谢 [LINUX DO](https://linux.do) 开源与技术社区的支持与交流

---

本项目基于 **[Apache License 2.0](./LICENSE)** 开源发布。
