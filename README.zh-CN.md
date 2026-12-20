[English](README.md) | **简体中文**

# Veilway

**Secretless access gateway for AI agents — 面向 AI Agent 的零凭据原生协议访问网关。**

> Agents get access. Secrets stay behind.

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-0f172a.svg)](LICENSE)
[![CI Check](https://github.com/TheBlindM/Veilway/actions/workflows/check.yml/badge.svg)](https://github.com/TheBlindM/Veilway/actions/workflows/check.yml)
[![Container: ghcr.io/theblindm/veilway](https://img.shields.io/badge/GHCR-ghcr.io%2Ftheblindm%2Fveilway-2563eb.svg)](https://github.com/TheBlindM/Veilway/pkgs/container/veilway)

---

## 为什么需要 Veilway

当 Claude Code、Codex、Cursor、Windsurf 或自研 MCP Agent 能够直接查询真实数据库、调用内部 HTTP 接口并通过 SSH 排查服务器时，研发与运维效率会迎来质变。然而，如果把 `.env` 数据库密码、SSH 私钥或高权限 API Token 直接交给 Agent 工作区，一旦遭遇提示词注入（Prompt Injection）、上下文外泄或越权调用，长期凭据就会彻底失控。

**Veilway** 位于 AI Agent 与基础设施之间：Agent 通过 MCP 发现当前账号获准访问的应用，并在本机回环地址打开经密码学鉴权的本地隧道，直接使用未经修改的原生客户端（`psql`、`mysql`、`redis-cli`、`curl`、`ssh`）与各类语言驱动发起请求；而上游密码、API 令牌、SSH 私钥以及由 Vault / OpenBao 动态签发的短期 SSH 证书始终封存在网关内部，绝不进入模型上下文、环境变量或客户端磁盘。

---

## 产品速览

![Veilway 总览拓扑与实时活动流](docs/assets/overview-live-feed.png)
*实时网关数据流拓扑（Gateway Flow Map）与 SSE 实时活动流（Live Activity Feed），统一观测已登记设备在五种原生协议上的连接健康度及 `ok`、`blocked`、`error` 三态判定结果。*

![SSH 应用零凭据绑定与通道边界策略](docs/assets/application-secretless-policy.png)
*应用配置支持零凭据绑定（应用内联凭据或动态 5 分钟 Vault SSH CA 证书）与默认关闭的细粒度 SSH 通道开关（`Allow SFTP file transfer`、端口/套接字/Agent/X11 转发与命令字节透传策略）。*

![连接会话活动时间线与仅下行终端录像回放](docs/assets/session-timeline-replay.png)
*一等公民连接会话审计抽屉，同时支持脱敏协议活动时间线检索与浏览器端 SSH 交互终端回放（支持导出 asciicast v2 `.cast`），且严格仅录制下行输出、绝不采集客户端击键。*

---

## 工作原理

```mermaid
flowchart LR
  subgraph WS["Agent 工作站"]
    MCP["Coding Agent (MCP 客户端)"]
    CLI["原生客户端 (psql, mysql, redis-cli, curl, ssh)"]
    ADAPTER["@veilway/agent 本地回环隧道 (P-256 设备身份 + RS256 JWT + ES256 DPoP)"]
    MCP -->|"应用目录发现与隧道生命周期"| ADAPTER
    CLI -->|"127.0.0.1 临时监听端口"| ADAPTER
  end

  subgraph GW["Veilway 网关 (单容器 + /data 持久卷)"]
    AUTH["DPoP 逐请求校验与实时授权复核"]
    CRED["凭据注入与 Vault / OpenBao 动态 SSH CA"]
    POLICY["通道与 HTTP 边界护栏 (allow_sftp、转发开关、方法/路径/凭据回显拦截)"]
    OBS["只读旁路协议帧观察器 (WireObserver) 与仅下行 SSH 终端录制"]
    STORE["嵌入式 SQLite (WAL) + AES-256-GCM .vwrec + SSE LiveFeedHub"]

    AUTH --> POLICY --> CRED --> OBS
    OBS -.->|"非阻塞异步写入"| STORE
  end

  subgraph UP["上游基础设施 (直连 / 多跳 SSH 跳板 / HTTP 与 SOCKS 代理)"]
    PG["PostgreSQL"]
    MY["MySQL"]
    RD["Redis"]
    HTTP["HTTP / 内部 API"]
    SSH["SSH 服务器"]
  end

  ADAPTER <-->|"HTTPS / WSS"| AUTH
  CRED <--> PG
  CRED <--> MY
  CRED <--> RD
  CRED <--> HTTP
  CRED <--> SSH
```

---

## 核心能力

- **原生协议隧道，而非命令包装器** — 原生支持 **PostgreSQL**、**MySQL**、**Redis**、**HTTP/1.1** 与 **SSH** 五大协议。Agent 与开发者可直接使用标准 `psql`、`mysql`、`redis-cli`、`curl`、官方数据库 SDK 及 OpenSSH `ControlMaster` 连接本机回环端口；MCP 表面严格收敛于应用目录发现（`applications.list`、`applications.describe`）与本地隧道生命周期管理（`veilway_tunnel_open`、`veilway_tunnel_list`、`veilway_tunnel_close`）。
- **零凭据托管与动态 Vault SSH CA** — 支持通过 `VEILWAY_MASTER_KEY`（配合 `VEILWAY_MASTER_KEY_OLD` 实现零停机主密钥轮换）以 AES-256-GCM 加密保存**应用内联凭据**与可复用**凭证**，或接入平台管理员登记的 **HashiCorp Vault / OpenBao** **密钥后端**，按需实时解析 `secret://` 字段引用并在内存生成一次性密钥对签发 5 分钟短期 **动态 SSH 证书凭证**（`ssh_ca`，零长期私钥落盘）。HTTP 响应若意外回显已注入秘密，网关会在返回前自动拦截。
- **细粒度通道、路由与提权护栏** — SSH 默认关闭 `allow_sftp` 文件传输并对未知子系统采取默认拒绝（fail-closed），提供独立的本地端口、远程端口、Unix 套接字、`ssh-agent`、X11 转发与命令输出字节透传开关；支持固定 SSH 主机指纹、多跳 SSH 跳板路由快照与 HTTP 方法/路径/请求头白名单。面对非免密 `sudo` 多步特权运维，客户端 `veilway tty` 会拉起本机可见终端窗口由人类输入一次 `sudo` 密码并在同一持久远端 PTY 中复用票据，密码全程不经过模型上下文与审计日志。
- **实时活动流与隐私优先的加密录制** — 控制台通过 SSE 实时推送 `ok`、`blocked`、`error` 协议操作流；连接会话内部操作明细（SQL、预编译语句、脱敏 Redis 命令、脱敏 HTTP 请求、SSH 通道事件）与交互终端录像均使用领域隔离的 AES-256-GCM 子密钥流式写入 `.vwrec` 文件。SSH **终端录制**严格仅采集经凭据遮蔽后的下行输出与窗口尺寸变化，**绝不录制客户端上行原始击键**，支持网页倍速回放与 asciicast v2 `.cast` 导出。
- **账号绑定配对、个人作用域与共享空间** — 每台工作站基于本机 P-256 密钥对通过浏览器 `/device` 页面完成一次设备登记批准即可长期复用；用户登录后默认在**个人作用域**直接配置个人应用，按需通过**资源共享**将应用共享至一个或多个团队**共享空间**（不复制上游秘密），撤回共享、移除成员或撤销设备会在 1 秒内切断活跃隧道。内建 `local` 账户完整支持 TOTP **两步验证**、恢复代码与 WebAuthn **通行密钥**（Passkey），企业环境可选 `oidc` 模式。
- **零外部数据库依赖的单容器交付** — 以单一非 root（`10001:10001`）、只读根文件系统（`read_only: true`、`cap_drop: [ALL]`、`no-new-privileges`）加固容器交付，内置官方嵌入式 SQLite（WAL 模式）控制面存储，并由网关按 SHA-256 摘要自托管下发 `@veilway/agent` 接入端运行包。

---

## 30 秒快速体验（Docker Compose）

### 1. 生成主加密密钥并启动网关

克隆仓库（或下载 [`compose.yaml`](compose.yaml)），生成 32 字节十六进制 `VEILWAY_MASTER_KEY` 并启动服务：

```sh
git clone https://github.com/TheBlindM/Veilway.git
cd Veilway

printf 'VEILWAY_MASTER_KEY=%s\n' "$(openssl rand -hex 32)" > .env
chmod 600 .env

docker compose up -d
```

> **重要提示：** 请务必将 `.env` 中的 `VEILWAY_MASTER_KEY` 与 `/data` 持久卷（`veilway-data`）备份分开妥善保管。Veilway 绝不会把 `VEILWAY_MASTER_KEY` 写入 `/data` 磁盘卷；一旦丢失主密钥，已加密保存的凭据与 `.vwrec` 会话录像将无法解密。

### 2. 初始化管理员账号并创建应用

1. 在浏览器打开 **`http://127.0.0.1:8080`**，创建首个 `local` 管理员账号。
2. 进入 **Applications → New application**，选择协议类型（`PostgreSQL`、`MySQL`、`Redis`、`HTTP API` 或 `SSH`），填写上游地址与内联凭据（也可先在 **Settings** 登记 Vault / OpenBao 密钥后端），点击 **Save and connect** 完成连接校验。
3. 打开 **MCP**（`/agents`）页面，复制网关导出的 MCP 配置 JSON 到你的 Coding Agent（客户端机器需安装 **Node.js 22+**），并在浏览器 **`/device`** 页面批准设备配对请求。

### 3. 通过 CLI 或 MCP 打开原生隧道

完成配对后，Agent 可通过 `veilway_tunnel_open` 自动按需建立本地隧道，你也可以在终端复用同一设备身份手动连接：

```sh
# 拉起浏览器配对并等待当前账号批准
veilway login

# 查看本机已登记的设备身份元数据
veilway status

# 为获准访问的应用打开本地回环认证隧道
veilway tunnel <application-id>
```

隧道启动后会输出权限为 `0600` 的临时客户端配置文件路径（`client_config_path` 或 `ssh_config_path`），直接供 `psql`、`mysql`、`redis-cli`、`curl` 或 `ssh` 访问 `127.0.0.1` 临时端口，本机不落盘任何上游真实凭据。各协议详细命令与驱动示例见 [Veilway Agent 接入端指南](tools/agent-dpop-client/README.md)。

---

## 生产环境与自定义部署

### 可信 HTTPS 反向代理与无公网域名内网部署

由于 DPoP 证明严格绑定 `VEILWAY_PUBLIC_ORIGIN`，所有跨机器 Agent 接入（含企业内网/局域网）均须通过受客户端信任的 HTTPS 访问。生产部署时在 `.env` 中设置 `VEILWAY_PUBLIC_ORIGIN=https://veilway.example.com`，由反向代理将 HTTPS 与 WebSocket Upgrade 流量转发至网关回环端口 `127.0.0.1:8080`（空闲超时建议大于 45 秒）。

在没有公网域名的内网环境中，可使用 Caddy 内置私有 CA（`tls internal`）为固定内网 IP 或内网 DNS 名称签发证书：将 Caddy 根证书导入客户端浏览器信任库，并在 Agent / MCP 启动环境中配置 `NODE_EXTRA_CA_CERTS=/path/to/veilway-root.crt`。完整 Caddyfile 与验证步骤见 [原生连接代理运行说明](docs/84-native-connection-operations.md)。

### 企业 OIDC 与外部签名密钥环

- **企业 OIDC 认证（`VEILWAY_ADMIN_AUTH_MODE=oidc`）** — 配置 `VEILWAY_PUBLIC_ORIGIN`、`VEILWAY_OIDC_ISSUER`、`VEILWAY_OIDC_CLIENT_ID`、`VEILWAY_OIDC_CLIENT_SECRET` 以及 `VEILWAY_OIDC_ADMIN_SUBJECTS_JSON`（平台管理员 `sub` 列表 JSON 数组），即可对接企业身份提供商。
- **外部 Agent JWT 签名密钥环（`VEILWAY_AGENT_KEYRING_PATH`）** — 容器入口脚本默认在 `/data/agent-identity/keyring.json` 自动初始化并持久化 RSA 签名密钥对；生产环境可挂载权限为 `0600` 的外部密钥环 JSON 以自主管理多公钥平滑轮换。
- **主密钥零停机轮换（`VEILWAY_MASTER_KEY_OLD`）** — 将新生成的 32 字节主密钥设为 `VEILWAY_MASTER_KEY`，并将旧密钥（支持逗号分隔多个历史密钥）填入 `VEILWAY_MASTER_KEY_OLD`，历史凭据与加密录像即可平滑解密过渡。

### 从源码构建

```sh
# 构建本地容器镜像
docker build -t veilway:local .

# 或直接在本机编译前端静态产物与 Rust 发行版二进制（需 Node.js 24+、pnpm 11.22+、Rust 1.95.0）
pnpm --dir web install --frozen-lockfile
pnpm --dir web build
cargo build --release --locked -p veilway-server
```

---

## 文档导航

- **领域模型与架构设计**
  - [领域通用语言词汇表（`CONTEXT.md`）](CONTEXT.md)
  - [系统架构设计](docs/03-architecture-design.md)
  - [MCP 目录发现与本地隧道契约设计](docs/05-mcp-design.md)
  - [原生连接代理技术规范](docs/82-connection-proxy-spec.md)
  - [威胁模型与信任边界](docs/25-threat-model.md)
- **运维、身份与空间治理**
  - [原生连接代理运行说明与内网 HTTPS 部署](docs/84-native-connection-operations.md)
  - [Veilway Agent CLI 与各协议客户端指南](tools/agent-dpop-client/README.md)
  - [个人作用域与共享空间规范](docs/77-personal-scope-and-shared-spaces.md)
  - [本地账户安全、两步验证与通行密钥规范](docs/73-account-security-spec.md)
- **核心架构决策记录（`docs/adr/`）**
  - [ADR-0021：账号绑定的 Agent 访问模型](docs/adr/0021-account-bound-agent-access.md)
  - [ADR-0022：一等有状态原生连接会话](docs/adr/0022-native-connection-sessions.md)
  - [ADR-0023：嵌入式 SQLite 存储与代理边界](docs/adr/0023-sqlite-storage-and-proxy-boundary.md)
  - [ADR-0024：SSH 连接路由快照](docs/adr/0024-ssh-route-snapshots.md)
  - [ADR-0025：主密钥轮换与 Vault 动态 SSH CA](docs/adr/0025-keyring-rotation-and-vault-ssh-ca.md)
  - [ADR-0026：连接会话协议审计与加密终端录制](docs/adr/0026-connection-session-audit-and-recording.md)
  - [ADR-0027：应用内联凭据与原地提升](docs/adr/0027-inline-application-credentials.md)
  - [ADR-0028：SSH SFTP 通道策略与实时活动流](docs/adr/0028-ssh-sftp-policy-and-live-activity-feed.md)
  - [ADR-0029：开源 v0.1.0 产品边界收束](docs/adr/0029-open-source-v0-1-native-gateway-boundary.md)
- **社区贡献与安全披露**
  - [贡献者指南（`CONTRIBUTING.md`）](CONTRIBUTING.md)
  - [安全策略与漏洞报告（`SECURITY.md`）](SECURITY.md)

---

## 开源许可

本项目基于 [Apache License 2.0](LICENSE) 许可证开源发布。
