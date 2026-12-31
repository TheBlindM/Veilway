<p align="right">
  <a href="./README.md">English</a> · <strong>简体中文</strong>
</p>

<p align="center">
  <img src="./assets/readme/hero.svg" width="100%" alt="Veilway：让 AI 直接连你的数据库和服务器，但绝不把密码给它。">
</p>

<p align="center">
  <a href="./LICENSE"><img src="https://img.shields.io/badge/License-Apache_2.0-18181b.svg" alt="License: Apache-2.0"></a>
  <a href="https://github.com/TheBlindM/Veilway/actions/workflows/check.yml"><img src="https://github.com/TheBlindM/Veilway/actions/workflows/check.yml/badge.svg" alt="CI Check"></a>
  <a href="https://github.com/TheBlindM/Veilway/pkgs/container/veilway"><img src="https://img.shields.io/badge/GHCR-ghcr.io%2Ftheblindm%2Fveilway-2563eb.svg" alt="GHCR Package: ghcr.io/theblindm/veilway"></a>
  <a href="https://github.com/TheBlindM/Veilway/releases/latest"><img src="https://img.shields.io/badge/Release-v0.2.0-059669.svg" alt="Release v0.2.0"></a>
</p>

想让 Claude Code、Cursor 或 Codex 帮你查数据库、登服务器排障，又不敢把 `.env` 密码和 `~/.ssh` 私钥直接暴露给它？

**Veilway** 把所有密码和私钥锁在单个自托管容器里，只在本机 `127.0.0.1` 给 AI 开一个免密本地端口——**AI 照常用原生的 `psql`、`mysql`、`redis-cli`、`curl` 和 `ssh` 干活，但全程碰不到一个字的真实密码。**

- **一句话导入存量服务器** — 自动扫描本机 `OpenSSH`、`Termius`、`T-Shell`、`Tabby`、`FinalShell`、`WindTerm` 配置，密码全程不经过大模型，网页点一下完成入库。
- **防越权默认护栏** — 默认禁止 SFTP 拖文件；遇到 `sudo` 自动弹出本机终端让你本人输密码，密码绝不进 AI 上下文。
- **看得见、1 秒收得回** — 实时看清 AI 跑了哪条 SQL 和命令；团队共享免发密码，点一下 1 秒掐断连接。

<p align="center">
  <img src="./assets/readme/section-proof.svg" width="100%" alt="01 真实控制台与零泄密收编：实时盯盘每次连接，一句话收编存量终端">
</p>

<p align="center">
  <img src="./docs/assets/overview-live-feed.png" width="100%" alt="Veilway 总览拓扑与实时活动流：实时查看 Claude Code 与 Codex 执行的每一条 SQL 和 SSH 操作。">
</p>

**实时活动流** — 一眼看清哪个 AI 正在查哪张表、跑哪条命令，越权动作（如 SFTP 传文件）当场标红拦截。

<table>
  <tr>
    <td width="50%" valign="top">
      <img src="./docs/assets/ssh-onboarding-confirm.png" width="100%" alt="Veilway SSH 批量收编确认页：展示从 T-Shell 与 OpenSSH 盲扫暂存的服务器与共用密钥去重。">
      <br>
      <strong>一句话导入本机终端</strong> — AI 只看脱敏主机列表帮忙整理命名，你在浏览器一键确认导入。
    </td>
    <td width="50%" valign="top">
      <img src="./docs/assets/session-timeline-replay.png" width="100%" alt="Veilway SSH 终端录像回放界面。">
      <br>
      <strong>操作时间线与终端回放</strong> — 浏览器直接倍速回放 SSH 画面（只录屏幕输出，绝不录你的键盘输入）。
    </td>
  </tr>
</table>

<p align="center">
  <img src="./assets/readme/section-quickstart.svg" width="100%" alt="02 30 秒免克隆极速上手：一条 Docker 命令直拉启动，零外部依赖">
</p>

无需克隆代码、无需外部数据库、无需登录镜像仓库（你自己的电脑只需装有 **Node.js 22+**）。

### 1. 启动 Veilway

```sh
export VEILWAY_MASTER_KEY="$(openssl rand -hex 32)"
printf '请将主密钥存入密码管理器妥善备份: %s\n' "$VEILWAY_MASTER_KEY"

docker run -d --name veilway \
  -p 127.0.0.1:8080:8080 \
  -e VEILWAY_MASTER_KEY="$VEILWAY_MASTER_KEY" \
  -v veilway-data:/data \
  ghcr.io/theblindm/veilway:latest
```

> [!IMPORTANT]
> 若准备长期使用，请将 `VEILWAY_MASTER_KEY` 备份到密码管理器——主密钥丢失后无法解密已保存的凭据。

<details>
<summary><strong>生产环境部署：使用 Docker Compose（只读加固容器）</strong></summary>

```sh
mkdir veilway && cd veilway
curl -fsSLO https://raw.githubusercontent.com/TheBlindM/Veilway/main/compose.yaml

printf 'VEILWAY_MASTER_KEY=%s\n' "$(openssl rand -hex 32)" > .env
chmod 600 .env
docker compose up -d
```

启动后请将当前目录下的 `.env` 异机备份至密码管理器。

</details>

### 2. 三步连上你的 AI

1. 打开 **`http://127.0.0.1:8080`** 创建管理员账号。
2. 打开 **MCP**（`/agents`）页面，把配置 JSON 粘进 Claude Code / Cursor / Codex，在弹出的网页点击批准配对。
3. 对 AI 说一句 **“把本机终端里的 SSH 服务器导入 Veilway”**，或在 **Applications → New application** 添加数据库与接口。

配对后 AI 会自动按需打开本地隧道；你也可以自己在终端使用：

```sh
veilway login                    # 浏览器批准配对当前电脑
veilway tunnel <application-id>  # 在 127.0.0.1 打开本地免密隧道，供 psql / mysql / redis-cli / curl / ssh 直连
```

各协议命令行、各语言 SDK、`veilway onboard` 与 `veilway tty` 示例见 **[Agent 接入端指南](./tools/agent-dpop-client/README.md)**。

<p align="center">
  <img src="./assets/readme/section-capabilities.svg" width="100%" alt="03 方案对比与核心安全护栏：专为 AI Agent 打造，而非沉重的传统堡垒机">
</p>

| 接入方式 | 本机与大模型零明文密码 | 原生 `psql` / `mysql` / `ssh` 零改造 | `sudo` 桌面弹窗 & 默认禁 SFTP | 单容器开箱 + 团队 1 秒撤权 |
| :--- | :---: | :---: | :---: | :---: |
| **直接塞 `.env` 与 `~/.ssh`** *(含只读账号)* | 否 *(明文落盘易外泄)* | 是 | 否 | 否 *(离职需逐台改密)* |
| **命令包装型 MCP** *(`run_sql` / `exec`)* | 常明文写在 `mcp.json` | 否 *(废掉原生 CLI 与 ORM)* | 否 | 否 |
| **传统企业堡垒机** *(Teleport / JumpServer)* | 是 | 需重型专用客户端 | 无 Agent `sudo` 协同 | 多组件部署较重 |
| **Veilway** *(Rust 单容器 + 内置 SQLite)* | **是** | **是（`127.0.0.1` 原生直连）** | **是（`veilway tty` + 通道护栏）** | **是** |

- **五大原生协议直连** — 原生代理 **PostgreSQL**、**MySQL**、**Redis**、**HTTP/1.1** 与 **SSH**；MCP 只负责发现应用和开关本地隧道，不替代你顺手的客户端工具。
- **多终端零泄密 SSH 收编** — 本机盲扫 **OpenSSH**、**Termius**、**T-Shell**、**Tabby**、**FinalShell** 与 **WindTerm**，自动合并跳板与共用密钥；秘密经加密通道直传网关暂存，浏览器确认后才生效（[ADR-0030](./docs/adr/0030-zero-leakage-ssh-onboarding.md)）。
- **桌面 `sudo` 弹窗接力（`veilway tty`）与通道护栏** — SFTP 与端口/Agent 转发默认关闭；需要 `sudo` 密码时自动弹出本机可见终端由你输入一次，密码不进大模型上下文也不进日志。
- **加密凭据库与 Vault 5 分钟动态 SSH 证书** — 支持 AES-256-GCM 托管密码与密钥，或对接 **HashiCorp Vault / OpenBao** 实时签发无长期私钥的 5 分钟短期 SSH 证书（`ssh_ca`），并自动拦截意外回显秘密的 HTTP 响应。
- **团队共享空间与 1 秒撤权** — 不用再往微信/飞书群发测试库密码，一键共享给组员；撤回权限或吊销设备 **1 秒内**切断活跃连接。

<details>
<summary><strong>查看 SSH 通道护栏开关与 Vault 5 分钟证书配置界面</strong></summary>
<br>
<p align="center">
  <img src="./docs/assets/application-secretless-policy.png" width="100%" alt="Veilway SSH 应用转发与通道护栏策略：默认关闭 SFTP 文件传输，各转发通道独立可控。">
</p>
</details>

<p align="center">
  <img src="./assets/readme/section-deploy.svg" width="100%" alt="04 生产自托管与架构文档：单容器只读加固，从内网 HTTPS 到企业 OIDC">
</p>

Veilway 以单一非 root（`10001:10001`）、只读根文件系统容器运行，内置 SQLite（WAL 模式）并自托管下发 `@veilway/agent`，零外部数据库与 npm 仓库依赖。

- **跨机与内网 HTTPS 部署** — 跨机 ES256 DPoP 接入通过 HTTPS 反向代理转发 HTTP 与 WebSocket（空闲超时建议 `> 45s`）。无公网域名的局域网可用 Caddy `tls internal` 签发证书，详见 **[内网 HTTPS 与运行说明](./docs/84-native-connection-operations.md)**。
- **企业 OIDC、通行密钥与密钥轮换** — 内建账号支持 TOTP 两步验证与 Passkey 通行密钥，支持企业 OIDC（`VEILWAY_ADMIN_AUTH_MODE=oidc`）与主密钥在线轮换（`VEILWAY_MASTER_KEY_OLD`）。

### 文档与社区

- **架构与安全** · [领域词汇 `CONTEXT.md`](./CONTEXT.md) · [系统架构](./docs/03-architecture-design.md) · [连接代理规范](./docs/82-connection-proxy-spec.md) · [威胁模型](./docs/25-threat-model.md) · [零泄密 SSH 收编 `ADR-0030`](./docs/adr/0030-zero-leakage-ssh-onboarding.md) · [全部 ADR](./docs/adr/)
- **使用指南** · [内网 HTTPS 部署](./docs/84-native-connection-operations.md) · [Agent CLI 与五协议示例](./tools/agent-dpop-client/README.md) · [个人作用域与共享空间](./docs/77-personal-scope-and-shared-spaces.md) · [两步验证与通行密钥](./docs/73-account-security-spec.md)
- **贡献与安全披露** · [`CONTRIBUTING.md`](./CONTRIBUTING.md) · [`SECURITY.md`](./SECURITY.md) · 感谢 [LINUX DO](https://linux.do) 社区的支持与交流

---

本项目基于 **[Apache License 2.0](./LICENSE)** 开源发布。
