# Werbot 开源生态源码调研与 Veilway 查缺补漏对比

调研日期：2026-12-17。用途：对照 GitHub `werbot` 组织全部公开仓库的一手源码、官方文档与发布边界，结合 Veilway 当前代码库（`HEAD = ac2eb0c` 及工作区在途变更 `0048_inline_application_credentials.sql`），评估双方在基础设施无密访问、MCP 与 Coding Agent 治理、凭据后端、会话录制验真及客户端形态上的重合与路线差异，为当前主线加固与 [下一阶段通用 LLM / MCP / A2A 扩展](60-product-roadmap.md) 提供查缺补漏依据。

本次直接核查双方的固定提交源码，未运行外部项目二进制。鉴于 `werbot/werbot` 主体采用 `AGPL-3.0-only` 许可，Veilway 仅归纳公开架构概念、协议机制与安全威胁边界，**绝不复制或衍生任何 AGPL 代码实现**。

---

## 1. 核查版本、仓库矩阵与开源/商业边界

| 仓库 | 固定提交 / 版本 | 许可证 | 技术栈 | 核心定位与核查结论 |
| --- | --- | --- | --- | --- |
| [`werbot/werbot`](https://github.com/werbot/werbot) | `d63459bf8e7cd2b86254a00718d4152cdbd96781`（`v1.2.0`，2026-12-17） | 核心 [`AGPL-3.0-only`](https://github.com/werbot/werbot/blob/d63459bf8e7cd2b86254a00718d4152cdbd96781/LICENSE)；`sdk/`、`proto/`、`web/` 为 [`Apache-2.0`](https://github.com/werbot/werbot/blob/d63459bf8e7cd2b86254a00718d4152cdbd96781/README.md#L194-L196) | Go 1.27.5 + PostgreSQL + SvelteKit 5 + Astro | 面向人类与 AI Agent 的零信任基础设施访问网关（`werbot-server` 控制面/数据面 + `werbot` CLI）。 |
| [`werbot/werbot-app`](https://github.com/werbot/werbot-app) | `c134bb98b2ef3abbd58b37aab37e2626c533c782`（`v0.1.0`，2026-12-07） | [`MIT`](https://github.com/werbot/werbot-app/blob/c134bb98b2ef3abbd58b37aab37e2626c533c782/LICENSE) | Rust 1.90（`tao` + `wry` + `tray-icon`）+ 原生 HTML/JS | 包装 `werbot` CLI 的跨平台桌面托盘伴侣（macOS / Windows / Linux），管理多服务端登录、本地隧道与待审批通知；`v0.1.0` 尚无 MCP 管理能力。 |
| [`werbot/shade`](https://github.com/werbot/shade) | `8b7dd754fa345f96b006d3a08f20c9ab42cf318d`（2026-10-20，尚未发 tag） | [`MIT`](https://github.com/werbot/shade/blob/8b7dd754fa345f96b006d3a08f20c9ab42cf318d/LICENSE) | Go 1.27.1 + `modernc.org/sqlite` + Svelte | 面向 LLM Prompt 与 Coding Agent 的本机**可逆机密/PII 脱敏引擎**（Claude Code Hooks + 本机 Anthropic/OpenAI SSE 代理 + stdio MCP）。 |
| [`werbot/werbot-ee-releases`](https://github.com/werbot/werbot-ee-releases) | `1e81daf4485a3b56f169e5464e13740843169e34`（2026-12-16 初始化） | 商业发行仓库 | 发行归档与校验文件仓库 | 计划用于分发 `werbot-ee` 二进制与 Sigstore 签名包；截至核查当日刚建库，**尚无任何公开 Release 产物**。 |
| [`werbot/lime`](https://github.com/werbot/lime) | `1da75325133c8dd5bfb483677c4db1df65098c6a`（2025-12-18） | [`MIT`](https://github.com/werbot/lime/blob/1da75325133c8dd5bfb483677c4db1df65098c6a/LICENSE) | Go + Vue 3 | 独立单文件 Ed25519 License Key 服务，与 `werbot/werbot` 内置的离线授权校验器代码独立。 |

### 定位结论

1. **在目前已核查的开源项目中，`werbot` 是与 Veilway 产品形态重合度最高的直接同行**（此前 [02 开源竞品调研](02-open-source-competitors.md) 成文于 2026-09，尚未收录该项目）：二者均定位为自托管无密访问网关（“不把上游密码或长期私钥交给 Agent”），均同时覆盖 SSH、MySQL、PostgreSQL、Redis 与 MCP，均在近期落地了外部 Vault / OpenBao 实时解析、每次会话动态签发 5 分钟短期 OpenSSH 用户证书（`ssh_ca`）、Passkey + TOTP 人类认证以及结构化数据库活动日志与 `asciicast` v2 终端回放。
2. **两者的核心架构路线存在根本分野：**
   - **Werbot 走“企业级零信任 PAM 堡垒机 + 在线 L7 命令/SQL 语法树阻断代理”路线**：控制面强依赖 PostgreSQL（740 个迁移脚本），数据面通过反向 mTLS 隧道连接独立 `gateway` 池；网关在协议层内嵌 Bash、PostgreSQL（WASM `libpg_query`）、MySQL（TiDB Parser）、Redis、MongoDB、SFTP 解析器，用本地编译的 **Cedar** 策略引擎逐条判定放行、阻断或挂起等待 JIT 人工审批；AI Agent 被严格锁定在**无 PTY、无 stdin、无 SFTP 的只读基线**内，通过网关提供的 `ssh_exec` / `db_query` MCP 工具远程执行操作。
   - **Veilway 走“个人开发者与小团队开箱即用 + 100% 原生协议兼容本地隧道 + 旁路零阻断可观测”路线**：单 Rust 二进制 + SQLite 控制面（[ADR-0023](adr/0023-sqlite-storage-and-proxy-boundary.md)），内置零复制的个人作用域与共享空间模型（[ADR-0018](adr/0018-personal-scope-and-shared-spaces.md)）；不暴露 `ssh_exec` 类远程执行 MCP，而是由本机 `@veilway/agent` 打开带逐监听器临时凭据的回环端口供原生驱动直连（[ADR-0022](adr/0022-native-connection-sessions.md)），数据面采用 O(1) 定长前缀缓冲的只读 `WireObserver` 旁路审计（[ADR-0026](adr/0026-connection-session-audit-and-recording.md)），并通过可见终端接力 `veilway tty exec/attach` 安全支持真实运维高频的交互式 `sudo` 连续提权（[调研 92](92-agent-ssh-sudo-interaction-research.md)）。
3. **生态互补发现：** `werbot/shade` 切中了 Veilway 当前尚未覆盖的**“本机工作区 `.env`/代码机密/PII 发往云端大模型前的可逆占位符脱敏”**场景；而 `werbot/werbot` 的**上游 MCP 工具 Schema SHA-256 锁定（Tool Pinning）**、**录制分块哈希链 + Ed25519 封存验真**与**数据库只读账号权限自检**，均可在不破坏 Veilway 现有 ADR 边界的前提下高性价比吸收。

---

## 2. `werbot` 核心实现与边界核查（源码实证 vs 宣传口径）

### 2.1 `werbot/werbot` 的 OSS 与 Enterprise（`werbot-ee`）精确切分

`werbot/werbot` 通过 [`sdk/`](https://github.com/werbot/werbot/blob/d63459bf8e7cd2b86254a00718d4152cdbd96781/docs/sdk.md) 定义了冻结的 v1 编译期插件接口（21 个 sealed 宿主接口，由 [`scripts/sdk-apidiff.sh`](https://github.com/werbot/werbot/blob/d63459bf8e7cd2b86254a00718d4152cdbd96781/scripts/sdk-apidiff.sh) 做 CI 门禁），闭源 `werbot-ee` 在同一核心上静态链接 27 个私有 `ee/*` 模块，并用硬编码公钥 `werbot-2026-1` 离线校验 Ed25519 许可证令牌（[`internal/platform/license/license.go`](https://github.com/werbot/werbot/blob/d63459bf8e7cd2b86254a00718d4152cdbd96781/internal/platform/license/license.go#L40-L56)，过期宽限 14 天后保持策略强制执行 `Enforce=true`、仅冻结配置变更 `Configure=false`）：

- **确认为 100% 开源（OSS）的能力：**
  - **全部 10 种协议连接器**（[`docs/sdk.md` 明确声明](https://github.com/werbot/werbot/blob/d63459bf8e7cd2b86254a00718d4152cdbd96781/docs/sdk.md#L17) `sdk` 不提供连接器扩展点，连接器全部在开源核心）：`ssh`（含 SFTP v3 代理）、`telnet`、`tcp`、`udp`、`postgres`、`mysql`、`redis`、`mongodb`、`elasticsearch`、`mcp`（上游 Streamable HTTP MCP 代理）及无代码 `tcp`/`udp` Presets（[`internal/app/connectors.go`](https://github.com/werbot/werbot/blob/d63459bf8e7cd2b86254a00718d4152cdbd96781/internal/app/connectors.go#L1-L27)）。
  - **多副本高可用架构：** 单一 PostgreSQL 主库（`LISTEN/NOTIFY` 秒级失效广播 + `riverqueue/river` 事务队列，无 Redis/NATS 依赖）、出站 mTLS HTTP/2 ConnectRPC 网关池（`:8443`）、跨副本 TLS 1.3 流中继（`:8444`，[`internal/relay/bridge.go`](https://github.com/werbot/werbot/blob/d63459bf8e7cd2b86254a00718d4152cdbd96781/internal/relay/bridge.go)）以及网关本地 1 GiB 磁盘录制缓冲池 `spool` + S3 对象存储上传（[`docs/scaling.md`](https://github.com/werbot/werbot/blob/d63459bf8e7cd2b86254a00718d4152cdbd96781/docs/scaling.md#L13-L103)）。
  - **Cedar 策略与命令/SQL 分类器、单步/自动 JIT 审批與 Break-Glass、三类内置 SSH CA（User/Target/Host CA）、Vault/OpenBao `vault://`、三层 MCP 能力、录制 SHA-256 哈希链 + Ed25519 签名校验、Webhook/Syslog-mTLS/OTLP（OCSF 1.9.0）审计导出、以及 `--vnet` 用户态虚拟网卡。**
- **确认为商业专有（EE，[`sdk/license.go`](https://github.com/werbot/werbot/blob/d63459bf8e7cd2b86254a00718d4152cdbd96781/sdk/license.go) 共 20 个 feature key）的能力：**
  - 身份与协同：SAML 2.0、LDAP/AD、SCIM 2.0、OpenID Shared Signals（CAEP/RISC）、最多 10 步 N-of-M 审批链、PagerDuty 值班自动放行、Slack/Teams/Telegram 交互式按钮审批、Jira/ServiceNow 工单实时校验与自动关单回收。
  - 凭据与隐私：AWS/GCP/Azure/Conjur/CyberArk/Delinea 外部密钥库、云 KMS / PKCS#11 HSM 托管 CA 私钥、按会话动态创建/销毁数据库账号（`wb-<login>-<suffix>`）、会话结束自动改密、终端与数据库单元格实时 PII 脱敏/HMAC、浏览器双人监护会话门禁（Moderated Sessions）、S3 Object Lock WORM 与法务冻结。
  - 治理与 AI 辅助：90 天历史流量策略仿真回放、Splunk/Elastic/Sentinel/QRadar/Datadog 原生 Sink、定期权限复核活动、SOC2/ISO27001/PCI-DSS 证据报告、审批风险打分与会话 AI 摘要。
- **事实纠偏——仓库 Topic / 枚举存在但实际未实现（Roadmap）的能力：**
  - **无通用 HTTP / Web 内部应用代理：** [`docs/connectors.md`](https://github.com/werbot/werbot/blob/d63459bf8e7cd2b86254a00718d4152cdbd96781/docs/connectors.md#L9-L11) 明确标注 `http` 与 `operation` 会话类型及 `web` 入口仍在路线图上；当前 HTTP 协议流仅服务于专用的 `elasticsearch` 和 `mcp` 连接器。
  - **无 Kubernetes API 代理：** 尽管 GitHub Topics 带有 `kubernetes`，代码库中不存在 K8s API 反向代理或 `kubeconfig` 分发连接器，仅在 SSH `shellclass` 中识别 `kubectl` 子命令风险等级。
  - **无 RDP / VNC 远程桌面：** 虽定义了 `CategoryDesktops` 分类枚举，但 [`docs/connectors.md`](https://github.com/werbot/werbot/blob/d63459bf8e7cd2b86254a00718d4152cdbd96781/docs/connectors.md#L138-L140) 明确说明尚未实现 `guacd` 等外部重连接器适配器。
  - **不支持直连上游跳板链 / 出站代理链，也不支持 Redis Cluster / Sentinel：** 跨网段访问依赖在目标子网内部署 `werbot-server gateway` 节点（[`docs/gateway.md`](https://github.com/werbot/werbot/blob/d63459bf8e7cd2b86254a00718d4152cdbd96781/docs/gateway.md#L7-L10)），Redis 连接器仅支持单实例（[`docs/redis.md`](https://github.com/werbot/werbot/blob/d63459bf8e7cd2b86254a00718d4152cdbd96781/docs/redis.md#L73-L77)）。

### 2.2 在线协议命令拦截（Cedar + AST）的真实工程代价

Werbot 将每条操作归纳为 7 个统一风险等级（`read`、`write`、`destructive`、`privilege`、`secrets`、`egress`、`opaque`，解析异常一律 fail-closed 归入 `opaque`），在每个网关进程内编译为确定性 Cedar `PolicySet`（[`internal/policy/compile.go`](https://github.com/werbot/werbot/blob/d63459bf8e7cd2b86254a00718d4152cdbd96781/internal/policy/compile.go#L32-L67)、[`internal/gateway/authz.go`](https://github.com/werbot/werbot/blob/d63459bf8e7cd2b86254a00718d4152cdbd96781/internal/gateway/authz.go#L143-L144)）。源码揭示了这套机制的真实取舍：

1. **交互式 SSH Shell 无法在不牺牲终端语义的前提下逐命令鉴权：** 普通交互式 `ssh.shell` 同样**不解析击键流**；一旦配置 `TerminalRule` 开启 `mode = console`（`@obligation("console")`），网关不再分配远端交互 PTY，而是**在网关内存托管一个虚拟行编辑器 REPL**（[`internal/gateway/console/console.go`](https://github.com/werbot/werbot/blob/d63459bf8e7cd2b86254a00718d4152cdbd96781/internal/gateway/console/console.go#L56-L154)），每敲一行命令就在目标机新开一条关闭 `stdin` 的非 PTY `exec` 通道执行 `cd -- '<cwd>' || exit 1\n<line>`。结果是 `vim`、`top` 等全屏 TUI 与跨行环境变量（`export`、`alias`）全部失效。
2. **交互式 SSH 录像全量采集客户端上行 `stdin` 的隐私隐患：** 核查 [`internal/gateway/sshconnector/session.go`](https://github.com/werbot/werbot/blob/d63459bf8e7cd2b86254a00718d4152cdbd96781/internal/gateway/sshconnector/session.go#L77-L81) 第 78 行可见，网关直接执行 `_ = copyRec(stdin, cmd.stdin, live.Input)` 将客户端上行原始输入录制成 `.cast` 中的 `"i"` 事件——用户在交互式终端内敲入的 `sudo` 密码或数据库口令会被原样记入录像分块。
3. **数据库语法树代理的内存与驱动兼容性损耗：**
   - PostgreSQL 分类器通过 `wazero` 运行编译为 WASM 的 PG 17 `libpg_query`（[`internal/platform/sqlclass/pg/pg.go`](https://github.com/werbot/werbot/blob/d63459bf8e7cd2b86254a00718d4152cdbd96781/internal/platform/sqlclass/pg/pg.go#L15-L30)），每个数据库网关进程仅预热该解析器池就需额外占用 **290–700 MiB RSS**，且 `DO`、`CALL`、动态 `EXECUTE`、非 UTF-8 安全多字节编码均归为 `opaque`。
   - MySQL 分类器内嵌完整 TiDB SQL Parser（[`internal/platform/sqlclass/mysql/mysql.go`](https://github.com/werbot/werbot/blob/d63459bf8e7cd2b86254a00718d4152cdbd96781/internal/platform/sqlclass/mysql/mysql.go#L9-L20)），网关必须在每次登录、`USE` 及 `opaque` 语句后主动向后端注入额外查询读取 `sql_mode`、`character_set_client` 与 `SELECT DATABASE()` 防解析失步，且 `CALL`、`PREPARE`/`EXECUTE`、`XA` 均被标为 `opaque`。
   - MongoDB 代理伪装成单节点可写服务器响应 `hello`/`isMaster`（[`docs/mongodb.md`](https://github.com/werbot/werbot/blob/d63459bf8e7cd2b86254a00718d4152cdbd96781/docs/mongodb.md#L27-L40)），客户端被迫加 `directConnection=true`，**彻底丧失多文档事务与可重试写入（retryable writes）**。

### 2.3 `werbot` 在 MCP、Agent 安全治理与生态工具上的高价值设计

撇开重型 PAM 复杂度，`werbot` 代码库中有六项工程设计非常扎实：

1. **三层 MCP 架构与上游 MCP 工具 Schema SHA-256 锁定（Tool Pinning）：**
   - 除本地 `werbot mcp`（RFC 8693 Token Exchange 换取 1 小时 Agent Run 短期身份）和远端免安装 `<PUBLIC_URL>/mcp`（实现 RFC 9728 资源元数据、RFC 8707 Audience 绑定与防 SSRF 的 HTTPS URL `client_id` 元数据文档 CIMD，[`internal/mcpremote/mcpremote.go`](https://github.com/werbot/werbot/blob/d63459bf8e7cd2b86254a00718d4152cdbd96781/internal/mcpremote/mcpremote.go)）外，还提供代理第三方 MCP 服务的 **`mcp` 连接器**（[`internal/gateway/mcpconnector/`](https://github.com/werbot/werbot/blob/d63459bf8e7cd2b86254a00718d4152cdbd96781/internal/gateway/mcpconnector/)）。
   - 网关对上游 MCP 每个工具的 `description + 规范化 inputSchema` 计算 SHA-256 指纹做 TOFU 锁定（[`internal/inventory/toolpin.go`](https://github.com/werbot/werbot/blob/d63459bf8e7cd2b86254a00718d4152cdbd96781/internal/inventory/toolpin.go)）：**一旦上游工具描述或参数结构发生静默变更（防范提示注入型 MCP Rug-Pull），立即自动翻转为 `blocked` 并隐藏工具**，须管理员二次 MFA 确认后才恢复；同时对 Agent 会话强制剥离 `sampling`、`elicitation`、`roots` 能力并拦截服务端反向索要输入（[`docs/mcp-proxy.md`](https://github.com/werbot/werbot/blob/d63459bf8e7cd2b86254a00718d4152cdbd96781/docs/mcp-proxy.md#L80-L127)）。
2. **网关主动核验的 `agent_readonly` 数据库只读凭据槽位：**
   - 数据库资源强制区分人类 `primary` 凭据与 Agent 专用 `agent_readonly` 凭据；在允许 Agent 连接前及此后每 10 分钟，网关主动登录目标库查询系统权限表（PG 核查 `SUPERUSER`/`BYPASSRLS`/表写权限/`SECURITY DEFINER` 函数；MySQL 核查 `SHOW GRANTS` 与 `mandatory_roles`；Redis 核查 `ACL GETUSER` 仅含 `@read`），**一旦发现任何写权限即将状态置为 `has_write` 并对全部 Agent 熔断**（[`internal/gateway/readonly.go`](https://github.com/werbot/werbot/blob/d63459bf8e7cd2b86254a00718d4152cdbd96781/internal/gateway/readonly.go)）。
3. **Sponsor ∩ Agent 双重鉴权、连续 5 次拒绝自动暂停与可恢复紧急锁（Locks）：**
   - 每次 Agent 操作按人类发起人（Sponsor）和 Agent 身份跑两遍策略取交集（Sponsor 权限变更或离职在 2 秒内连带切断名下全部 Agent）；单次 Run 连续 5 次被策略拒绝自动暂停等待人工 `ResumeRun`；支持对单次 Run、单个 Agent、某用户全部 Agent 或全局 `all_agents` 施加可逆紧急冻结锁（[`docs/agents.md`](https://github.com/werbot/werbot/blob/d63459bf8e7cd2b86254a00718d4152cdbd96781/docs/agents.md#L170-L210)）。
4. **会话录制的 SHA-256 分块哈希链 + Ed25519 清单签名验真：**
   - 每个 gzip 录制分块从 32 字节全零创世值递推计算 `hash[seq] = SHA-256(prev || gz)`（[`internal/platform/hashchain/hashchain.go`](https://github.com/werbot/werbot/blob/d63459bf8e7cd2b86254a00718d4152cdbd96781/internal/platform/hashchain/hashchain.go)），会话结束由服务端汇总 `{"bytes", "chunks", "final_hash", "session_id"}` 并使用独立 **Ed25519 私钥签名**落库与写入 `manifest.json`（[`internal/session/signer.go`](https://github.com/werbot/werbot/blob/d63459bf8e7cd2b86254a00718d4152cdbd96781/internal/session/signer.go)）。每次回放或调用 `Verify` RPC 时从头复算完整分块链并验签，精确识别中间篡改、分块缺失与**尾部截断**（[`internal/session/verify.go`](https://github.com/werbot/werbot/blob/d63459bf8e7cd2b86254a00718d4152cdbd96781/internal/session/verify.go#L40-L94)）。
5. **`werbot-app` 的极轻量纯 Rust 托盘架构：**
   - 不依赖完整 Tauri 运行时或前端打包链，直接基于 `tao` + `wry` + `tray-icon` 嵌入原生 HTML/CSS/JS（[`werbot-app/Cargo.toml`](https://github.com/werbot/werbot-app/blob/c134bb98b2ef3abbd58b37aab37e2626c533c782/Cargo.toml#L9-L33)），支持关闭弹窗即卸载 WebView 释放内存的 `Lightweight mode`，后台仅保留极低开销的 Rust 线程维护本地隧道与状态轮询。
6. **`werbot/shade` 的本机 LLM 可逆占位符脱敏管线：**
   - 内置 **48 条规则**（39 条默认启用、9 条 PII/高熵可选，支持导入 `gitleaks.toml`，[`shade/internal/rules/builtin/`](https://github.com/werbot/shade/tree/8b7dd754fa345f96b006d3a08f20c9ab42cf318d/internal/rules/builtin)），以 `HMAC-SHA256(key, type || 0x00 || value)` 做免解密索引、AES-256-GCM 加密原值存入按 Git 仓库根目录隔离的 SQLite（[`shade/internal/crypt/crypt.go`](https://github.com/werbot/shade/blob/8b7dd754fa345f96b006d3a08f20c9ab42cf318d/internal/crypt/crypt.go)）。
   - 同时提供 Claude Code Hooks（`UserPromptSubmit` 粘贴机密阻断、`PreToolUse` 工具执行前还原、`PostToolUse` 工具输出脱敏）与本机 `127.0.0.1:8787` Anthropic/OpenAI 流式 HTTP 代理（自动改写 Hook 无法修改的用户/系统 Prompt，并用 64 字节尾部缓冲 `Flusher` 在 SSE 分片流上实时容错还原 `&lt;KEY_1&gt;` / 全角括号等变形占位符；遇到模型幻觉出的未知占位符默认 `fail_closed` 阻断执行，[`shade/internal/proxy/server.go`](https://github.com/werbot/shade/blob/8b7dd754fa345f96b006d3a08f20c9ab42cf318d/internal/proxy/server.go)、[`shade/internal/placeholder/flush.go`](https://github.com/werbot/shade/blob/8b7dd754fa345f96b006d3a08f20c9ab42cf318d/internal/placeholder/flush.go)）。

---

## 3. Werbot 与 Veilway 全维度对照表

表中 Veilway 依据当前 `main`（`ac2eb0c`，含 12 月合入的 [ADR-0025](adr/0025-keyring-rotation-and-vault-ssh-ca.md)、[ADR-0026](adr/0026-connection-session-audit-and-recording.md) 与 `fb3ebfb` 提权 TTY 接力）；在途未提交的 `0048` 内联凭据单独标注。

| 比较维度 | `werbot`（`v1.2.0` + `werbot-app` + `shade`） | `Veilway`（当前源码 `ac2eb0c`） | 对比判断 |
| --- | --- | --- | --- |
| **目标用户与部署成本** | 中大型团队/企业 PAM；需部署 PostgreSQL + Go 服务（支持多副本与独立内网 Gateway 池） | 个人开发者与小团队；单 Rust 容器 + SQLite（[ADR-0023](adr/0023-sqlite-storage-and-proxy-boundary.md)），二进制内嵌 SHA-256 校验的 `@veilway/agent` 包，零外部依赖 | **定位互补**：Veilway 首版交付与内网离线自包含体验显著更轻；Werbot 具备多节点水平扩展能力 |
| **多租户与资源共享模型** | 单层 Organization → Team → Role（`owner`/`admin`/`member`）+ 标签/端口 Binding | **默认个人作用域 + 按需共享空间 + 零复制资源共享**（[ADR-0018](adr/0018-personal-scope-and-shared-spaces.md)、`application_shares`） | **Veilway 更契合个人到小团队自然演进**，单人使用零组织配置心智负担 |
| **原生协议覆盖** | **OSS 10 种**：SSH（含 SFTP）、Telnet、TCP、UDP、PG、MySQL、Redis、MongoDB、ES、上游 MCP；**无通用 HTTP/REST 连接器** | **5 种一等原生隧道**：MySQL、PostgreSQL、Redis、**通用 HTTP/1.1（含凭据注入、mTLS 与回显熔断）**、SSH（含转发策略与 SFTP 透传） | **Veilway 领先通用 HTTP/内部 API 接入**；Werbot 多出 MongoDB、ES、任意 TCP/UDP 与上游 MCP 代理 |
| **跨网段路由与跳板** | 需在目标内网部署 `werbot-server gateway` 建立反向 mTLS 隧道；不支持网关直连多级 SSH 跳板或 SOCKS 链 | 网关原生内置 **HTTP/HTTPS/SOCKS5/SOCKS5+TLS 出站代理 + 最多 4 级有序 SSH 跳板链 + 路由快照复用 + DNS 防重绑定/云元数据 SSRF 封堵**（[`veilway-connect`](../crates/veilway-connect/src/lib.rs)） | **Veilway 在免额外部署内网 Agent 的跳板/代理环境优势明显**；异地无公网入站子网则适合反向 Gateway |
| **数据库数据面机制** | 在线 SQL/RESP/BSON AST 解析与 Cedar 逐条阻断/审批（高内存开销，限制存储过程/Lua/Mongo 事务） | 前后端独立握手认证 + **O(1) 内存只读 `WireObserver` 旁路提取 SQL/预编译语句/Redis 命令**，失步自动熔断降级不改包（[ADR-0026](adr/0026-connection-session-audit-and-recording.md)） | **刻意路线分歧**：Veilway 拥有 100% 原生驱动兼容性，但需靠上游只读账号兜底写风险 |
| **AI Agent 接入与执行面** | 暴露 `ssh_exec`、`db_query`、`propose_plan`、`request_access` 远程执行 MCP；客户端用 RFC 8693 换 1h Run 令牌；提供 `werbot agent run` SSH 包装器 | 拒绝 `ssh_exec` 远程执行 MCP（[ADR-0023](adr/0023-sqlite-storage-and-proxy-boundary.md)）；MCP 仅做应用发现与本机已认证回环隧道启停；**5 分钟 RS256 JWT + 逐请求 ES256 DPoP 持有证明** | Veilway 的逐请求 DPoP 防令牌窃取更严，且原生客户端生态兼容度更高 |
| **交互式 `sudo` 与终端治理** | 彻底禁止 Agent 使用 PTY/终端（`Stdin == nil`），强制要求服务器预配 `NOPASSWD:` 或独立账号 | 客户端内置持久 PTY 经纪人与原生可见终端接力（`veilway tty exec/attach`），人工一次无回显解锁复用远端 TTY `sudo` 票据，防 `pam_faillock` 与 `use_pty` 吞行（[`ssh-tty.mjs`](../tools/agent-dpop-client/ssh-tty.mjs)） | **Veilway 领先真实开发运维场景**，无需改造每台存量服务器的 `sudoers` |
| **密钥存储、Vault 与 SSH CA** | PG AES-256-GCM 轮换；内置自托管 User/Target/Host 三套 SSH CA（5 分钟短期目标证书 + `werbot host enroll`）；OSS 支持 Vault/OpenBao `vault://`（含网关无密 Workload JWT 与认证失败单次自动重拉取） | 主密钥绝不落盘 + `VEILWAY_MASTER_KEY_OLD` 零停机重加密；已支持 Vault/OpenBao `secret://`（Token/AppRole/K8s SA）与 **5 分钟动态 `ssh_ca` 短期证书及本地严格证书复核**（[ADR-0025](adr/0025-keyring-rotation-and-vault-ssh-ca.md)）；工作区在途支持应用内联凭据（`0048`） | 核心动态凭据能力已基本追平；Veilway 可借鉴**内置轻量自托管 SSH Target CA**（免装 Vault）与 **Vault Workload JWT / 轮换失败单次重拉取** |
| **会话录制隐私与防篡改** | `.cast` 与 `.querylog` 分块 gzip（支持 S3）；**内置 SHA-256 分块哈希链 + Ed25519 清单签名验真**；但 SSH `.cast` 录制上行 `stdin`（含潜在无回显密码）且静态分块本身未单独应用层加密 | 独立域密钥逐帧 **AES-256-GCM 加密 `.vwrec`**，支持 `best_effort`/`strict` 背压与 `.cast` 导出；**SSH 绝不录制上行 `stdin` 且先过凭据回显遮蔽**；但缺跨帧哈希链与 EOF 非对称签名（不防持钥者或尾部整行截断） | **隐私边界 Veilway 更优；防截断与密码学可验证性 Werbot 更完整**（极易互补） |
| **本机工作区机密防进 LLM** | 独立开源仓库 **`werbot/shade`** 实现 Claude Code Hooks + 本机 Anthropic/OpenAI SSE 代理可逆 `<TYPE_N>` 脱敏 | 网关具备单向输出遮蔽（MCP `projector`、SSH `SshOutputFilter`、HTTP 凭据反射阻断），**尚无针对本机文件/Prompt 发往云端 LLM 的可逆脱敏** | **Veilway 下一阶段进军 LLM Gateway 时的高价值补强方向** |
| **客户端形态** | Go 单文件 CLI（含 `--vnet` 虚拟网段、`ssh-config`）+ 纯 Rust `werbot-app` 桌面托盘 | Node.js 22+ 网关自托管自动更新 CLI/MCP 启动器（`@veilway/agent`）；**暂无桌面托盘应用与固定端口/SSH Include 辅助** | 可借鉴纯 Rust 轻量托盘提升团队成员日常人工连库/连 SSH 及 `sudo` 解锁通知体验 |
| **监控指标与审计外发** | OSS 内置 `/metrics` + Webhook / Syslog-mTLS / OTLP（OCSF 1.9.0 带哈希链）流式导出 | `/healthz`、`/readyz`、按需路由延迟探测与结构化 JSON stdout；**无 `/metrics` 端点与外部审计推送 Sink** | Veilway 需补齐基础 Prometheus `/metrics` 与轻量 Webhook/OTLP 审计导出 |

---

## 4. Veilway 查缺补漏建议清单

### 4.1 已形成差异化优势、应坚定保持的设计（切勿回退）

1. **坚持“原生客户端隧道 + O(1) 只读 `WireObserver`”，不改走在线 SQL/RESP 语法树阻断老路：** Werbot 为在线拦截数据库命令付出了数百 MiB WASM 内存、注入额外状态同步 SQL 以及牺牲事务/存储过程兼容性的高昂代价。Veilway 的 `ObservedRelay` 在保障 100% 驱动兼容的同时已实现完整 SQL/预编译语句/Redis/HTTP/SSH 活动审计（[ADR-0026](adr/0026-connection-session-audit-and-recording.md)），主线方向正确。
2. **坚持通用 `http-tunnel` + 响应凭据反射熔断，以及代理+4 级 SSH 跳板链：** 这两项是 Veilway 已完整落地而 Werbot 开源版至今缺失（`http` 仍处 Roadmap、跨网段必须部署反向 Gateway）的核心实用能力。
3. **坚持 SSH 交互式 `sudo` 可见终端接力（`veilway tty`）与“绝不录制上行 `stdin`”：** 既解决了个人与小团队存量服务器无 `NOPASSWD:` 的真实痛点，又从根源避免了类似 Werbot `sshconnector/session.go:78` 录下用户键入明文口令的合规风险。

---

### 4.2 P0：不突破现有 ADR 边界、高投入产出比的优先补漏项

1. **数据库应用的“只读权限预检 / Agent 读写凭据分离”防护（弥补不做 SQL 阻断的最小权限闭环）**
   - **问题缺口：** Veilway 把数据库读写控制交给上游账号权限，但当前一个数据库应用仅绑定单个凭据，且连接检测只验证“能否连通认证”。在个人配置或共享空间（[ADR-0019](adr/0019-simple-shared-space-permissions.md) 全员可用）中，开发者极易直接填入具备 `DROP`/`DELETE` 权限的主账号。
   - **补漏方案：** 在 MySQL / PostgreSQL / Redis 连接检测中增加**上游账号权限探测**（如 `SHOW GRANTS`、`has_database_privilege`/角色属性、`ACL GETUSER`）：控制台直观展示“只读账号 / 含写或高危权限”徽标，并允许应用勾选“强制要求只读上游账号（检测到写权限时拒绝向 Agent 开放）”或可选绑定独立的只读凭据槽位，无需在数据面解析阻断 SQL 即可兜住删库风险。
2. **`.vwrec` 录制流防尾部截断哈希链 + 会话封存签名（Tamper-Evident Manifest）**
   - **问题缺口：** 当前 [`session_recording.rs`](../crates/veilway-persistence/src/session_recording.rs) 使用逐行 AES-256-GCM + AAD 绑定 `seq` 并校验 `1..N` 连续递增，能检测无密钥篡改与中间删行，但**无法检测文件末尾被整体截断 N 行（或异常崩溃未封口 vs 人为删尾）**，也缺乏独立于对称主密钥的非对称验真证明。
   - **补漏方案：** 借鉴 Werbot `hashchain + signed manifest` 思路，在 `.vwrec` 每帧 AAD 中链入前一帧认证标签摘要（`prev_tag`），并在会话正常关闭时写入含 `total_frames`、`total_bytes`、`final_tag`、`close_reason` 的 `EOF` 封存帧（同时用网关 Agent 签名密钥或独立 Ed25519 审计密钥签名存入 `session_recordings`）。控制台回放页可直接展示“完整性已校验 / 异常中断未封口 / 检测到截断篡改”三态标识。
3. **SSH 应用独立的 `allow_sftp`（子系统白名单）策略开关与 SFTP 路径旁路观测**
   - **问题缺口：** [`ssh.rs`](../crates/veilway-transport/src/native_connection/ssh.rs) 已默认关闭 TCP/Unix/Agent/X11 四类转发，但对 `Subsystem` 请求（如 `sftp`）未设独立策略开关，且 `sftp` 通道不会经过 `SshOutputFilter` 脱敏，活动记录仅记下启动了 `sftp` 子系统而无文件级轨迹。
   - **补漏方案：** 第一步在 SSH 应用配置中增加显式 `allow_sftp`（默认可按需开启或关闭），防止“仅授权跑运维命令却连带放开整机 SFTP 批量拉取敏感文件”；第二步可参考 `WireObserver` 模式对 SFTP v3 增加只读定长帧头观察器，仅提取 `OPEN`/`REMOVE`/`RENAME` 操作与路径摘要写入 `SessionActivity`。
4. **设备与应用的“可逆紧急冻结（Freeze / Pause）”及连续拒绝自动冷却**
   - **问题缺口：** 目前凭证支持可逆的 `Enable/Disable`，但 `/devices` 对设备只有不可逆的 `Revoke`（吊销后必须重新走浏览器配对 `login --force`）。当开发者离开工位或发现某个编码 Agent 行为异常时，缺少一键暂停所有 Agent 访问、事后一键恢复的轻量化开关。
   - **补漏方案：** 为 `Installation`（设备）以及全局账号级 Agent 入口增加可逆的 `paused/frozen` 状态（复用现有的 `ConnectionAccess` `watch` 广播在 ~1 秒内切断在途隧道，解冻后免重新配对），并对短时间内连续触发鉴权/配额/路由拒绝的会话做自动冷却与明显告警。
5. **Vault / OpenBao 后端增强：轮换认证失败单次重拉取 + 网关无密 Workload JWT 认证**
   - **问题缺口：** 在非 Kubernetes 环境下，Veilway 连接外部 Vault 仍需在网关侧配置静态 Token 或 AppRole；且上游目标密码刚在 Vault 内轮换时，首次连接若遭遇上游认证错误尚未做针对性重拉取提示或单次无缝重试。
   - **补漏方案：** 复用 Veilway 既有的 `agent-keyring` 签名体系对外暴露只读 `.well-known/jwks.json`，即可签发网关自身 `sub = veilway:server` 短期 JWT 供 Vault/OpenBao JWT Auth 校验，消除静态 Vault 凭据；同时对 `secret://` 动态引用在收到明确上游认证失败码（如 PG `28P01`、MySQL `1045`、HTTP `401`）时支持有界（带冷却锁）单次重新解析重试。
6. **修正 `README.md` 与 12 月架构演进的口径偏差并收尾 `0048` 内联凭据**
   - **问题缺口：** [`README.md`](../README.md) 第 33 行（“原生协议流中的 SQL、命令……均不落盘”）与第 100 行（“默认 `.veilway` 自动创建 `master.key`”）仍停留在 11 月状态，与已合入的 [ADR-0025](adr/0025-keyring-rotation-and-vault-ssh-ca.md)（主密钥绝不自动落盘）和 [ADR-0026](adr/0026-connection-session-audit-and-recording.md)（加密 `.vwrec` 活动与终端录制）直接矛盾，需尽快同步文档说明并完成工作区在途的 `0048` 应用内联凭据提交。

---

### 4.3 P1：当前阶段（个人与小团队主线）体验与运维增强项

1. **纯 Rust 极轻量跨平台系统托盘伴侣（参考 `werbot-app` 的 `tao` + `wry` + `tray-icon` 路线）**
   - 小团队成员除了让 Coding Agent 连库，自己日常使用 TablePlus、DataGrip、终端连共享空间资源时，目前需手敲 CLI 并常驻终端。采用与 Veilway 同栈的纯 Rust + `wry`（开启关闭弹窗即销毁 WebView 的轻量模式），不仅能一键管理个人/共享空间本地隧道与固定端口，还能在 Agent 触发 `veilway tty` 等待人工输入 `sudo` 密码或隧道异常断开时第一时间弹出原生系统通知。
2. **基础 Prometheus `/metrics` 与轻量 Webhook / OTLP 审计外发**
   - 补充无高基数标签的 `/metrics`（活跃 `connection_sessions`、连接预算利用率、`SessionRecorder` 队列水位与 `dropped_events`、`observer_degraded` 计数、Vault 租约续期状态），并提供可选的 HMAC-SHA256 签名 Webhook 或 OTLP/HTTP 审计事件推送，解决本地 SQLite 审计超过保留期（1–90 天）清理后的长期归档需求。
3. **免外部 Vault 的“内置轻量自托管 SSH Target CA”选项**
   - 当前 Veilway 的 `ssh_ca` 动态 5 分钟证书依赖用户先自建外部 Vault / OpenBao（[ADR-0025](adr/0025-keyring-rotation-and-vault-ssh-ca.md)），对个人和小团队门槛较高。可复用已有的 `ssh_ca` 5 分钟短期证书签发与核验代码，允许网关直接管理一把受 `VEILWAY_MASTER_KEY` 保护的本地 Ed25519 SSH Target CA：用户在目标机 `sshd_config` 信任一行网关公钥后，即可彻底告别管理静态 SSH 私钥与密码。
4. **OIDC 会话周期性 IdP 状态复核（`idp.recheck`）与人类工具友好连接辅助**
   - OIDC 模式下增加后台定期令牌有效性复核，确保企业 IdP 禁用账号后能及时联动吊销 Veilway 会话及设备隧道；为 `veilway tunnel` 提供可选的本地端口偏好（`--port`）及只读隔离的 `~/.veilway/ssh_config` `Include` 片段导出，方便人类 GUI 客户端固定连接配置。

---

### 4.4 P2：面向下一阶段（通用 LLM / MCP / A2A 网关）的前瞻必选机制

对照 [产品阶段与后续扩展计划](60-product-roadmap.md) 中已确认的“通用 LLM、MCP、A2A 网关”下一阶段方向，建议直接将以下三项机制写入阶段规格：

1. **上游 MCP 服务代理的“工具 Schema / 描述 SHA-256 锁定（Tool Pinning）”与反向能力剥离**
   - 接入外部/第三方 MCP Server 时，网关必须对上游 `tools/list` 返回的每个工具描述与规范化 JSON Schema 做 SHA-256 指纹锁定（发生变更自动阻断并告警，防提示注入型 Rug-Pull），且对非交互 Agent 会话默认剥离 `sampling`、`elicitation`、`roots` 能力，阻断恶意上游 MCP 诱导模型采样或钓鱼索要用户输入。
2. **借鉴 `werbot/shade` 的“本机/边缘确定性 `<TYPE_N>` 可逆机密与 PII 脱敏代理”**
   - Veilway 现阶段保护的是“上游基础设施凭据不泄露给 Agent”，但开发者本机 `.env`、日志与数据库查询返回中的客户 PII / 业务密钥仍会经 Agent 发往云端 LLM API。在推进 LLM 网关（或增强 `@veilway/agent` 本地代理）时，引入**按项目作用域隔离的确定性 `<TYPE_N>` 占位符替换 + SSE 流式 64B 边界容错还原 + 未解析幻觉占位符 `fail_closed` 阻断**，可将 Veilway 的核心安全边界完整延伸到模型上下文出口。
3. **远端 `/mcp` 的标准 MCP OAuth 2.1 发现互操作（RFC 9728 / RFC 8707 / CIMD）**
   - 在保留高安全本机 DPoP 设备配对通道的同时，面向无本地 CLI 环境的云端托管 Agent 评估兼容 RFC 9728 受保护资源元数据与 RFC 8707 Audience 绑定的标准 MCP OAuth 2.1 接入流程。

---

### 4.5 明确不照搬的架构项（对照既有 ADR 边界）

| Werbot 做法 | Veilway 不照搬的依据 |
| --- | --- |
| 网关层内嵌 WASM/TiDB SQL 解析器在线阻断数据库请求 | 违背 [ADR-0022](adr/0022-native-connection-sessions.md) 与 [ADR-0026](adr/0026-connection-session-audit-and-recording.md)；破坏二进制预编译语句、大对象流与多文档事务兼容性，且大幅推高单机内存占用；应通过上游最小权限账号 + P0 只读预检解决。 |
| 向 Agent 暴露 `ssh_exec` / `db_query` 远程命令执行 MCP | 违背 [ADR-0023](adr/0023-sqlite-storage-and-proxy-boundary.md)；回环原生隧道能让 Coding Agent 直接复用成熟生态 CLI/ORM/调试工具，且配合 `veilway tty` 支持安全提权。 |
| 一刀切封禁 Agent 的 PTY / 交互式 `sudo` | 不符合个人开发者与小团队存量服务器运维现实；Veilway 客户端 `ssh-tty.mjs` 已在密码不触网、不进上下文的前提下解决该问题（[调研 92](92-agent-ssh-sudo-interaction-research.md)）。 |
| 在 SSH 终端 `.cast` 录像中采集客户端上行 `stdin`（`"i"` 事件） | 违背 [ADR-0026](adr/0026-connection-session-audit-and-recording.md) 隐私铁律；会直接录下 `sudo` 等关闭回显场景的明文密码。 |
| 现阶段引入 PostgreSQL 分区主库与多步 ITSM/ChatOps JIT 审批链 | 违背 [ADR-0023](adr/0023-sqlite-storage-and-proxy-boundary.md) 与 [ADR-0016](adr/0016-no-unified-approval-idempotency.md)；在聚焦个人与小团队开箱即用阶段属于过度设计，待未来明确规划多活集群或企业合规版时再独立评估。 |
