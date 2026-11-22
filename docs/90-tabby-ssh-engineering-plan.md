# Tabby SSH 借鉴工程规格、AI 审查与执行计划

> PostgreSQL 控制面存储相关段落已过时，见 [ADR-0023](adr/0023-sqlite-storage-and-proxy-boundary.md)。当前只维护 SQLite；旧 PostgreSQL 迁移、双库契约和实库验收要求不再适用，上游 PostgreSQL 原生代理继续保留。

日期：2026-11-21 · 状态：**`completed`（2026-11-22）** · 本地 Tracker 入口：[`spec.md`](../.scratch/tabby-ssh-improvements/spec.md)

本文面向**后续负责 Review 与逐票实施的 AI Agent**，将 [Tabby 与 russh-napi SSH 调研](89-tabby-ssh-research.md) 中经过源码去重验证的 P0–P2 增量改进收敛为可审查、可执行、可验收的权威工程规格与任务拆解。**规划阶段以源码、上游 PR 和既有契约为依据。实施结果和实测证据记录在对应票据。**

## 阅读、审查与执行总入口

| 角色 / 场景 | 首选入口文档 | 说明 |
| --- | --- | --- |
| **AI 执行主入口（Spec + Tickets）** | 本文 + [`.scratch/tabby-ssh-improvements/spec.md`](../.scratch/tabby-ssh-improvements/spec.md) | 按 `issues/01`–`06` 依赖前沿领取 `ready-for-agent` 票据并核对验收命令 |
| **上游对比事实与负面教训** | [89-tabby-ssh-research.md](89-tabby-ssh-research.md) | 固定提交 `Eugeny/tabby`（`467ce8ebfa467fb88cf6d154c9a5891e3d3647f0`，MIT）与 `Eugeny/russh-napi`（`4b226eaa3f12ca4f5435ee73a295f1c58e0a9ad1`，Apache-2.0）对照及八大反面教训 |
| **原始归档与证据索引** | [`.scratch/tabby-ssh-research/README.md`](../.scratch/tabby-ssh-research/README.md) | 后端、交互、安全 3 份证据分报告、115 份归档上游源码、13 条 PR diff 与哈希快照 |
| **已交付 SSH 基线（勿重复造轮子）** | [88-ssh-setup-flow-verification.md](88-ssh-setup-flow-verification.md) · [89-routed-ssh-setup-and-recovery.md](89-routed-ssh-setup-and-recovery.md) | 已落地直连/代理/最多四跳自动发现、原地新建凭证、KEX `AbortableStream` 取消租约、`credential_status_revision` 事务锁、即时 `ConnectionStage` 聚焦与原地重试 |
| **领域词汇、ADR 与 Tracker 规范** | [CONTEXT.md](../CONTEXT.md) · [ADR-0013](adr/0013-ssh-first-use-host-trust.md) · [ADR-0022](adr/0022-native-connection-sessions.md) · [issue-tracker.md](agents/issue-tracker.md) · [triage-labels.md](agents/triage-labels.md) · [domain.md](agents/domain.md) | 保持产品术语、`exec`-only 原生会话边界与管理员首次信任模型一致 |

---

## 1. 面向 AI 的 Review 与执行规程

### 1.1 Review 规程（建议分 Spec 与 Standards 两轴执行）

另一位 AI 在审查本规格或审查后续 PR/实现前，须核对以下四项：

1. **基线去重核对**：确认所有候选任务不重复实现 [88-ssh-setup-flow-verification.md](88-ssh-setup-flow-verification.md) 与 [89-routed-ssh-setup-and-recovery.md](89-routed-ssh-setup-and-recovery.md) 已交付能力（`discover_ssh_route`、表单原地凭证创建与自动绑定、`AbortableStream` KEX 取消、`credential_status_revision` 检查锁、`ApiError` `details.connection`、`fixConnection` 字段聚焦）。
2. **领域与 ADR 一致性核对**：
   - 不得引入运行期全局/空间 `known_hosts` 覆盖逐应用 pin，或绕过 `expected_config_version`（[ADR-0013](adr/0013-ssh-first-use-host-trust.md)）。
   - 不得引入 PTY、SFTP、反向通道转发（`x11` / `forwarded-tcpip` / `agent-forward`）或客户端接触长期上游凭据（[ADR-0022](adr/0022-native-connection-sessions.md)、[CONTEXT.md](../CONTEXT.md#L124-L140)）。
3. **测试夹具兼容性核对**：[crates/veilway-transport/tests/credentials/api.rs](../crates/veilway-transport/tests/credentials/api.rs#L218) 存入 `"test"`、[crates/veilway-server/tests/credentials_unified.rs](../crates/veilway-server/tests/credentials_unified.rs#L787) 存入 `"private-key-canary"` 作为 `Keypair` 占位材料；Ticket 01 在 `CredentialData::validate` 增加的保存期拦截只能针对明确误贴的 `.pub` 公钥前缀，不得拒收上述集成测试占位夹具。
4. **八条架构红线核对**：执行前/Review 时对照第 4 节逐条确认零退化。

### 1.2 执行规程（遵循本地 Tracker）

1. 读取 [`.scratch/tabby-ssh-improvements/spec.md`](../.scratch/tabby-ssh-improvements/spec.md) 及待执行票据的完整内容（位于 `.scratch/tabby-ssh-improvements/issues/`）。
2. 仅领取满足 **`Status: ready-for-agent` 且所有 `Blocked by` 均已为 `completed`** 的票据。当前可领取票据见本地 Tracker 入口。
3. 开始实施前，将对应票据 `Status` 更新为 `claimed`；实施过程中优先遵循先补失败回归用例再修改实现（TDD），且**严禁在任何错误信息、日志或 `ConnectionFailure` 中泄露上游端点、凭据明文、口令或服务器 banner 原文**。
4. 运行该票列出的验证命令，将真实执行命令与观测结果追加到票据的 `## 验收证据`（必要时附 `## Comments`），再将 `Status` 更新为 `completed`。

---

## 2. 六项工程设计决策与代码落点（D1–D6）

### D1（对应 Ticket 01，P0）：SSH 认证协商无秘密诊断与私钥解码错误细分

- **现状缺口**：
  - [SshConnection::establish](../crates/veilway-connect/src/lib.rs#L388-L390) 仅判断 `if !auth.success()`，丢失 `russh::client::AuthResult::Failure { remaining_methods, partial_success }` 中的服务器广告方式与多因子部分成功标志。
  - [decode_private_key](../crates/veilway-connect/src/lib.rs#L156-L169) 与 [decode_encrypted_private_key](../crates/veilway-connect/src/lib.rs#L171-L197) 将 `.pub` 公钥误传与加密 OpenSSH 私钥缺口令均折叠为 `"SSH private key is invalid or requires a credential bundle"`；未加密私钥误填非空 passphrase 时命中 `!key.is_encrypted()` 误报 `"SSH encrypted key has unsupported encryption parameters"`。
- **设计要求**：
  1. **纯函数认证失败映射**：新增纯函数 `format_ssh_auth_failure(attempted: SshAuthentication, remaining_methods: &russh::MethodSet, partial_success: bool) -> String`（或静态枚举拼接），仅提取白名单 RFC 方法名（`publickey`、`password`、`keyboard-interactive`、`hostbased`），严禁回显服务端原始banner或用户名/秘密。当 `partial_success == true` 时明确提示服务器完成了首因子并要求追加 `remaining_methods`（提示 Veilway 当前无交互式 MFA 支持）；当服务器广告列表非空且不含所选方法时，显示服务器公布的后续方法。空列表使用通用认证失败提示，因为认证传输中断也可能产生空列表。
  2. **私钥解码枚举分类**：保留既有 `Kdf::Bcrypt { rounds: 1..=64, salt } if salt.len() <= 64` 封顶与 `tokio::task::spawn_blocking` DoS 隔离：
     - 先识别明确公钥格式（如 `PublicKey::from_openssh` 成功，或去空白后以 `ssh-ed25519 `、`ssh-rsa `、`ecdsa-sha2-`、`sk-ssh-`、`sk-ecdsa-` 开头），返回 `"SSH public key was provided instead of a private key"`；
     - 保留现有无口令解码成功的格式，包括未加密 PuTTY PPK。解码失败后才根据 `PuTTY-User-Key-File-` 前缀提示导出 OpenSSH 私钥，或根据 `-----BEGIN ENCRYPTED PRIVATE KEY-----` 提示转换加密 PKCS#8；
     - 未加密链路解析失败时先试探 `PrivateKey::from_openssh(secret)` 若 `Ok(key)` 且 `key.is_encrypted()`，返回 `"SSH private key is encrypted and requires a passphrase credential bundle"`；
     - 已加密链路分支拆分 `!key.is_encrypted()` 与不支持 KDF 参数两类提示，前者返回 `"SSH private key is not encrypted; omit the passphrase"`（既有无口令解码可读的 PPK 或 PEM 亦适用）；同步检查 [decode_certificate](../crates/veilway-connect/src/lib.rs#L199-L250) 内嵌私钥路径一致性。
  3. **保存期公钥误贴护栏**：在 [CredentialData::validate](../crates/veilway-domain/src/credential.rs#L105-L127) 对 `Keypair.private_key` 仅拒绝明确的 `.pub` 公钥前缀（`ssh-ed25519 `、`ssh-rsa `、`ecdsa-sha2-`、`sk-ssh-`、`sk-ecdsa-`），保留既有集成测试占位夹具 `"test"` 与 `"private-key-canary"` 兼容性。

### D2（对应 Ticket 02，P0）：运行时隧道阶段透传与持久化 `Failed` 结构化诊断

- **现状缺口**：
  - 运行时隧道 [native_connection/ssh.rs#L385-L387](../crates/veilway-transport/src/native_connection/ssh.rs#L385-L387) 将 `connect(state, application)` 返回的一切 `DomainError` 统一 `.map_err(|_| "ssh_upstream_authentication_failed")`，导致代理失败、跳板失败、换钥拒绝或超时在连接审计中全部冒充认证失败。
  - [check_application](../crates/veilway-transport/src/applications.rs#L612-L616) 写入 `ApplicationConnectionState::Failed` 时仅保存截断 256 字符的 `message`，丢失 `ConnectionFailure { stage, jump }`；且 [ApplicationForm.vue#L686-L692](../web/src/features/applications/ApplicationForm.vue#L686-L692) 200 响应失败分支自构 `new ApiError('UPSTREAM_UNAVAILABLE', message, 502)` 未传 `details`。
- **设计要求**：
  1. 使用原生代理共享的纯映射 `upstream_failure_reason`，按 `error.connection.as_ref().map(|f| f.stage)` 返回对应的无秘密 `close_reason`。SSH 连接错误无阶段时记录 `ssh_upstream_failed`。绝对截止时间按当下步骤区分本地认证等待 `authentication_timeout`、上游等待 `upstream_timeout` 和审计写入 `audit_write_failed`。
  2. 在 [ApplicationConnectionState::Failed](../crates/veilway-domain/src/application.rs#L493-L497) 增加向后兼容字段 `#[serde(default, skip_serializing_if = "Option::is_none")] connection: Option<ConnectionFailure>`，并在 [check_application](../crates/veilway-transport/src/applications.rs#L612-L616) 写入 `error.connection.clone()`；核对 [persistence/applications.rs](../crates/veilway-persistence/src/applications.rs#L114) 既有 JSON 编解码与相关构造函数无破坏（旧记录缺 `connection` 时反序列化为 `None`）。
  3. 同步更新 [web/src/lib/api.ts#L414](../web/src/lib/api.ts#L414) 类型定义，并在 [ApplicationForm.vue#L686-L692](../web/src/features/applications/ApplicationForm.vue#L686-L692) 传递 `{ connection: checked.connection_state.connection }` 到 `ApiError` 第五个参数 `details`。重新打开 SSH 应用编辑时，从同一配置版本的已存失败状态初始化诊断。HTTP 200 兜底同样要求版本与本次保存一致，代理诊断定位到代理 URL 输入框。验收真实 HTTP 失败后重新读取详情并打开编辑，保留 200 失败兜底。目标算法重试若先确认 pin 不符、随后因无共同算法结束，应保留 `HostKey` 阶段，供 D5 使用。

### D3（对应 Ticket 03，P0）：`russh` 120s 空闲超时解耦、拨号超时对齐与零值 Keepalive 守卫

- **现状缺口**：
  - [ssh_client_config()](../crates/veilway-connect/src/lib.rs#L294-L299) 写死 `inactivity_timeout: Some(Duration::from_secs(120))` 与 `keepalive_interval: None`，与 [ConnectionLimits::for_application](../crates/veilway-transport/src/connection_budget.rs#L26-L37) 允许配置 `idle_timeout_seconds` 高达 `3600` 秒及由 `IdleActivity` 统一监管数据面空闲相冲突——合法的静默远端命令（如编译、备份、迁移）超过 120 秒无字节交换会被底层 `russh`（含跳板会话）强杀。
  - [ConnectionDialer](../crates/veilway-connect/src/lib.rs#L648)（`reconnect` `#L776`、`discover_ssh_host_key` `#L805`、`discover_ssh_route` `#L828`、`connect_ssh` `#L894`）全写死 `Duration::from_secs(30)`，截断了配置允许 `1..=60` 秒的 `connect_timeout_seconds`。
- **设计要求**：
  1. 提取 `ssh_client_config_with_timeouts(inactivity_timeout: Option<Duration>, keepalive_interval: Option<Duration>) -> client::Config`：显式对两项超时执行 `.filter(|d| !d.is_zero())`，确保传入 `Duration::ZERO` 时一律归一化为 `None`（规避 Tabby PR `#11340` 与 `russh 0.54.5` 的 `KeepaliveTimeout` 立即触发死循环）。保留默认控制面行为或由调用方显式传入预算。
  2. 使用 `ConnectionDialer::connect_ssh_for_tunnel`（`connect_ssh` 保留控制面行为），使运行时 [native_connection/ssh.rs#L58-L122](../crates/veilway-transport/src/native_connection/ssh.rs#L58-L122) 传入 `ConnectionLimits::for_application(app)` 的 `authentication`（`connect_timeout_seconds`，上限 60s）与 `idle`（`idle_timeout_seconds`，上限 3600s）。运行时空闲判定由 `IdleActivity` 承担，目标和跳板禁用重复的 `russh` 空闲计时。DNS、代理、跳板、目标和认证共用现有运行时绝对截止时间，禁止每次重试重新开始预算。控制面检查与发现保留现有默认边界。原生 SSH 的执行策略可以显式配置至 28,800 秒，已有策略值沿用。实际连接仍受会话寿命、空闲、设备授权与令牌到期约束。

### D4（对应 Ticket 04，P1）：RFC 4254 无 `ExitStatus` 的 `CHANNEL_CLOSE` 收尾与空数据帧守卫

- **现状缺口**：
  - [native_connection/ssh.rs#L538-L570](../crates/veilway-transport/src/native_connection/ssh.rs#L538-L570) 的 `relay()` 在远端进程持有 fd 或服务器遵循 RFC 4254 省略 `CHANNEL_EOF` 直接关闭通道导致 `reader.wait()` 返回 `None` 且尚未收到 `ExitStatus`/`ExitSignal` 时，直接返回 `"ssh_exit_unknown"`：跳过 `output.eof().await`、跳过 `serve()` 第 426 行 1 秒对等端排空循环、且未将 `upstream.running` 置 `false`（使 `UpstreamCommand::drop` 向已关闭通道发无效 `Sig::TERM`）。
  - 中途输出和结束时滤波后的空片段仍调用 `russh` 写入 API。锁定版 API 通过 `io::copy` 读取空切片，不会生成零字节数据帧。守卫用于跳过无效调用。
- **设计要求**：
  1. `relay()` 确认上游收到协议级 `CHANNEL_CLOSE` 时（由 `russh` 的 channel-close 回调关联到当前通道，单独的 `reader.wait() == None` 也可能来自传输中断）：置 `upstream.running = false`，若 `!eof_sent` 则补发 `output.eof().await`，并在 `serve()`（`L420-L431`）中允许在未发生传输异常的正常收尾下完成对等端 1 秒 close drain 后再记录最终 `close_reason`（含 `"ssh_exit_unknown"` 区分未收到退出码的关闭，继续保留未知业务结果）。另测上游传输掉线，保留异常审计原因。
  2. 在 `relay()` 发送 `output.stdout` / `output.stderr` 前加入 `if !bytes.is_empty()` 守卫；保留现有 `channel.split()` 与字节级 `SshOutputFilter` 自动机。

### D5（对应 Ticket 05，P1）：主机换钥 Saved vs Observed 并排对比更新、跳板快照复用与密钥文件读取

- **现状缺口**：
  - [ApplicationForm.vue#L242-L243](../web/src/features/applications/ApplicationForm.vue#L242-L243) 遇到 `ConnectionStage::HostKey` 仅把光标聚焦到指纹框，用户无法直接看清已保存指纹与远端当前返回指纹的差异。
  - [ApplicationForm.vue#L833-L899](../web/src/features/applications/ApplicationForm.vue#L833-L899) 的每个跳板卡片仍需手工填写 host/port/user/auth/credential/pin。
  - [CredentialEditorModal.vue#L277-L295](../web/src/features/workspaces/CredentialEditorModal.vue#L277-L295) 仅支持粘贴私钥，缺少从浏览器本地选择密钥文件读取并拦截 `.pub` 误传的交互。
- **设计要求**：
  1. **换钥并排对比更新（严禁 `"Accept just this once"`）**：在 `connectionIssue?.stage === 'host_key'` 的横幅操作区增加 `"Inspect & update host key"` 按钮。点击后按当前表单配置路线调用 `api.discoverApplicationSshHostKey`（若 `connectionIssue.jump` 指定跳板序号 `j`，则仅以 `jump_hosts[0..j-1]` 前缀路线探测第 `j` 跳），展示 **Saved fingerprint** vs **Observed fingerprint** 并排对比模态/面板；请求省略被探测节点的 pin，并仅发送已固定身份的前缀及其凭证绑定。确认绑定探测时的端点、路线和配置版本，路线变更后重新探测。管理员确认后只更新对应目标或跳板 pin，并带 `expected_config_version` 提交保存与重检。
  2. **跳板快照复用**：在每个 SSH 跳板 `<fieldset>` 增加 `"Fill from existing SSH application"` 下拉/按钮，读取当前个人空间已有启用中的 `ssh-tunnel` 应用（排除正在编辑的自身），以静态快照方式回填 `{ endpoint, user, authentication, credential_ref, host_key_sha256 }`（若存在 `cred_` 标准化逻辑与原应用匹配，严格只引用已存在启用凭证）。
  3. **前端密钥文件读取**：在 `CredentialEditorModal.vue` 的私钥/证书区域增加 `"Load from file"`（仅浏览器 `FileReader` / `file.text()` 内存读取，不落盘不上传原始文件名之外路径），读到 `.pub` 公钥前缀时即时拦截提示。

### D6（对应 Ticket 06，P1/P2）：应用复制（`Duplicate`）、严格 `user@host:port` 解析、`.ssh/config` 片段预填与跳板多算法重试

- **现状缺口**：
  - [ApplicationsPage.vue#L1182-L1234](../web/src/features/applications/ApplicationsPage.vue#L1182-L1234) 操作菜单无 `Duplicate` 入口。
  - 表单缺少 `user@host:port` 粘贴拆解与自动建议名，也缺少对用户粘贴的 `.ssh/config` 片段的快速预填。
  - 跳板机拨号 [crates/veilway-connect/src/lib.rs#L1029](../crates/veilway-connect/src/lib.rs#L1029) 传入 `None`，未像 `connect_pinned_target`（`L913-L948`）那样支持多公钥算法剔除重试，且未开启 `TCP_NODELAY`。
- **设计要求**：
  1. 新增纯前端工具 `web/src/lib/ssh-input.ts`（新建模块）：
     - `parseSshAuthority(raw)`：参照 [`http-base-url.ts`](../web/src/lib/http-base-url.ts#L2-L38) 严格解析 `user@host:port`、`[::1]:2222`、`user@[2001:db8::1]:22` 及可选 `ssh://` 前缀；校验端口 `1..=65535`，拒绝无括号裸 IPv6 带端口歧义与空 Host。在 Host 输入框粘贴含 `@` 或 `:port` / `ssh://` 时自动拆填，并在用户未手动修改应用名称前按模板实时建议名称。
     - `parseSshConfigSnippet(text)`：仅在浏览器内存解析用户显式粘贴的 `.ssh/config` 文本（`Host`、`HostName`、`User`、`Port`、逗号分隔及链式 `ProxyJump` 最多展开 4 跳），使用 `Map` 存放别名并用 `visited` 集合判环。支持明确的字面别名与 `ProxyJump none`。重复或条件匹配的 `Host`、以及逗号列表与跳板自身链式声明并存时显式提示不支持，避免静默改变路线；明确拒绝 `Include` 与 `ProxyCommand` 提示不受支持，**严禁接触本地磁盘或 `IdentityFile` 路径**。
  2. 在 `ApplicationsPage.vue` 为非共享个人应用增加 `Duplicate` 菜单项：打开新建模态并按值物化源配置，强制清空 `id` / `config_version` / 目标 `host_key_sha256`（使首次保存触发重新校验与新 pin），过滤已停用凭证，绝不复制 `ApplicationShare` 或个人分组归属，**不引入 Tabby `ConfigProxy` 运行期动态继承**。
  3. 在 `crates/veilway-connect/src/lib.rs` 将 `connect_pinned_target` 提取为通用 `connect_pinned_with_retry` 并复用于跳板拨号。每次握手重试通过已验证前缀获得新流，使用同一已解析地址快照及连接截止时间。覆盖第二跳切换算法和其他原生协议经跳板连接；在直连与代理建连后对 `TcpStream` 调用 `set_nodelay(true)`（需检查 `Agent`/客户端测试兼容并避免阻塞逻辑）。

---

## 3. 逐票拆分与依赖图

| 票据 | 优先级 | 主题 | Blocked by | 核心改动范围 | 可验证结果 |
| --- | --- | --- | --- | --- | --- |
| [01](../.scratch/tabby-ssh-improvements/issues/01-ssh-auth-and-key-diagnostics.md) | **P0** | SSH 认证方法无秘密诊断与私钥解析细分 | 无 | `veilway-connect`, `veilway-domain` | 区分 `publickey`/`keyboard-interactive`/`partial_success` 认证拒绝与 `.pub`、缺口令、多余口令、`.ppk` 报错，占位测试夹具不破坏 |
| [02](../.scratch/tabby-ssh-improvements/issues/02-runtime-stage-and-failed-state.md) | **P0** | 运行时隧道阶段透传与 `Failed` 状态结构化持久化 | [01](../.scratch/tabby-ssh-improvements/issues/01-ssh-auth-and-key-diagnostics.md) | `veilway-transport`, `veilway-domain`, `veilway-persistence`, `web` | 运行时 `close_reason` 反映真实阶段；`check_application` 失败刷新页面与 200 失败兜底仍保留 `stage`/`jump` |
| [03](../.scratch/tabby-ssh-improvements/issues/03-ssh-timeouts-and-keepalive-guard.md) | **P0** | 解耦 120s 空闲超时、对齐拨号上限与零值 Keepalive 守卫 | 无 | `veilway-connect`, `veilway-transport` | 静默超过 120s 的远端任务在配置的 `idle_timeout_seconds` 内不断开；`Duration::ZERO` 被归一化为 `None` |
| [04](../.scratch/tabby-ssh-improvements/issues/04-channel-close-eof-and-empty-frame.md) | **P1** | RFC 4254 无退出码直接 `CHANNEL_CLOSE` 收尾与空帧守卫 | [02](../.scratch/tabby-ssh-improvements/issues/02-runtime-stage-and-failed-state.md) | `veilway-transport` | 服务器省略 `ExitStatus`/`CHANNEL_EOF` 直接 close 时正常发送 `output.eof()`、排空、置 `running=false` 并释放 `Permit` |
| [05](../.scratch/tabby-ssh-improvements/issues/05-host-key-rotation-and-jump-snapshot.md) | **P1** | 主机换钥 Saved vs Observed 并排更新、跳板快照复用与密钥读取 | [02](../.scratch/tabby-ssh-improvements/issues/02-runtime-stage-and-failed-state.md) | `web` | `host_key` 失败横幅可探测并排对比旧/新指纹后 CAS 更新；跳板可从已有个人 `ssh-tunnel` 填充静态快照 |
| [06](../.scratch/tabby-ssh-improvements/issues/06-duplicate-quick-parse-and-jump-retry.md) | **P1/P2** | 应用复制、严格 `user@host:port` 与 `.ssh/config` 预填、跳板多算法重试 | [05](../.scratch/tabby-ssh-improvements/issues/05-host-key-rotation-and-jump-snapshot.md) | `web`, `veilway-connect` | 复制不带 `id`/share/目标 pin；IPv6 与多跳 `.ssh/config` 解析正确且拒 `ProxyCommand`/`Include`；跳板支持多密钥算法重试 |

```mermaid
flowchart TD
    T01["01 P0: 认证协商与私钥诊断细分"] --> T02["02 P0: 运行时 close_reason 与 Failed 状态结构化"]
    T02 --> T04["04 P1: CHANNEL_CLOSE 无退出码收尾与空帧守卫"]
    T02 --> T05["05 P1: 换钥 Saved vs Observed 对比与跳板快照"]
    T05 --> T06["06 P1/P2: Duplicate / 严格解析 / 跳板重试"]
    T03["03 P0: 120s/30s 超时解耦与零值 Keepalive 守卫"]
```

---

## 4. 强制架构护栏（来自 Tabby 与 `russh-napi` 的八条不可退化红线）

每张票在进入 `completed` 前，执行或 Review AI 必须逐条自检：

1. **禁止弱隔离连接池**：不引入无完整凭据/策略维度与无版本撤权复核的 SSH 连接池（Tabby `SSHMultiplexerService` 导致跨标签页 `agentForward` 策略串用与 `refCount` 泄漏）。
2. **禁止跳板环路回退**：保留 [ConnectionRoute::validate](../crates/veilway-domain/src/connection.rs#L189-L231) 4 跳上限与 [prepare_inner](../crates/veilway-connect/src/lib.rs#L732-L751) 解析后端点去重；前端 `.ssh/config` 解析同样强制 `visited` 防环。
3. **禁止破坏 `Permit` 与实时撤权**：保留 [connection_budget.rs](../crates/veilway-transport/src/connection_budget.rs#L14-L138) RAII `Permit`、`RoutedStream._jumps` 所有权与 [connection_lifecycle.rs](../crates/veilway-transport/src/connection_lifecycle.rs#L83-L158) 实时撤权监控。
4. **禁止信任降级与一次性放行**：禁止引入全局 `(host, port, type)` 覆盖、禁止 `"Accept just this once"` 或关闭主机校验；`ConnectionStage::HostKey` 仅允许显式核对后带 `expected_config_version` 更新。
5. **禁止前端/明文持久化秘密与破坏 AES-256-GCM**：禁止把秘密放入 URL/`localStorage`/非加密配置，保留 [credential_encryption.rs](../crates/veilway-persistence/src/credential_encryption.rs#L86-L253) AEAD。
6. **禁止命令行/临时文件明文暴露及自动删密**：禁止将密码/口令写入进程参数或临时文件，禁止认证失败后自动清空已保存凭证，接入端 [tunnel.mjs](../tools/agent-dpop-client/tunnel.mjs#L153-L194) 继续只持临时 Ed25519 密钥。
7. **禁止开放反向转发/PTY/SFTP**：保持 `exec`-only 网关声明（[native_connection/ssh.rs#L275-L304](../crates/veilway-transport/src/native_connection/ssh.rs#L275-L304)），禁止服务端 `accept` `x11` / `forwarded-tcpip` / `agent-forward` 或无鉴权 SOCKS5。
8. **禁止运行期动态继承与 Rust `Drop` 同步阻塞**：新增/复制一律按值物化（不引入 `ConfigProxy`）；连接清理保持 [Drop for SshConnection](../crates/veilway-connect/src/lib.rs#L495-L507) 非阻塞 `runtime.spawn`。

---

## 5. 验证命令与完成标准

Agent 范围只含现有原生代理与隧道管理，不能新增 SSH 执行 MCP/API。本文的执行循环参考仅用于协议与生命周期实现。

以下为逐票验证入口。实测结果和已知全仓失败见 [验收汇总](../.scratch/tabby-ssh-improvements/spec.md#验收汇总)。

- **Rust 领域与连接层**（Tickets 01, 02, 03, 06）：
  ```bash
  cargo test -p veilway-domain -p veilway-connect
  ```
- **Rust 持久层与传输层**（Tickets 01, 02, 03, 04；只验证 SQLite，PostgreSQL 控制面契约已退役）：
  ```bash
  cargo test -p veilway-persistence --test application_check_contract --test database_contract
  cargo test -p veilway-transport
  ```
- **Web 类型检查、Lint 与单元测试**（Tickets 02, 05, 06）：
  ```bash
  pnpm --dir web typecheck && pnpm --dir web lint
  pnpm --dir web test tests/unit/ssh-application-form.test.ts tests/unit/credentials.test.ts tests/unit/applications.test.ts tests/unit/connection-applications.test.ts
  ```
- **安全与无秘密回归断言**：所有新增错误文本与 `ApplicationConnectionState::Failed.connection` 序列化断言不得包含上游 host/IP、口令、私钥文本或服务端原始响应片段；`tunnel.mjs` / `ssh.rs` 输出限制或撤权中断用例不得把网关控制文本写入业务 `stdout`/`stderr`。
