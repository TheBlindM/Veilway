# ADR-0028 SSH SFTP 通道开关与控制台实时活动流

日期 2026-12-20。状态：已接受并实现。关联决策：[ADR-0022](0022-native-connection-sessions.md)、[ADR-0026](0026-connection-session-audit-and-recording.md)；对照调研见 [Werbot 对比调研](../93-werbot-comparison-research.md)。

## 背景与既有决策边界

[ADR-0022](0022-native-connection-sessions.md) 早期约定 SSH `session` 通道上的子系统直接按字节转发，仅对端口、套接字、Agent 和 X11 转发提供应用级开关；[ADR-0026](0026-connection-session-audit-and-recording.md) 引入了被动协议旁路观察器（`WireObserver`）与加密 `.vwrec` 会话活动录制，明确不在 TCP/SSH 字节流内做正则阻断或有状态指令篡改。

在实际 Agent 运维场景中：

1. SSH 通道层缺少与端口转发对称的文件传输边界开关，导致只要授予 SSH 隧道，客户端即可默认调用 `sftp` 或未知子系统。
2. 控制台总览页（`Overview`）此前的近期流量列表仅按秒级轮询展示粗粒度连接打开/关闭记录，无法实时呈现高信号协议操作及网关边界拦截的三态结果。

## 决策

1. **保持原生协议 100% 兼容，不做流内 SQL/Shell 指令级 `allow/deny` 拦截**
   延续 [ADR-0026](0026-connection-session-audit-and-recording.md) 的旁路 `WireObserver` 边界：MySQL、PostgreSQL、Redis 和 SSH `shell`/`exec` 数据流不引入流内同步阻断或伪造协议错误帧，SSH 特权人工确认继续由客户端持久 `tty` 的 `sudo` 人工接力承担。

2. **修订 ADR-0022 的 SSH 子系统默认转发规则，引入 `allow_sftp`（默认关闭）与未知子系统 Fail-Closed**
   替代 [ADR-0022](0022-native-connection-sessions.md) 中“子系统默认无条件转发”的约定：
   - `ssh-tunnel` 应用配置新增布尔项 `allow_sftp`（默认 `false`，未配置该字段的存量应用同样按 `false` 处理）。
   - `allow_sftp = false` 时，网关在 SSH 通道层直接以 `SSH_MSG_CHANNEL_FAILURE` 拒绝 `sftp` 子系统请求，并向 `SessionActivityPayload::SshSubsystem` 写入 `outcome = "sftp_disabled"`。
   - 任何非 `sftp` 的未知 `RequestSubsystem` 请求无论 `allow_sftp` 取值一律在通道层拒绝（fail-closed），写入 `outcome = "subsystem_disabled"`。
   - 被策略禁用的端口、Unix 套接字、Agent 和 X11 转发请求同样在通道层拒绝并写入 `SessionActivityPayload::SshForwarding { outcome: Some("forwarding_disabled") }`。
   - 单通道策略拒绝不会断开同一 `ControlMaster` 复用连接上的其他正常并发通道，也不会污染已有正常通道的会话完成状态。

3. **基于旁路观测与边界审计投影控制台实时活动流（Live Activity Feed）**
   - 在持久化层维护有界非阻塞内存广播中枢（`LiveFeedHub`），仅在 `ActivityEmitter` 成功入队（遵循 [ADR-0026](0026-connection-session-audit-and-recording.md) 的 `strict` / `best_effort` 背压语义）、连接异常结束或控制面写入 `AuditEvent` 后发布实时活动项。
   - **高信号降噪**：保留 SQL 查询/执行、Redis 命令、HTTP 请求、SSH `exec`/`shell`/子系统/转发与网关边界拒绝，抑制 `Parse`/`Close`/`StmtClose`、成功的 `StmtPrepare`/`ResetConnection` 等底层协议握手帧，以及常规只读目录发现 MCP 调用。
   - **三态结果语义**：严格区分 `ok`（正常执行）、`blocked`（网关策略/通道开关/HTTP 路径方法与凭据回显/额度与吊销拦截）与 `error`（上游协议错误码、HTTP `4xx/5xx`、非零退出码或观察器降级）。
   - **隐私与 RBAC 对齐**：严格服从各空间的 `workspace_log_policies`；关闭录制或协议活动采集时保持 `NoopObserver`（零内存明文嗅探），跨空间聚合与单连接多路复用 SSE 流（`/api/v1/live-feed` 与 `/api/v1/live-feed/stream`）按空间动态校验成员身份及 `minimum_role`，权限不足时自动隐藏 `protocol_activity` 并降级为连接/拒绝元数据。
   - **冷启动回填与前端流控**：首屏合并内存环形缓冲与时间窗内的 `.vwrec` 解密活动、连接记录和 `AuditEvent`，客户端按确定性 `id` 去重，提供 50 条上限、120ms 节流合并、悬停暂停缓冲与原地会话时间线/终端回放弹窗下钻。
