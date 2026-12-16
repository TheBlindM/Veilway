# ADR-0026 一等连接会话模型、协议帧观察器与加密录制存储

日期：2026-12-15。状态：**accepted（已实现）**。

本决策演进并更新 [ADR-0022](0022-native-connection-sessions.md) 中“将原生连接生命周期拆分为多条 `audit_events` 记录、暂不采集协议活动”的初版实现；同时保留 ADR-0022 关于“前后端独立握手、认证后透明转发原生字节、不修改/不拒绝合法数据库驱动命令”的核心边界，以及 [ADR-0023](0023-sqlite-storage-and-proxy-boundary.md) 的单机 SQLite 控制面边界与 [ADR-0025](0025-keyring-rotation-and-vault-ssh-ca.md) 的主密钥无落盘轮换边界。

## 背景

1. **三表自连接的历史包袱**：初版原生连接代理把单条连接拆成 `started` / `established` / `ended` 三条伪造 `tool_name` 的 `audit_events` 行，列表和详情查询必须做 3-way self-JOIN 才能还原状态；HTTP 请求又在 `http.rs` 内维护局部 `Semaphore(32)`，与连接会话模型割裂。
2. **协议审计与回溯需求**：运维与小团队需要查看 Agent 在已授权连接上实际执行了哪些 SQL（含预编译语句、影响行数、报错与耗时）、Redis 命令、HTTP 请求（脱敏路径与状态）以及 SSH 命令/交互终端输出回放，但绝不能走 Warpgate MySQL 阻断式命令循环的老路（放弃二进制 prepared statements 兼容性）。
3. **安全与隐私边界**：
   - 交互式 SSH 终端录像若采集客户端上行击键流，会录下用户在 `sudo` 等关闭回显提示符下输入的明文密码；
   - 数据库旁路解析若在内存中缓存整帧数据包，遇到大 BLOB / `COPY` 会触发网关 OOM；
   - 队列满载时的语义（可丢弃观测 vs 严格背压阻断）必须由作用域策略明确配置，而非散落在各协议模块里隐式决定。

## 决策

### 1. 一等 `connection_sessions` 与 `session_recordings` 表
- 新增迁移 `0047_connection_sessions_and_recordings.sql`：
  - `connection_sessions` 以 `id`（连接会话 UUID）为主键，一条连接占一行，直接维护 `protocol`、`status`（`active` / `closed` / `failed` / `rejected` / `end_unknown`）、`started_at`、`established_at`、`ended_at`、`close_reason`、`duration_ms`、`bytes_in`、`bytes_out`、`activity_count`、`dropped_events`、`observer_degraded`、`has_recording`、`recording_bytes`、`recording_expires_at`；迁移自动回填历史 `audit_events` 连接记录。
  - 网关启动时将上次进程残留的 `active` 会话统一收敛为 `end_unknown`（`gateway_interrupted`），不再依赖缺失 `ended` 行推断。
  - `session_recordings` 独立记录每条连接下生成的活动流（`activity`）与每个 SSH 交互通道的终端录像（`terminal`）元数据、相对存储路径、加密主密钥指纹及过期时间。
  - 扩展 `workspace_log_policies` 统一承载作用域审计策略：`record_protocol_activity`、`record_terminal_output`、`backpressure_mode`（`best_effort` | `strict`）、`max_summary_bytes`（256–16384，默认 4096），与已有 `enabled`、`retention_days`、`minimum_role` 统一管理。

### 2. 流式加密录制存储（`.vwrec`）与统一背压 `SessionRecorder`
- 录制内容存放于 `<VEILWAY_DATA_DIR>/recordings/<session_id>/<recording_id>.vwrec`（目录 `0700`、文件 `0600`），不将大体积活动明细和终端录像正文写入 SQLite。
- 使用 `Keyring` 派生的独立域密钥（`Sha256("veilway:session-recording:v1:" || master_key)`）按条做 AES-256-GCM 逐帧加密（NDJSON 密文信封含 `v`、`kid`、`seq`、`n`、`c`），AAD 绑定 `workspace_id:session_id:recording_id:seq`，天然兼容 `VEILWAY_MASTER_KEY_OLD` 零停机轮换与崩溃断点恢复。
- `SessionRecorder` 在有界队列上实现统一背压策略：
  - `best_effort`：队满不阻塞数据面，原子递增 `dropped_events` 并在会话结束时落库；
  - `strict`：队满施加异步背压，写入失败或超时终止连接并记 `audit_write_failed`。
- `clean_store` 定期清理过期录制文件与元数据。

### 3. 数据面 `ObservedRelay` + `WireObserver` 架构
- 用支持 TCP 半关闭（`poll_shutdown`）与可选 `strict` 背压的 `ObservedRelay` 替代 `tokio::io::copy_bidirectional`。
- 数据面主干始终原样转发字节，不改包、不拒包；仅将每次读取到的明文 slice 同步喂给协议实现的只读 `WireObserver`（未启用审计时退化为零开销 `NoopObserver`）。
- 各协议观察器必须遵守三条铁律：
  1. **只读旁路**：绝不改变转发字节顺序或拒绝未知命令；
  2. **定长前缀缓冲 + 按帧长跳过**：超过 `max_summary_bytes` 的 payload 只计数跳过，内存恒定 O(1)；
  3. **失步自动熔断**：发现帧格式异常或状态失步时立即标记 `observer_degraded = true`、写入一条 `degraded` 活动记录，随后停止该连接解析并继续纯字节透传。
- 首期实现三类数据库观察器：
  - **MySQL**：解析 v4.1 包头与多包续传，跟踪 `COM_QUERY`、`COM_INIT_DB`、`COM_STMT_PREPARE` ↔ 下行 `PREPARE_OK(stmt_id)`、`COM_STMT_EXECUTE(stmt_id)`、`COM_STMT_CLOSE`、`COM_RESET_CONNECTION`，关联下行 `OK_Packet(affected_rows)` / `ERR_Packet(code, message)` 与耗时；
  - **PostgreSQL**：跟踪简单查询 `'Q'` 与扩展查询 `'P'`（Parse）/`'B'`（Bind）/`'E'`（Execute）/`'C'`（Close）映射，关联下行 `'C'`（CommandComplete）/`'E'`（ErrorResponse SQLSTATE）/`'Z'`（ReadyForQuery）与耗时；
  - **Redis**：流式解析 RESP2/RESP3 命令名、首参 key 与响应状态/耗时，对 `AUTH` / `HELLO` / `ACL` / `CONFIG` / `MIGRATE` 参数强制脱敏。

### 4. SSH 仅录下行终端输出与 HTTP 结构化活动
- **SSH**：复用 `SessionRecorder`——`Exec` 记录命令（截断）、PTY 标志、退出码/信号、输出字节与耗时；`Subsystem` 与端口转发记录名称/目标；交互 `Shell` **只录经过 `SshOutputFilter` 过滤后的下行 Output/Error 与 `WindowChange`**，绝不录制客户端上行原始击键，从架构根源杜绝录下 `sudo` 密码；后台接口同时支持前端结构化播放与标准 asciicast v2（`.cast`）导出。
- **HTTP**：`http.rs` 移除局部 `Semaphore(32)`，直接将 `method`、参数值脱敏后的 `path`、配置路由、认证类型、状态码、结果、字节数与耗时写入同一套 `SessionRecorder`。

## 后果

- 连接会话列表、详情、活动明细和终端回放彻底解耦出旧 `audit_events` 自连接模型；
- 五类原生协议共享统一的权限控制（`minimum_role`）、保留期清理、主密钥加密与背压治理；
- 原有 `audit_events` 仍用于 MCP 控制面/工具调用及连接预算拒绝等单点安全事件，不再承载长连接多阶段拼接。
