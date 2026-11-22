# Veilway 服务更新与工程架构优化建议

日期：2026-11-21。状态：**设计参考与改进建议**。控制面只维护 SQLite，原 PostgreSQL 存储/迁移及 CI 建议已退役，见 [ADR-0023](adr/0023-sqlite-storage-and-proxy-boundary.md)。作为上游应用的 PostgreSQL 协议不受影响。

本文结合 Veilway 当前已落地的**原生连接代理（Native Connection Proxy）**重构代码，对照 [`zyycn/codex-proxy-rs`](https://github.com/zyycn/codex-proxy-rs) 的服务更新机制（`system_update`）及核心工程实践，梳理可落地的演进路线与具体改造点。

---

## 1. 背景与架构定位对比

根据 [ADR-0022](adr/0022-native-connection-sessions.md) 与 [连接代理重构规格](82-connection-proxy-spec.md)，Veilway 已移除独立的 `veilway-plugin` / `veilway-plugin-sdk` 外部插件运行时与协议 broker，全面收敛为**内建原生连接代理架构**：

- **Workspace 分层清晰**：根 [Cargo.toml](../Cargo.toml) 收敛为 10 个核心 crate（`veilway-domain`、`veilway-identity`、`veilway-policy`、`veilway-credential`、`veilway-connect`、`veilway-persistence`、`veilway-mcp`、`veilway-ssh`、`veilway-transport`、`veilway-server`）。
- **单进程多协议网关**：[veilway-server](../crates/veilway-server/src/main.rs) 单端口托管 Axum 控制面 API、SPA 静态页面（`web/dist`）、`/mcp`（HTTP + SSE）以及 `/api/v1/applications/{id}/tunnel`（WebSocket 隧道承载 MySQL / PostgreSQL / Redis / HTTP / SSH 原生流）。
- **内嵌客户端工具包分发**：[veilway-transport/build.rs](../crates/veilway-transport/build.rs) 在编译期将 `tools/agent-dpop-client` 打包为 `veilway-agent.tgz` 并通过 `include_bytes!` 嵌入二进制，由 [agent_runtime.rs](../crates/veilway-transport/src/agent_runtime.rs) 对外提供不可变摘要下载。

重构后，Veilway 与 `codex-proxy-rs` 在运行形态上高度一致——**都是单进程、单端口（Axum + 前端静态目录）、内置核心协议适配器、重度依赖长连接生命周期管理、面向开发者与小团队自托管的 Rust 网关**。`codex-proxy-rs` 在**长连接停机排空、工程化防腐测试、有损观测治理、自托管在线更新与回滚**方面的成熟设计，对当前 Veilway 具有极高的直接借鉴价值。

| 对比维度 | `codex-proxy-rs` | Veilway 当前现状 | 主要改进方向 |
| --- | --- | --- | --- |
| **优雅停机与长连接排空** | `ConnectionTracker` 广播退出信号，不等待存量长连接拖死退出，仅在预算内排空后台落盘 | `axum::serve().with_graceful_shutdown()` 等待在途 WS/SSE 退出，隧道最长寿命 900s~28800s，停机易被 `SIGKILL` 强杀 | **P0**：引入关闭信号广播唤醒活跃隧道与 MCP SSE，在退避窗口内完成 `connection.ended` 落盘 |
| **崩溃悬空会话收敛** | 异常重启后按租约 TTL / 启动代次收敛未结束记录 | `connection_audit` 将缺少结束事件的会话统一标记为 `end_unknown` | **P0**：引入网关 `boot_id` / 启动时间戳，区分“当前在线”与“崩溃中断（`interrupted`）” |
| **架构与迁移防腐** | `tests/architecture.rs`（`cargo metadata` + `syn` AST 校验 DAG）与 `.frozen-sha256` | 依赖约定与 SQLite 迁移依赖人工维护 | **P0**：引入 Workspace 依赖 DAG 测试、模块单向依赖检查与 SQLite 迁移冻结清单 |
| **客户端版本协同** | 数据面请求头校验客户端最低版本并拒绝过旧客户端 | 内嵌 `veilway-agent.tgz`，但隧道/MCP 入口尚未校验客户端版本或提示升级 | **P1**：注入编译期网关元数据，隧道/MCP 握手校验并协同提示更新 `veilway-agent` |
| **有损审计可观测性** | 观测队列 1/4 容量专留终态与失败记录；失败计数透出健康状态 | `AUDIT_WRITES`（32）与 `REJECTION_WRITES`（8）有界保护；`connection_audit_failures` 仅在日志采样打印 | **P1**：区分关键终态 `connection.ended` 与高频 `http.request` 配额，失败计数透出控制面健康状态 |
| **错误与诊断边界** | 三层错误边界 + `ErrorSource::with_cleanup` 保留清理错误 | `ApiError` 控制面信封已脱敏，但内部清理/回滚链缺少结构化关联 | **P1**：建立三层错误边界与多跳清理复合诊断链 |
| **自托管在线更新** | `system_update` 完整闭环（单飞缓存、交易式替换、磁盘指纹对账、`--restart-handoff`） | 仅支持 Docker Compose 拉取镜像重建 | **P2**：复用其四件套机制，补齐单机二进制一键在线升级与回滚能力 |

---

## 2. P0 级近期高优改进（投入小、收益高、直接解决现存隐患）

### P0-1：优雅停机时的活跃长连接隧道排空与 `connection.ended` 审计保底

#### 现状与隐患
1. 在 [crates/veilway-server/src/main.rs](../crates/veilway-server/src/main.rs#L174-L180) 中，服务端通过 `axum::serve(listener, app).with_graceful_shutdown(...)` 等待信号退出。
2. `axum::serve` 的优雅停机默认会**等待所有已接受的连接处理函数自然返回**后才结束 `serve` Future。
3. 然而在当前架构下，存在两类无限期/长周期持有的请求：
   - `/api/v1/applications/{id}/tunnel`（[native_connection.rs](../crates/veilway-transport/src/native_connection.rs#L514-L828)）：默认会话上限 `session_timeout_seconds` 为 900 秒（可配置高达 28800 秒 / 8 小时）；
   - `GET /mcp` SSE 事件流（[mcp_route.rs](../crates/veilway-transport/src/mcp_route.rs#L144-L160)）：持久监听 `watch_connection_changes()` 与 30 秒心跳。
4. 在 `native_connection::run` 与 `mcp_route::mcp_event_stream` 中，虽然都监听了 `state.store.watch_connection_changes()`，但 `DatabaseStore` 被 `AppState`（由 `Router` 持有）以及 `main.rs` 的 `cleanup` 任务共同持有。`axum::serve` 退出前不会释放 `AppState`，因此 `connection_changes` 通道在停机时**不会关闭**。
5. **后果**：只要仍有至少一条数据库/SSH 隧道或 MCP SSE 在线，收到 `SIGTERM` / `SIGINT` 后服务就会一直挂起，直到 Docker `stop_grace_period` 到期被内核 `SIGKILL` 强杀，导致活跃连接来不及写入 `{protocol}.connection.ended` 审计记录，也无法优雅通知下游客户端。

#### 改进方案（借鉴 `codex-proxy-rs` `gateway-host/src/serve.rs`）
1. **显式停机通知信号**：
   - 在 `AppState`（[state.rs](../crates/veilway-transport/src/state.rs)）或 `DatabaseStore` 中增加独立的停机信号（例如 `tokio::sync::watch::Sender<bool>` 或 `CancellationToken`）。
   - 在 `main.rs` 的 `shutdown_signal()` 触发时，立即广播停机信号：
     - `native_connection::run`（[native_connection.rs](../crates/veilway-transport/src/native_connection.rs#L811-L828)）的 `tokio::select!` 捕获到停机信号后，退出转发循环并以 `reason = "gateway_shutdown"` 走完 [native_connection.rs](../crates/veilway-transport/src/native_connection.rs#L833-L874) 的 `connection.ended` 审计持久化与 WebSocket 主动关闭；
     - `mcp_route::mcp_event_stream` 捕获停机信号后立即结束 SSE 流。
2. **有界排空预算**：为停机等待设置短时上限（例如 3~5 秒，覆盖 DB 审计写入与 SSH `TERM` 清理），超时后允许进程快速退出，避免拖垮容器重启窗口。
3. **监听端口指数退避绑定（`bind_listener`）**：
   - 借鉴 `codex-proxy-rs` `serve.rs` 中的 `bind_listener`（10 秒窗口、`100ms → 1s` 指数退避重试 `AddrInUse`），替换 `main.rs` 中单次 `TcpListener::bind(&config.listen_addr)`，防止进程快速重启交接瞬间因旧套接字处于回收窗口而绑定失败退出。

---

### P0-2：网关启动代次（Boot ID）与崩溃遗留悬空连接会话的确定性收敛

#### 现状与隐患
- 在 [crates/veilway-persistence/src/connection_audit.rs](../crates/veilway-persistence/src/connection_audit.rs#L9-L23) 中，连接状态聚合规则为：当 `ended` 事件不存在时，统一判定为 `ConnectionStatus::EndUnknown`（`"end_unknown"`）。
- 如果网关进程因 `SIGKILL`、OOM 或主机断电异常退出，已写入 `started`/`established` 的记录永远不会有 `ended` 事件。当前查询模型无法区分“**本次进程中仍在线的活跃连接**”与“**上一次网关进程崩溃遗留的悬空连接**”。

#### 改进方案（借鉴 `codex-proxy-rs` 的异常租约与启动期状态收敛）
1. **记录网关启动代次（Boot ID / Started At）**：
   - `veilway-server` 启动时在内存中生成唯一的 `boot_id`（UUIDv7）与启动时间戳 `started_at`，并在连接建立的 `ConnectionAuditContext`（或 `audit_events` 扩展字段）中携带归属的 `boot_id` 及该连接预期的 `session_deadline_at`。
2. **确定性收敛策略**：
   - 在单网关进程模型（见 [82-connection-proxy-spec.md](82-connection-proxy-spec.md) D4）下，任何 `ended.id IS NULL` 且 `boot_id != current_boot_id`（或 `started_at` 早于本次进程启动且已超过最大 `session_timeout_seconds`）的会话，不可能仍然处于活动状态。
   - 在网关启动初始化阶段或 [connection_audit.rs](../crates/veilway-persistence/src/connection_audit.rs) 查询投影时，将这些遗留记录确定性地收敛为 `interrupted`（或附加 `close_reason = "gateway_interrupted"`），使运维人员在控制台能一目了然地区分真实在线会话与异常中断会话。

---

### P0-3：基于 `syn` AST 与 `cargo metadata` 的 Workspace 架构防腐与 SQLite 迁移冻结测试

#### 现状与隐患
- 重构后的 Veilway 拥有 10 个职责清晰的 crate；当前只维护 [SQLite 迁移目录](../crates/veilway-persistence/migrations)。历史 `migrations-postgres/` 不加载、不维护，不要求对偶迁移。
- 目前仅靠人工审查约束依赖边界（例如 `veilway-domain` 不引入网络/DB、`veilway-transport` 内各协议模块互相解耦）与历史迁移不篡改。

#### 改进方案（借鉴 `codex-proxy-rs` `tests/architecture.rs` 与 `migrations/.frozen-sha256`）
1. **Workspace 依赖 DAG 与模块边界测试**：
   - 在 `crates/veilway-server/tests/architecture.rs` 中引入类似 `codex-proxy-rs` 的静态校验测试：
     - 调用 `cargo metadata --format-version 1 --no-deps --locked` 校验工作区成员清单与实际 dependency DAG：
       - 断言 `veilway-domain`、`veilway-policy` 不依赖 `axum`、`hyper`、`sqlx`、`reqwest`、`russh`；
       - 断言 `veilway-connect` 不依赖 `axum` 或 `veilway-persistence`；
       - 断言 `veilway-plugin*` 等已退役 crate 不会重新出现在依赖树中。
     - 使用 `syn` 解析核心 crate 内部模块的 `use` 与路径引用，校验 `native_connection/` 下 `mysql`、`postgres`、`redis`、`http`、`ssh` 协议适配器之间不存在横向交叉引用。
2. **SQLite 迁移文件防篡改冻结清单**：
   - 为当前 `migrations/` 建立 `.frozen-sha256` 清单，已发布历史迁移只增不改；不再校验 PostgreSQL 同步迁移。

---

## 3. P1 级中期演进改进（版本协同、可观测性与运维体验）

### P1-1：系统版本自省与内嵌 `veilway-agent.tgz` 客户端版本协同门禁

#### 现状
- [crates/veilway-transport/build.rs](../crates/veilway-transport/build.rs) 已在编译期读取 `tools/agent-dpop-client/package.json` 的版本号注入 `VEILWAY_RUNTIME_VERSION`，并将代码打包为 `veilway-agent.tgz`；[agent_runtime.rs](../crates/veilway-transport/src/agent_runtime.rs#L28-L39) 通过 `/api/v1/agent-runtime/settings` 返回 `runtime_package_url` 与 `runtime_version`。
- 但目前缺少网关自身的统一版本/构建信息接口，且本地客户端（[tunnel.mjs](../tools/agent-dpop-client/tunnel.mjs)）连接 `/api/v1/applications/{id}/tunnel` 或 `/mcp` 时，服务端无法感知客户端是否在使用与当前网关匹配的 `@veilway/agent` 版本。

#### 改进方案
1. **构建元数据注入与 `/api/v1/system/version` 接口**：
   - 编译期注入 `VEILWAY_VERSION`、`VEILWAY_GIT_SHA`、`VEILWAY_BUILD_TIME`，连同内嵌的 `VEILWAY_RUNTIME_VERSION` 与 `veilway-agent.tgz` 的 SHA-256 摘要一起通过 `/api/v1/system/version` 暴露给管理控制台，方便运维确认实际运行的镜像版本与前端资源匹配情况。
2. **客户端版本协商与兼容提示（借鉴 `codex-proxy-rs` 版本门禁）**：
   - 让 `tools/agent-dpop-client` 在请求 `/api/v1/applications/{id}/connection`、`/tunnel` 及 `/mcp` 时携带 `X-Veilway-Agent-Version`（当前 `0.3.0-dev.5`）与 `X-Veilway-Runtime-Digest` 请求头。
   - 网关响应头（或 `describe` 返回体）附带服务端期望的最低版本及最新 `runtime_package_url`：
     - 若仅版本落后但协议兼容：在响应头或本地 CLI 日志打印一条明确的升级建议命令；
     - 若遇到破坏性隧道协议升级且客户端版本低于门禁下限：直接在握手前拒绝并返回含升级指引的结构化错误，避免因帧协议错位导致难以排查的断流。

---

### P1-2：审计写入队列的分层容量预留与健康状态暴露

#### 现状
- 当前 Veilway 对高频审计与拒绝风暴已经做了良好的有界保护：
  - [connection_audit.rs](../crates/veilway-transport/src/connection_audit.rs#L21) 使用 `REJECTION_WRITES`（8 并发槽位）限制限额拒绝审计并发；
  - [native_connection/http.rs](../crates/veilway-transport/src/native_connection/http.rs#L43) 使用 `AUDIT_WRITES`（32 并发槽位）限制 HTTP 逐请求审计并发；
  - 写入失败或队列满时通过 `DatabaseStore::record_connection_audit_failure()`（[store.rs](../crates/veilway-persistence/src/store.rs#L228-L232)）递增原子计数器并打印告警。
- **缺口**：`connection_audit_failures` 目前只累加和打印日志，**没有提供读取接口给 `/readyz` 或管理端**；且高频 `http.request` 元数据与低频关键的 `*.connection.started` / `*.connection.ended` 共用同一数据库连接池且缺少优先级隔离。

#### 改进方案（借鉴 `codex-proxy-rs` 的观测队列分层预留与健康探针）
1. **分层并发预算**：
   - 参考 `codex-proxy-rs` 将观测队列 1/4 容量专留给生命周期终态与失败记录的做法，为 `connection.started` / `connection.ended` 保留独立且优先的数据库连接或信号量额度；`http.request` 逐请求异步落库在 `AUDIT_WRITES` 紧张时优先降级丢弃，保证会话建立与关闭事件不轻易丢失。
2. **健康状态与控制面暴露**：
   - 为 `DatabaseStore` 增加 `connection_audit_failures() -> u64` 只读方法，并在控制面系统概览接口（或连接记录列表响应元信息）中返回累计丢失/失败计数及上次失败时间。
   - 当计数 > 0 时，管理端在连接记录页顶部展示显式的“部分审计记录在高压期间丢失（共 N 条）”提示，彻底落地 [82-connection-proxy-spec.md](82-connection-proxy-spec.md) User Story 20 的验收要求。

---

### P1-3：错误与诊断的“三层边界”与 `with_cleanup` 双错误链

#### 现状与借鉴点
`codex-proxy-rs` 在 `gateway-core/src/error/details.rs` 与架构文档中严格区分三层错误：
1. **数据面协议错误**：对客户端/驱动保持稳定机器码或原生协议错误包；
2. **控制面展示错误**：[error.rs](../crates/veilway-transport/src/error.rs) 中的 `ApiError` 统一投影安全文案与 `request_id`，禁止底层 `sqlx::Error`、`rustls::Error`、`russh::Error` 的 `Display` 直接跨越 HTTP 边界；
3. **受控运维诊断链**：内部错误通过标准 `Error::source` 保留有界原因链（最多 32 节点、64 KiB 文本，敏感上下文预先脱敏），且对于回滚/清理类操作，通过 `ErrorSource::new(cause).with_cleanup(cleanup_err)` 同时保留**触发故障的主因**与**资源清理失败原因**。

#### 在 Veilway 中的落地场景
- 在 [crates/veilway-connect/src/lib.rs](../crates/veilway-connect/src/lib.rs) 的多跳 SSH 跳板建连、`ActiveSshCommand::drop` 终止清理以及多步数据库持久化回滚中，引入轻量的主/清理双错误保留机制写入内部诊断日志或结构化排障记录，避免清理异常吞掉原始失败原因，也避免内部细节泄露到控制面响应中。

---

## 4. P2 级远期规划：自托管在线更新与回滚闭环（蓝本：`codex-proxy-rs` `system_update`）

目前 Veilway 运维文档（[84-native-connection-operations.md](84-native-connection-operations.md)）以 Docker Compose 重建容器作为升级方式。如果未来 Veilway 面向轻量自托管用户推出**单机二进制发行版**或**管理端一键升级/回滚**，可直接以 `codex-proxy-rs` 的 `backend/crates/gateway-host/src/system_update/` 为完整蓝本实施：

### 4.1 通道分级与防篡改下载（`discovery.rs` / `release.rs`）
- **通道与 SemVer 规则**：区分 `Stable`、`RC`、`Beta`、`Alpha`、`Experimental`（`exp.N`），**禁止跨大版本自动升级与通道降级**（同一大版本内严格递增），避免未经过人工核对的破坏性数据库迁移自动执行。
- **单飞缓存与安装前强制复核**：
  - 使用轻量通道索引文件（如 `release/version.yaml`）与缓存槽位 `Slot<T>`（`RwLock + Mutex` 实现并发单飞），控制面 `/version` 只读本地缓存不阻塞页面渲染；
  - 点击执行安装时强制绕过缓存（`Duration::ZERO`）重新核对索引、`Release` 附件与 `checksums.txt` 的 SHA-256，防止安装已撤回版本；
  - 自定义 `reqwest::redirect::Policy`（最多 5 跳且每一跳目标 Host 必须在 GitHub 官方域名白名单或本地回环测试域内）。

### 4.2 双产物交易式替换与防取消守卫（`swap.rs` / `operations.rs`）
- Veilway 发行包与 `codex-proxy-rs` 结构高度相似，只需原子替换两项磁盘制品：**`veilway-server` 可执行文件**（内嵌了 `veilway-agent.tgz`）与 **`web/dist` 前端静态目录**（对应 [Dockerfile](../Dockerfile#L31-L32)）。
- **替换流程**：
  1. 解压到唯一临时目录（`UpdateTempDir`，`Drop` 时自动清理）；
  2. 依次将现有 `web/dist` 与 `veilway-server` 移至 `*.backup`（针对跨文件系统 `CrossesDevices` 或只读权限自动降级为保留权限复制 + 清理）；
  3. 移入新产物并挂载 RAII `AppliedReleaseGuard`——若文件替换后的校验失败或异步任务被取消，`Drop` 自动逆序恢复 `*.backup`，并结合 `OperationFileLock`（跨进程文件锁）防止并发更新或重启载入半成品。
  4. 任务与 HTTP 请求解耦，受理后立即写入持久化 `update-state.json` 并由后台 `tokio::spawn` 推进，通过 SSE 向前端推送阶段进度；异常退出时由 `recover_interrupted` 收敛悬空 `Running` 状态。

### 4.3 磁盘 SHA-256 树指纹对账（`installation.rs` / `state.rs`）
- 进程启动时立即计算运行中 `veilway-server` 二进制与 `web/dist` 目录树的 SHA-256 树指纹（`ReleaseFiles`）并固定在内存中（防止二进制被 `rename` 成 `.backup` 后 Linux `/proc/self/exe` 跟随变更）。
- 每次查询更新状态、触发重启或回滚前执行 `reconcile_installation`：
  - 只有 `当前磁盘指纹 != 内存启动指纹` 且 `当前磁盘指纹 == state.json 目标指纹` 时才判定 `need_restart = true`；
  - 若运行期间管理员外部手动替换了文件，立即识破指纹失配、拒绝误判并撤销 `.backup` 的回滚资格。

### 4.4 `--restart-handoff` 匿名管道零冲突重启交接（`process.rs`）
- 二进制自托管模式下，旧进程收到重启请求后：
  1. `spawn` 新版 `veilway-server --restart-handoff`，通过 `Stdio::piped()` 传入匿名管道写端，由旧进程的 `RestartGuard` 持有 `ChildStdin` 与跨进程锁；
  2. 新进程启动初期检测到 `--restart-handoff` 后立即阻塞读取 `stdin` 直至 EOF；
  3. 旧进程等待 500ms 确保 HTTP 200 响应送达浏览器后，广播停机信号（配合 P0-1 快速断开活跃隧道与排空审计）、关闭监听并退出；
  4. 旧进程退出（即使崩溃）瞬间管道关闭触发 EOF，新进程配合 P0-1 的 `bind_listener` 指数退避无缝接管端口，实现亚秒级自重启切换。

### 4.5 Docker 一键安装脚本的防御性幂等约定（`deploy/install.sh`）
- 若为 Veilway 编写面向小团队的 `install.sh` 一键脚本，应借鉴 `codex-proxy-rs` 的原则：
  - 检测到已存在配置或 `.veilway` / `/data` 密钥时**绝不覆盖凭据或自动执行版本升级**；
  - 动态查询容器真实 `UID:GID` 并仅修改挂载卷**顶层目录**属主权限，保护内部由 [docker-entrypoint.sh](../scripts/docker-entrypoint.sh) 生成的 `agent-identity`、`master.key` 与 `ssh-host-key` 私有文件权限不被破坏。

---

## 5. 测试体系架构借鉴与验证优化

对比 `codex-proxy-rs` 的后端测试体系（300+ 测试模块）与 Veilway 当前测试（Rust 约 40 个测试文件 + Vitest/Playwright 前端测试 + `tools/agent-dpop-client/test/` 真实原生驱动测试），**Veilway 在前端单测与多语言真实驱动端到端验证上优势明显，而 `codex-proxy-rs` 在 Rust 测试入口组织、CI 防静默跳过、异步资源泄漏断言、迁移防篡改和负向矩阵上更严密**。

| 维度 | `codex-proxy-rs` (CPR) | Veilway 当前现状 | 改进方向 |
| --- | --- | --- | --- |
| **Rust 测试二进制组织** | 每个 crate 仅 1 个 `tests/main.rs` 入口，按 `src/` 镜像划分模块；`src/` 禁用 `#[cfg(test)]` | `veilway-persistence/tests/` 有 **17** 个顶层 `.rs`、`veilway-server/tests/` 有 **12** 个顶层 `.rs` | **P0-4**：收敛为单 `tests/main.rs` 入口 + 子模块，降低链接耗时并避免 CI 漏配 |
| **存储测试门禁** | `test_env()` 区分测试环境，统一调度契约 | 当前只维护 SQLite，旧 PostgreSQL 存储门禁已退役 | **P0-4**：完整组织 SQLite 合同与必要的子进程测试 |
| **异步取消与连接泄漏验证** | `query_budget.rs` 强行 `abort()` 事务并查 `pg_stat_activity` 断言零残留事务和槽位未提前释放 | 已覆盖常规配额和取消链路，但缺少针对 `Drop`/中断瞬间的资源回滚与预算归零测试 | **P1-4**：针对长连接隧道、`ConnectionBudget` 与多跳路由补充 `Drop` 后零泄漏断言 |
| **迁移冻结的 PR 基线比对** | CI 通过 `git show BASE_SHA:.frozen-sha256` 校验冻结行只增不改 | 暂无自动化冻结清单 | **P0-3**：在 P0-3 中追加 PR Base 比对，防止修改旧迁移后同时刷新哈希绕过校验 |
| **数据库负向矩阵与确定性断言** | 表驱动测试 15 种约束违例错误码；用 DB Sequence 计数替代耗时测试 | 主要验证核心正向路径与关键权限拒绝 | **P1-4**：用结构化约束矩阵和确定性计数替代不稳定计时断言 |
| **前端与真驱动端到端测试** | 不维护独立前端单元测试，依赖类型检查与人工截图 | 拥有 118+ Vitest 单测、Playwright 浏览器测试与 MySQL/PG/Redis/SSH 真客户端对拍 | **保持优势**：继续维护前端单测与原生协议实测矩阵 |

### 5.1 收敛持久化测试入口（P0-4）
- PostgreSQL 存储 CI 任务及“补齐其漏跑测试”的旧建议已过时，不再作为实施项。
- 可将 SQLite 仓库合同逐步组织为较少的测试二进制，保留公开接口验收与必要的子进程锁测试，避免把历史 PostgreSQL fixture 重新引入当前门禁。

### 5.2 PR 基线 Append-Only 迁移冻结比对（补充 P0-3）
- 仅校验当前工作区的 `.frozen-sha256` 存在隐患：若开发者在修改旧迁移 SQL 的同时顺手更新 `.frozen-sha256`，本地自检仍会通过。
- 应同步引入 `codex-proxy-rs` `.github/workflows/_quality.yml` 中的基线比对逻辑：在 PR CI 中通过 `git show "${BASE_SHA}:..."` 拉取基准分支的 `.frozen-sha256`，逐行断言历史记录**原封不动保留（只增不改）**；并清理如 [ssh_authentication_migration.rs](../crates/veilway-persistence/tests/ssh_authentication_migration.rs) 等历史单次迁移专项测试，持久化测试统一面向当前完整 schema。

### 5.3 异步 `Drop`/取消资源零泄漏与负向矩阵测试（P1-4）
- **异步取消零泄漏测试（借鉴 `query_budget.rs`）**：针对 [native_connection.rs](../crates/veilway-transport/src/native_connection.rs)、[connection_budget.rs](../crates/veilway-transport/src/connection_budget.rs) 和 [veilway-connect](../crates/veilway-connect/src/lib.rs)，构造以下高风险场景并校验底层状态：
  - 客户端在 MySQL / PostgreSQL / SSH 握手或认证中途突然断开 WebSocket 或取消 Future 时，断言 `ConnectionBudget` 四层计数（`gateway` / `user` / `device` / `application`）及 `postgres_startup` 预留池**全部准确归零**；
  - 模拟 PostgreSQL 查询在阻塞期间取消或连接中途被 `Drop`，验证独立取消请求只命中目标后端且无残留死连接。
- **负向矩阵与确定性计数（借鉴 `schema_integrity.rs`）**：对数据库约束、应用配置 schema 边界与审计裁剪规则采用数组驱动的负向矩阵测试，对高频重试/日志限流（如 `is_power_of_two()` 告警采样、审计并发槽位耗尽）直接断言计数器和状态转移，避免依赖易在 CI 环境下抖动的耗时断言。

---

## 6. 实施优先级与任务拆分建议

| 优先级 | 改进项 | 核心涉及模块 | 预估范围 | 验收标准 |
| --- | --- | --- | --- | --- |
| **P0-1** | 停机主动唤醒隧道/SSE + 端口绑定退避 | `veilway-server/src/main.rs`<br>`veilway-transport/src/{state,native_connection,mcp_route}.rs` | 小（~100 行） | 存在活跃 MySQL/SSH 隧道和 `/mcp` SSE 时发送 `SIGTERM`，网关 3 秒内完成 `connection.ended`（`reason=gateway_shutdown`）落盘并退出；`AddrInUse` 退避重试通过单测 |
| **P0-2** | 启动 `boot_id` 与崩溃悬空会话收敛 | `veilway-persistence/src/{store,connection_audit}.rs`<br>`veilway-transport/src/native_connection.rs` | 小~中（~150 行 + SQLite 迁移） | 模拟 `SIGKILL` 重启网关后，旧会话在控制台/API 中明确标记为中断而非当前在线，不影响新会话正常追踪 |
| **P0-3** | Workspace 架构测试与迁移冻结校验（含 PR 基线比对） | `crates/veilway-server/tests/architecture.rs`<br>`migrations/.frozen-sha256`<br>`.github/workflows/check.yml` | 小（~220 行） | `cargo test` 自动拦截违规依赖与协议模块横向耦合；CI 阻止修改已冻结迁移或绕过更新 `.frozen-sha256` |
| **P0-4** | 收敛 SQLite 测试入口与子进程辅助测试 | `crates/veilway-persistence/tests/`、`crates/veilway-server/tests/`<br>`.github/workflows/check.yml` | 中（~300 行重组） | SQLite 仓库合同和必要子进程测试完整纳入 CI；不包含已退役的 PostgreSQL 存储测试 |
| **P1-1** | 版本自省与 `veilway-agent` 版本协同 | `veilway-transport/src/{agent_runtime,native_connection,mcp_route}.rs`<br>`tools/agent-dpop-client/{package.json,tunnel.mjs,client.mjs}` | 中（~250 行） | `/api/v1/system/version` 返回网关与内嵌 runtime 版本摘要；过旧客户端接入时收到明确升级指引 |
| **P1-2** | 审计分层容量预留与丢失计数暴露 | `veilway-persistence/src/store.rs`<br>`veilway-transport/src/{connection_audit,native_connection/http,lib}.rs` | 小~中（~150 行） | 高频 `http.request` 满载不阻塞 `connection.ended`；人工触发落库失败后，健康/状态接口可见明确失败计数 |
| **P1-3** | 三层错误边界与 `with_cleanup` 双错误链 | `veilway-connect/src/lib.rs`<br>`veilway-transport/src/error.rs` | 中（~200 行） | 清理失败不覆盖主错误，控制面响应不泄露内部错误细节，诊断日志完整保留主因与清理异常 |
| **P1-4** | 异步 `Drop`/取消资源零泄漏与负向矩阵测试 | `crates/veilway-transport/tests/`、`crates/veilway-connect/tests/` | 中（~250 行） | 握手/传输中途断连与 `Drop` 后 `ConnectionBudget` 四层计数归零；高风险约束与限流逻辑具备确定性矩阵覆盖 |
| **P2** | 自托管在线更新、指纹对账与管道自重启 | 新增 `system_update` 模块与前端升级弹窗 | 大（>1500 行） | 仅在确定推出单机二进制自托管发布形态时立项实施；完整实现校验、替换、回滚与 `--restart-handoff` 交接 |
