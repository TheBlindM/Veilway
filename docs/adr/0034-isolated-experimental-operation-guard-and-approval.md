# ADR-0034 舱壁隔离的实验性操作护栏与在线审批（Beta）

日期：2026-12-28。状态：**accepted**。关联决策：[ADR-0022](0022-native-connection-sessions.md)、[ADR-0023](0023-sqlite-storage-and-proxy-boundary.md)、[ADR-0026](0026-connection-session-audit-and-recording.md)、[ADR-0028](0028-ssh-sftp-policy-and-live-activity-feed.md)、[ADR-0031](0031-sqlite-write-queue-revocation-and-recording-quota.md)。

## 背景

在原生隧道内逐操作执行 SQL 表列只读重写、Redis 命令与键前缀拦截、HTTP 路由与字段白名单、受控交互式 Shell、版本化权限模板、外部大模型风险分级以及在线人工审批，能够满足高敏场景下“上游账号权限过宽但需网关前置拦下越权字段/高危指令”的诉求；但流内 L7 协议状态机与受限 SQL 语法天然存在与复杂 ORM / 数据库方言的兼容性权衡，且高频每操作落盘与挂起等待一旦与主控面共享数据库写锁或触发器，将直接威胁核心透明网关的稳定性。

## 决策

1. **统一归入“操作护栏与在线审批（Beta）”双重门控开关，绝不另设长期漂移分支**
   代码留在主仓同一分支以消除 SQLite 迁移序号漂移，由系统设置页（`system_settings`）的平台管理员总开关（默认关闭）与应用配置中的显式勾选项（默认关闭）双重控制：
   - 未勾选该实验功能的应用 100% 保持 [ADR-0026](0026-connection-session-audit-and-recording.md) / [ADR-0028](0028-ssh-sftp-policy-and-live-activity-feed.md) 的零拦截字节透传快路径，一行实验代码都不经过；
   - 应用所有者可随时一键取消勾选切回标准透明模式（严禁设置禁止降级的锁定限制）；
   - **Fail-Closed 保护**：若某个应用已勾选实验护栏，而平台管理员随后在系统设置中关闭了全局实验总开关，该应用在所有者手动取消勾选或总开关重开前拒绝新建隧道（`experimental_feature_disabled`），绝不静默回退为高权限透明直连，其余普通应用不受任何影响。

2. **五层舱壁解耦（确保实验模块异常零波及主功能）**
   - **物理代码隔离**：后端流内协议编译器、受控 Shell、权限模板、审批队列、AI 风险复核与操作审计收敛至独立 Workspace Crate `crates/veilway-approval`（支持 Cargo feature 门控），`veilway-transport` 仅保留单一数据面分流接缝与 `/api/v1/experimental/approval/*` 路由挂载点；前端全部收纳在 `web/src/features/experimental-approval/` 下按需动态懒加载。
   - **存储与主库写锁物理隔离**：严禁在主库 `applications`、`credentials`、`workspaces` 等核心表挂载任何实验性 SQLite `TRIGGER`；实验模块的策略快照、权限模板与高频逐操作审计（`operation_decisions` / `operation_outcomes`）统一存储在 `<VEILWAY_DATA_DIR>/experimental_approval.db` 独立 Sidecar SQLite 连接池中，彻底杜绝实验流量阻塞主控面登录、DPoP 签发与其他隧道准入。
   - **运行时内存、客户端与异常隔离**：所有运行时状态收敛至 `AppState` 持有的 `Arc<ApprovalRuntime>`（严禁进程级 `static Mutex` 与 `.unwrap()`），配备独立内存与挂起队列配额；外部 AI 复核复用单个带 3 秒超时与连续失败自动熔断器的 HTTP 客户端；流内解析任务外层配备异常兜底，单连接解析故障仅安全关闭当前实验连接。

3. **放宽受限数据库上游兼容性**
   移除“仅限官方 MySQL `8.4.x` `Community/Enterprise`”与“强制上游必须启用 TLS”的硬编码，遵循应用自身的 `tls` 配置（支持内网与容器无 TLS 实例），MySQL 放宽兼容 MySQL 8.0+ 及主流云 RDS / Aurora / Percona / 发行版后缀版本（聚焦校验字符集与会话只读事务状态），PostgreSQL 兼容 13+。

4. **AI 风险复核隐私分级与防自审的实时人工审批（兼容 `local` 与 `oidc`）**
   - 系统设置页支持管理员配置 OpenAI 兼容接口地址、模型名与主密钥加密存储的 API Key（含连通性检测）；默认仅外发**操作组分类与会话计数统计（零 SQL / 命令文本外发）**，管理员可显式勾选高级选项以向可信私有模型附带脱敏操作骨架摘要（仍严禁包含凭据、字面参数值与业务返回结果）；AI 仅能维持原判、升级为人工审批或直接拒绝，超时或熔断自动转人工。
   - 在线人工审批（最长挂起 60 秒）统一按 `(issuer, subject)` 兼容 `local` 与 `oidc` 模式：个人应用仅限应用所有者审批；共享空间内严禁普通成员（`member`）自审自批，仅允许应用所有者或该共享空间所有者（`owner`）审批，并通过现有实时活动流 SSE 通道向有权审批人的控制台顶部实时推送待审批提醒。
