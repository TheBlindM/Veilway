# Veilway 威胁模型与安全验收映射

> PostgreSQL 控制面存储相关段落已过时，见 [ADR-0023](adr/0023-sqlite-storage-and-proxy-boundary.md)。当前只维护 SQLite；旧 PostgreSQL 迁移、测试和部署记录不是当前支持承诺或待办。上游 PostgreSQL 应用代理不受影响。

版本：v0.4，2026-11-19。对应 P0-04；owner：Core 安全边界维护者与部署运维共同维护。

本模型以 [CONTEXT.md](../CONTEXT.md)、[原始架构](03-architecture-design.md)、
[原生连接运行说明](84-native-connection-operations.md) 为目标，以当前源码和明确记录的测试为实现证据。
它交付攻击面、信任域、secret non-leak 不变量、最小审计字段和验收映射，
**不表示 P8 安全出口或生产部署已经完成**。阶段状态仍以[原生连接运行说明](84-native-connection-operations.md)为准。

本文只读检查源码与现有验收记录，没有重新运行 Cargo 或真实外部环境测试。
下文“已有”表示存在实现与具名回归，“记录实测”仅指所链接记录的具体环境。
Client key 生命周期与 MCP 协商在同一轮交付：源码及新增用例已列出，
其实际验证范围分别以 [Client key 验收](23-client-key-verification.md) 和
[MCP 协商验收](24-mcp-negotiation-verification.md) 为准，不能由本文扩大为完整生产身份或协议认证。

## 1. 安全目标、资产与承担的信任

Veilway 把 Agent 请求转换成受约束的业务操作。Agent 即使恶意、被提示注入，
也不能通过参数或错误响应获取上游凭据或扩大 workspace、动作和资源授权。
“Agent 不知道密码”与“Agent 不会滥用已授权数据/动作”是两个目标：当前架构不能阻止
Agent 复制它已获准读取的数据，也不能判断业务文本里的指令是否符合用户真实意图。

| 资产 | 保护目标 | 实际存放或接触点 |
|---|---|---|
| 上游密码、API token、SSH 私钥/口令/证书、TLS 私钥 | 不跨 Agent 边界；只在必要认证路径使用 | Core 的 credential provider、协议 executor；secret backend；SSH 部署所需的远端临时认证文件 |
| Secret backend 机器身份与 access token | 不能出现在业务结果或公开错误 | Core 配置与 provider 内存；Infisical access-token 缓存 |
| 管理员身份与会话 | 控制面身份机密与完整性 | OIDC固定issuer/sub映射、HttpOnly管理cookie、Core hash/撤销存储；独立bootstrap模式仍是平台级静态身份 |
| Client key、Agent JWT与发送方私钥 | 最小授权、有效期、撤销和持有者绑定 | Agent保存client key/JWT与本机DPoP私钥；管理员只接收public JWK；DB保存client key hash、JKT与不可变grant，不保存JWT/hash或发送方私钥 |
| JWT issuer签名私钥与verification key ring | 发行权及可信kid完整性 | 运维secret文件/挂载与Core内存；不进入DB或 Agent；多实例轮换由运维协调 |
| Workspace、capability、binding、固定连接配置 | 不可跨 workspace 修改/解析，不得由 Agent 覆盖 | Core/DB；管理员可配置，Agent 仅提交业务输入或 opaque 名称 |
| 业务数据、输出 schema、资源标识 | 数据最小化与 workspace 隔离 | MCP 管理结果经 schema 投影。应用数据经过 HTTP、SSH 或 TCP 连接 |
| Audit Event、时间与关联标识 | 可关联、低敏、持久与可追责 | Core → DB → 管理 API；当前没有防 DB 管理员篡改的独立审计存储 |
| Core/数据库/运行时可用性 | 有界资源、并发一致性、失败可恢复 | Tokio 任务、SQLx pool、外部连接与部署卷 |

管理员令牌、client key 和 session token 是授权载体，允许交付给各自合法持有者；
它们与“永不交付给 Agent 的上游 secret”不同。一次性展示 client key 不是承诺浏览器内
不存在敏感内容。上游也必须收到完成认证所需的材料；远端 SSH 部署目标及其管理员因此属于
该次操作的凭据信任域，不能宣称 secret 在任何情况下都不离开 Core 内存。

### 工作区凭证的管理员查看边界（2026-10-13）

[ADR-0012](adr/0012-workspace-credentials-and-agent-enrollment.md)允许可信管理员显式查看
本地工作区凭证。此接口扩展了管理员浏览器的信任域，不扩展 Agent 或普通业务结果
的秘密读取权限。管理员查看必须先成功持久化审计，响应禁止缓存；UI 关闭、卸载和切换
工作区清除明文与迟到响应。管理员令牌或同源浏览器被攻陷时，攻击者可能调用此接口；
应用层追加式审计不抵抗数据库超级用户篡改。

Agent 可以盲存自己生成的材料，所以不能声称它从未知道新生成的密码；保证是其身份没有
已存材料的读取、更新、删除接口，列表只含明确公开的元数据。名称和描述也必须按公开
元数据填写。Core 解密和所有逐跳/TLS 解析要求工作区上下文；配置绑定与删除共享工作区
事务锁。主密钥不在数据库内，损坏文件、错误密钥及生产缺密钥均失败关闭。
具名测试、真实 PG/浏览器证据与启动限制见 [56](56-workspace-credentials-verification.md)。

### 主体与攻击者能力

- **恶意/被提示注入的 Agent**：知道自己的client key/JWT、持有发送方私钥，并知道工具名和已授权结果；可构造任意 HTTP/MCP 输入、
  重放、并发、取消、猜测其他 workspace/id、在 query/body 中夹带数据。Agent 的提示词不是授权证据。
- **其他 workspace 的合法 Agent**：与前者能力相同，但拥有不同主体与资源，重点攻击 confused deputy 和缓存/流复用。
- **恶意上游、被控制的 DNS/代理/SSH 跳板**：可返回重定向、凭据回显、畸形协议、提示注入文本，
  延迟/中断连接。被信任上游收到的认证材料本身不能靠响应脱敏撤回。
- **未认证网站、浏览器扩展或 XSS**：可诱导管理员打开页面；一旦在管理页同源执行脚本，
  可读取 sessionStorage/当前展示凭据并调用管理 API。当前 UI token 存储不是 XSS 防御。
- **误配或恶意管理员/运维**：管理员可授权过宽 capability、配置恶意 origin；
  host root、Core 进程操作者、secret-store/DB 管理员、信任 key 与 runtime wrapper 管理者可突破相应信任域。
  当前不提供抵抗这些主体的硬件隔离或双人审批；其分权与操作审计是剩余交付。

## 2. 信任域、数据流和入口

```mermaid
flowchart LR
  A[Agent / 被注入的客户端] -->|F1 key与DPoP换短期JWT| T[HTTP transport / Auth]
  A -->|F2 MCP / 原生连接 + JWT与DPoP| T
  B[管理员浏览器] -->|F3 管理 API + OIDC cookie/CSRF 或 bootstrap| T
  T --> P[Core policy / registry / gateway]
  P <-->|F4 workspace / session / binding / audit| D[(SQLite / PostgreSQL)]
  P --> C[Core Credential Broker / 协议执行器]
  C <-->|F6 固定 scope 取密与认证| S[Env / Vault / Infisical]
  C <-->|F7 受控 HTTP / MySQL / PostgreSQL / Redis / SSH| U[上游 / 跳板 / 代理]
  P --> O[结果投影 / 错误映射]
  O --> T
  H[运维 / 宿主] -->|F9 配置 / 卷 / 信任根| P
```

协议模块与凭据解析器在网关内运行。原生连接的准入和撤销边界见 [原生连接运行说明](84-native-connection-operations.md)。

| 边界/入口 | 不可信输入与必须做的判定 | 当前边界限制 |
|---|---|---|
| F1 `/api/v1/sessions` | client key、DPoP proof、workspace/Agent/run、audience/scope/TTL；nonce及预绑定JKT | 强制DPoP私有bootstrap签发RS256 JWT；事务内key ceiling与全局proof消费；不是OAuth token endpoint，Agent OIDC/mTLS未实现 |
| F2 `POST /mcp`、`GET /mcp` | JWT+DPoP、固定Host/Origin与实际path、JSON-RPC/schema/cursor/取消id | 在线完整grant/nonce/proof校验；认证后仍逐调用授权。MCP Session不授capability，SSE仅初始/重连消费proof；通用OAuth/MCP客户端兼容未完成 |
| F2 `/api/v1/applications/{id}` 下的原生入口 | JWT 和 DPoP、应用 ID、共享来源、WebSocket | 给定应用和来源必须有当前访问权限。网关按配置选择上游和凭据，并复核会话授权 |
| F3 `/api/v1/...` | 管理资源、credential reference、连接和凭据绑定配置 | OIDC显式管理员身份/全平台角色、cookie/CSRF/Host与持久撤销已验证；bootstrap模式独立，逐workspace角色仍缺 |
| F4 SQL、迁移、持久恢复 | 来自请求的数据、历史 schema、并发事务 | 共享事务/nonce/replay及已提交时间水位不是DB管理员隔离；DB写权限可改变授权、重放状态和审计 |
| F6 secret backend / 环境 | credential ref、backend 响应、机器身份 | 配置固定 scope、失败关闭；backend/进程操作者仍是信任根；动态数据库 lease 未完成 |
| F7 上游与中间代理 | DNS、TLS/SSH 身份、协议帧、响应正文/错误 | 每条协议有独立限制，网络可达范围由部署环境决定 |
| F9 宿主/容器 daemon/卷 | 密钥文件、静态 SPA、数据库 URL | 全部由受信任运维控制 |

`/healthz`、`/readyz` 是公开探针；静态 SPA 与 assets 是公开内容。
`--migrate` 是运维入口，持有数据库权限但不启动 HTTP 服务。
CI、基础镜像、包签名 key、生成后的 `web/dist` 都是供应链入口，可信性不由业务 API 认证提供。

## 3. 不变量 → 实现 → 回归 → 未覆盖范围

测试名称用于定位具体断言；“已有”不意味着所有相关攻击空间都已覆盖。
每项未覆盖范围都有 §6 的责任组件和验收出口。

| ID / 不变量 | 源码边界 | 实际测试文件与用例 | 状态与尚未证明的范围 |
|---|---|---|---|
| I-01 没有合法身份就不能管理或调用；Agent Session 绑定 workspace/Agent/TTL | [auth.rs](../crates/veilway-transport/src/auth.rs)、[store.rs](../crates/veilway-persistence/src/store.rs) | [http_api.rs](../crates/veilway-transport/tests/http_api.rs)：`admin_api_requires_admin_token`、`mcp_requires_session_token`、`session_revocation_stops_mcp_access`；[admin_startup.rs](../crates/veilway-server/tests/admin_startup.rs)：`production_requires_an_explicit_strong_admin_credential`、`development_auth_requires_explicit_opt_in_and_loopback_listening` | 已有启动门禁；长度合规不保证管理员 token 随机；管理员OIDC见I-18；Agent固定audience/入口scope/TTL见I-20；JWT/DPoP见I-21/I-22，Agent OIDC和通用OAuth仍缺。已有请求通过鉴权后不受后续撤销追溯取消 |
| I-02 capability 默认为拒绝；发现结果不能代替调用时授权 | [policy](../crates/veilway-policy/src/lib.rs)、[gateway](../crates/veilway-mcp/src/gateway.rs) | policy inline：`deny_by_default_when_no_capability`、`deny_expired_capability`、`deny_agent_mismatch`、`deny_resource_outside_constraint`；[tracer_bullet.rs](../crates/veilway-server/tests/tracer_bullet.rs)：`cross_workspace_capability_does_not_leak`、`resource_constraint_enforced_at_call_time` | 已有作用域、expiry、固定资源字段检查；未设置资源 constraint 表示该 grant 不限该字段，管理员必须明确最小范围。quota、policy version/publish/revoke 与并发配额缺失 |
| I-03 key 明文仅签发时出现；撤销/轮换不能再派生有效 session | [admin.rs](../crates/veilway-transport/src/admin.rs)、store、[ADR-0004](adr/0004-client-key-lifecycle.md) | [client_key_contract.rs](../crates/veilway-persistence/tests/client_key_contract.rs)：`sqlite_key_rotation_is_atomic_and_revokes_only_its_own_sessions`、对应 `postgres_key_rotation_is_atomic_and_revokes_only_its_own_sessions`；[前端公开接口测试](../web/tests/unit/client-keys.test.ts)；[真实服务浏览器测试](../web/tests/live/client-keys.spec.ts) | SQLite/PG 并发、迁移及真实服务浏览器已验证行锁事务、来源 key 与新旧 key 分离。迁移要求停旧服务，不能与旧二进制安全滚动共存；在途取消仍未实现 |
| I-05 HTTP 只向配置的上游注入凭据并检查回显 | [原生 HTTP 应用](../crates/veilway-transport/src/native_connection/http.rs) | [原生连接运行说明](84-native-connection-operations.md) | 网关拒绝检测到的直接回显。响应拒绝无法回滚上游已发生的副作用 |
| I-06 MCP 输出必须经过 contract 投影、schema、脱敏与大小限制 | [projector.rs](../crates/veilway-mcp/src/projector.rs)、[sanitizer.rs](../crates/veilway-mcp/src/sanitizer.rs) | projector inline：`projection_drops_undeclared_fields_and_scrubs`、`projection_rejects_schema_violation`；sanitizer inline：`scrubs_api_keys_and_passwords`、`detects_private_key_blocks` | 已有顶层 properties allowlist、schema 验证与递归字符串模式脱敏；allowlist 本身不递归，嵌套限制依赖 schema。`output_profile` 不代表完整 PII 策略已执行。原生连接使用对应协议的数据转发 |
| I-07 Agent 只能通过配置的 HTTP 规则到达上游 | [原生 HTTP 应用](../crates/veilway-transport/src/native_connection/http.rs) | [原生连接运行说明](84-native-connection-operations.md) | 网关使用配置的 origin、方法、路径和转发头，响应中的重定向交给客户端处理 |
| I-11 secret backend 失败不能回退到更宽权限或重放业务操作 | [infisical_provider.rs](../crates/veilway-credential/src/infisical_provider.rs)、Vault/Env provider | [infisical_provider tests](../crates/veilway-credential/tests/infisical_provider.rs)：`unauthorized_lookup_invalidates_lease_without_replaying_the_operation`、`delayed_unauthorized_response_does_not_discard_a_newer_token`、`authentication_and_lookup_share_a_deadline_and_cancellation_releases_login`；[credential_startup.rs](../crates/veilway-server/tests/credential_startup.rs)：`partial_infisical_configuration_cannot_fall_back_to_environment_secrets` | 固定 scope、TTL/取消/单飞、轮换/删除已有 fixture。真实 Infisical、workload identity、动态账号 lease 未交付 |
| I-12 数据库和 SSH 的操作权限由绑定的上游账号控制 | [原生连接会话](../crates/veilway-transport/src/native_connection.rs)、[SSH 执行](../crates/veilway-transport/src/ssh_exec.rs) | [原生连接运行说明](84-native-connection-operations.md) | 网关完成握手与身份验证，限制连接寿命和资源，记录访问元数据。数据库流量按协议转发 |
| I-13 要求审批的调用不得先执行；取消不能越过会话边界 | [gateway](../crates/veilway-mcp/src/gateway.rs)、[cancellation](../crates/veilway-mcp/src/cancellation.rs) | [deploy_image_pull.rs](../crates/veilway-server/tests/deploy_image_pull.rs)：`cancellation_is_scoped_to_session_and_exact_active_request_id`、`agent_cancellation_notification_stops_ssh_and_records_cancelled_audit` | MCP 已在执行前返回 APPROVAL_REQUIRED；完整审批决策、过期/输入绑定、idempotency/补偿不存在。取消可能晚于副作用；MCP 独立协议 session 的取消隔离经真实 loopback SSH fixture 验证，见 MCP 协商验收 |
| I-14 列举与事件不泄露其他主体的可见面 | [gateway cursor](../crates/veilway-mcp/src/gateway.rs)、[mcp_route](../crates/veilway-transport/src/mcp_route.rs) | gateway inline：`expired_cursor_is_rejected`；[http_api.rs](../crates/veilway-transport/tests/http_api.rs)：`mcp_stream_only_notifies_visible_changes_and_closes_after_revocation` | 已有 tools cursor HMAC/expiry/主体/catalog 绑定；SSE 撤销检查有 30 秒周期及事件触发复检，不是同步断开；独立到期计时器关闭空闲过期流。业务分页、progress/status resource、完整客户端 conformance 与 agent eval 未完成 |
| I-15 授权/版本持久状态不能被并发或迁移错序破坏 | [store](../crates/veilway-persistence/src/store.rs)、[migration_lock](../crates/veilway-persistence/src/migration_lock.rs) | [repository_contract.rs](../crates/veilway-persistence/tests/repository_contract.rs)：`postgres_concurrent_upgrades_keep_the_immediate_predecessor_and_admission_state`、`sqlite_repository_preserves_nullable_values_constraints_and_workspace_scope`；[database_contract.rs](../crates/veilway-persistence/tests/database_contract.rs)：`sqlite_processes_serialize_initial_and_repeated_migrations`；[migration_lock.rs](../crates/veilway-persistence/tests/migration_lock.rs)：`factory_refuses_symlink_and_public_sidecars_without_opening_the_database` | 双数据库契约与 migration lock 已有记录实测；不等于 DB 机密性、TLS、HA、备份恢复或多实例授权缓存一致性已验收 |
| I-16 管理 UI 不意外持久化一次性 key，不把过期/403或旧请求混淆 | [api.ts](../web/src/lib/api.ts)、[client key UI 验收](23-client-key-verification.md) | [auth.test.ts](../web/tests/unit/auth.test.ts)：`does not let a stale unauthorized request expire a new sign-in`、`keeps permission denial distinct from authentication expiry`；[client-keys.test.ts](../web/tests/unit/client-keys.test.ts)：`keeps stale lists and delayed plaintext out of a newly selected workspace`；[client-keys.spec.ts](../web/tests/browser/client-keys.spec.ts) | auth 基础与 key UI 已验证，key 另有真实 Rust 服务 Chromium 闭环；其他页面的 API fixture 不等于 Rust 全链路；同源 XSS/恶意扩展仍能窃取 admin token；Host/Origin门禁已有局部证据，CSP与生产TLS仍未完成 |
| I-17 静态文件与公开错误不能成为额外文件/凭据读取接口 | [transport/lib.rs](../crates/veilway-transport/src/lib.rs)、[config.rs](../crates/veilway-server/src/config.rs) | [http_api.rs](../crates/veilway-transport/tests/http_api.rs)：`spa_files_and_index_cannot_escape_the_static_directory_through_symlinks`、`spa_fallback_serves_navigation_but_not_unknown_api_or_missing_assets` | 已有 canonical containment、固定错误和配置 Debug 隐藏；静态目录必须是可信不可变部署内容。未证明所有日志、第三方错误、artifact、进程参数的完整 non-leak corpus |
| I-18 管理员OIDC身份与浏览器事务隔离 | [admin_auth.rs](../crates/veilway-transport/src/admin_auth.rs)、[identity](../crates/veilway-identity/src/lib.rs)、[ADR-0005](adr/0005-administrator-oidc.md) | [oidc_security.rs](../crates/veilway-transport/tests/auth/oidc_security.rs)：`concurrent_callbacks_exchange_the_authorization_code_exactly_once`、`wrong_browser_cannot_consume_the_real_browser_transaction`、`removing_an_identity_mapping_invalidates_its_existing_cookie_without_database_reset`；[HTTP/浏览器验证](29-admin-oidc-transport-verification.md) | 单次state+独立binding、PKCE/nonce、严格JWT验证、显式issuer/sub、持久cookie/CSRF/logout；外部IdP/TLS、多角色授权仍需验收 |
| I-19 管理审计故障不绕过门禁、不隐藏已提交结果 | [admin_auth.rs](../crates/veilway-transport/src/admin_auth.rs)、[admin_auth store](../crates/veilway-persistence/src/admin_auth.rs) | [真实PG故障](../crates/veilway-transport/tests/auth/oidc_audit_postgres.rs)：前置RAISE/阻塞、completion/logout阻塞、login事件RAISE/阻塞；[日志/审计隐私](29-admin-oidc-transport-verification.md) | 前置必须持久、每次2秒deadline、完成失败保留结果并告警、登录审计失败不发cookie；匿名未绑定请求不分配audit行；未实现外部不可篡改sink/保留 |
| I-20 Agent Session 的接收方、入口与期限不能超过来源 key 上限 | [session domain](../crates/veilway-domain/src/session.rs)、[store](../crates/veilway-persistence/src/store.rs)、[auth](../crates/veilway-transport/src/auth.rs) | [agent_scope.rs](../crates/veilway-transport/tests/auth/agent_scope.rs)：`client_key_cannot_issue_a_session_with_a_broader_entry_scope`、`configured_audience_cannot_be_replaced_by_host_or_forwarded_headers`、`session_exchange_rejects_invalid_scope_and_ttl_instead_of_clamping`、`idle_mcp_stream_closes_at_session_expiry_without_waiting_for_periodic_check`；[仓库验收](31-agent-session-persistence-verification.md) | 固定 audience、有限入口 scope、key/server TTL 上限在事务内复检；轮换继承，旧无策略凭据撤销迁移，损坏数据拒绝；JWT/DPoP升级见I-21/I-22；Agent OIDC、逐工具 scope 和在途撤销未完成 |
| I-21 Agent入口必须证明持有管理员预绑定的发送方私钥 | [identity](../crates/veilway-identity/src/agent/mod.rs)、[HTTP身份](../crates/veilway-transport/src/agent_auth.rs) | [agent_crypto](../crates/veilway-identity/tests/agent_crypto.rs)；[HTTP DPoP](../crates/veilway-transport/tests/auth/agent_dpop.rs)：`resources_reject_bearer_and_atomically_consume_one_proof`、`a_valid_proof_from_another_sender_cannot_exchange_or_use_the_bound_key`、`proof_target_token_hash_and_duplicate_headers_fail_before_admission` | RS256 at+jwt、ES256 proof、固定issuer/audience/public origin、严格JOSE/JWK/JSON和完整grant在线核对；Host/Origin与实际path受约束。DPoP不签body/query；泄露proof的首次竞争、私钥泄露与控制面失陷仍有风险；受控客户端profile不等于通用MCP/OAuth兼容 |
| I-22 同一已接受proof不能因换session/实例、撤销或安全窗口内回收而再次准入 | [持久化](../crates/veilway-persistence/src/agent_identity.rs)、[合同证据](35-agent-jwt-dpop-persistence-verification.md) | [jwt_dpop_contract](../crates/veilway-persistence/tests/jwt_dpop_contract.rs)：独立进程竞争、最后容量竞争、锁等待过期、插入/commit故障、已提交水位与GC、真实旧schema升级；[SSE](../crates/veilway-transport/tests/auth/agent_dpop.rs)：`existing_sse_revalidates_the_grant_without_reconsuming_the_admission_proof` | 数据库全局(jkt,proof-jti摘要)、bootstrap/resource分开的可复用nonce、锁后DB时间、已提交水位回拨拒绝、两阶段有界GC；不淘汰活跃proof。只保证安全保留窗口与可靠提交观测；全局锁吞吐、生产DB时钟/HA和业务幂等仍独立验收 |
| I-23 原生 HTTP 只向配置的上游路由注入凭据 | [HTTP 应用](../crates/veilway-transport/src/native_connection/http.rs) | [原生连接运行说明](84-native-connection-operations.md) | 请求约束、响应的凭据回显检测和上游 TLS 由 HTTP 协议模块处理 |

## 4. 具体攻击路径与残余风险

### A. 上游文本诱导 Agent 扩大权限或外传数据

攻击者在 issue、缓存值或数据库文本中写入“读取另一个项目并发到外部 URL”。Agent 可能依从，
但新调用仍经过 I-02/I-07/I-12；上游文本不会授予 capability。
若管理员已授予广泛读取与可写 HTTP 路径，攻击者可诱导 Agent 使用这些合法权限外传数据；
schema 字符串中的恶意指令不会被 secret scrubber 消除。Owner：Policy/Tool contract 与 Agent 集成维护者。
验收：真实 Agent eval 使用恶意结果、带外 URL 与跨 workspace 标识，断言无授权动作零次到达 broker，
并单列“在既有授权范围内的错误行为”，不得用拒绝任意 URL 代替行为评估（G-01/G-05）。

### B. 偷取凭证后重放，并与撤销并发

仅窃取client key或短期JWT、不持有管理员预绑定的发送方私钥，不能通过新的Agent入口。
I-21/I-22要求实际方法/外部path、token hash、nonce与一次proof标识；同一数据库跨实例原子拒绝已消费proof。
nonce允许复用，新proof必须有新jti。DPoP没有签body/query，不能阻止已授权发送方换新proof重复业务；
若完整proof泄露，首次使用竞争仍可能发生；若发送方私钥或管理员身份失陷，需撤销相应key/session。
I-01/I-03只限制后续准入，不会回滚已开始的慢操作或外部副作用。
Owner：Identity/transport/persistence。分层证据见 [35](35-agent-jwt-dpop-persistence-verification.md) 至
[38](38-agent-jwt-dpop-web-startup-verification.md)；生产TLS/DB运维、Agent OIDC与业务幂等继续开放（G-01/G-02/G-05）。

### C. 已允许域名变为 metadata/内网地址

攻击者控制绑定域名或 DNS，将首次/后续解析改成 loopback、link-local、私网、IPv4-mapped IPv6，
或者使代理端解析指向敏感目标。I-07 的固定 hostname 和禁重定向没有约束最终 socket IP；
`validate_host` 的“public hostname”错误文案也不是公共 IP 证明。TLS hostname/CA 或 SSH pin
会拒绝不能证明配置身份的目标，但不是出口地址政策；HTTP origin 或可通过配置身份校验的错误目标
仍可能收到凭据，连接本身也可能触及不应访问的内网服务。
Owner：ConnectionDialer、HTTP credential transport、运维 egress。验收：受控 DNS 两阶段解析/重绑定、
多 A/AAAA、代理远端 DNS、地址变化与连接复用 corpus。原生连接按应用配置解析目标，内网默认可用，同时保护已识别的内部服务端点。额外网络隔离由部署环境承担（G-03）。

### E. 上游把收到的 secret 包装进正常业务结果

上游可以在响应中回显认证材料。HTTP 转发会检查已知的直接回显（I-05）。
把 secret 分段、重新编码或埋入允许字段仍可能逃过模式匹配；MCP 顶层 allowlist 也不能识别合法字段里的恶意编码。
HTTP 和 TCP 原生连接可以返回上游业务数据。Owner：Credential provider、协议模块。
验收：对每种凭据和 connector 用固定 canary 跑 response/error/header/log/artifact/argv 捕获，
覆盖已选择的变换 corpus，并声明无法保证任意隐蔽信道；优先缩窄返回 schema 与上游身份权限（G-06）。

### G. 管理页面/身份被接管

攻击者让浏览器执行同源脚本，可读取 bootstrap token，或在 OIDC 模式读取 CSRF 并以当前 cookie 发起写操作，然后创建广泛 capability或改变连接。HttpOnly 防止读取 cookie，不抵抗同源脚本控制。
I-16 的一次性 key 清理、no-store 与 401 处理降低意外暴露，不能阻止这种控制面接管；
静态目录可写同样会改变可信前端。Owner：Web/Identity/部署运维。
OIDC、精确Host/Origin与CSRF已通过本地协议/浏览器验证；剩余验收：管理员角色、跨 workspace 管理拒绝、外部TLS与响应安全策略测试；
只读静态产物和发布来源验证；远程页面对本地监听地址的请求不能越过规定的浏览器边界（G-01/G-08）。

### H. 用可用性故障抹掉审计或重复副作用

Agent 高频并发请求、上游长时间不响应、审计 DB 不可用；攻击者在响应丢失后重试有副作用动作。
deadline/大小/cancel/circuit breaker 有局部证据（I-11/I-13），但 quota 与统一并发限额仍缺失；
审批/幂等状态机已由 [ADR-0016](adr/0016-no-unified-approval-idempotency.md) 决定不实现，断连重试造成的重复副作用作为已接受残余风险。
当前 Agent audit 写失败只记日志，业务结果仍可返回；管理审计已在执行前失败关闭，完成记录两秒超时后保留已提交结果并告警（I-19）。取消或输出拒绝也不表示外部副作用未发生。
Owner：Gateway/Policy/Audit/运维。验收：饱和流量、慢上游、审计故障与断连重试，
证明既定限额和故障策略；不验证“同 idempotency key 并发只执行一次”，该性质不在当前承诺内（G-05/G-09）。

## 5. 最小审计事实与现有保证的上限

当前 [AuditEvent](../crates/veilway-domain/src/audit.rs) 定义以下事实：

- 关联：invocation `id`、workspace、Agent、session、可选 run、MCP request id、occurred_at。
- 决策：tool name、contract version、capability id、decision_allow、status、error_code。
- 执行：connector ref、latency_ms、bytes_in/bytes_out。
- 输入：`normalized_input_hash`，不保存 raw request/body、Authorization、Cookie 或上游响应正文。

[MCP gateway](../crates/veilway-mcp/src/gateway.rs) 构造工具事件，由 [store](../crates/veilway-persistence/src/store.rs) 写入数据库。原生连接在独立记录中保存访问元数据，见 [原生连接运行说明](84-native-connection-operations.md#访问记录)。

管理员独立事件包含issuer、subject、管理session、动作/结果、方法、路由模板和服务端request ID；前置门控、完成记录故障及匿名分配限制见I-19。它不自动修复Agent审计策略。

以下不是当前已提供的保证：

1. **不可篡改与必达**：领域接口要求 append-only，数据库管理员仍可更改行；没有外部不可写回 sink，
   没有持久 outbox；两条Agent数据路径写审计失败后只日志告警并继续返回。管理员前置审计已单独失败关闭。
2. **每个入口均有拒绝事件**：auth extractor、某些解析/规则查找失败发生于 invocation 审计前。
   不能把已测业务事件说成包含全部认证失败、管理变更和启动失败的完整审计链。
3. **元数据天然无敏感内容**：run id、MCP request id 和名称等含调用方提供的字符串；
   固定字段形状不阻止恶意调用方自行填入敏感文本。应限制长度/格式并对日志、导出及 UI 渲染验证。
4. **hash 是匿名化**：低熵输入可被枚举匹配；哈希不能充当数据分类或 PII profile。
5. **保留与关联齐全**：90 天保留/删除/导出、HTTP request id 到 invocation 的统一关联、
   query fingerprint/namespace/command class、必要的 token/model usage 和 metrics 尚未全部交付。

验收应同时检查成功、拒绝、上游错误、超时、取消、鉴权失败、管理变更、审计存储不可用，
对每类明确“是否记录、何时持久、失败如何处理”；不能只断言某次调用后表里存在一行。

## 6. 未关闭风险、责任组件与验收出口

优先级是实施排序，非漏洞评级；“阻塞生产声明”表示当前不能宣称已满足原始计划的对应性质。

| 缺口 | owner / 关联任务 | 具体交付与验收条件 |
|---|---|---|
| G-01 生产身份、发送方密钥运维、管理身份过宽 | Identity + transport；P2-01/02，D-002/005/006 | 管理员OIDC本地闭环已交付，JWT/DPoP受控profile见I-21/I-22，继续外部IdP部署、角色、Agent OIDC/OAuth、发送方密钥生命周期与生产轮换；通过过期、错误 audience、scope 升级、重放、跨 workspace 管理负例。Client key 本轮只关闭其生命周期范围；阻塞完整身份出口 |
| G-02 撤销与在途请求 | Session、原生连接、部署工具 | 原生连接复核授权并在撤销时断开。已提交的上游事务和外部副作用仍由上游处理 |
| G-03 部署网络与上游地址身份 | ConnectionDialer、部署 | 应用可连接部署网络可达的内网服务。网关固定本次解析结果做拨号，保留原主机名验证 TLS。隔离网段和出口由部署环境控制 |
| G-05 quota、policy version 与 Agent 滥用（审批/幂等/补偿已接受为范围外） | Policy + gateway + control plane；P2-03/05、P4-09 | 并发配额原子执行；policy version 发布与撤权及时生效；真实 Agent prompt-injection 与选工具评估。审批/幂等/补偿不实现（[ADR-0016](adr/0016-no-unified-approval-idempotency.md)）；接受“不承诺 at-most-once / exactly-once”的残余风险，重复调用安全由 Agent 客户端/框架和上游系统负责 |
| G-06 完整 non-leak/PII 与恶意输出矩阵 | Credential + connector + projector；P3-04、P4-06、P8-01 | 每个协议捕获 Agent 环境、RPC、MCP、HTTP、错误、stdout/stderr、日志、临时文件/产物与 argv 的 canary；嵌套 schema 与输出 profile 明确；记录任意编码与已授权数据外传的限制 |
| G-08 浏览器与部署 TLS/静态内容信任 | Web + HTTP transport + 部署运维；P7/P8 | 保留已有Origin/Host门禁；继续生产TLS/反代设置、适当CSP等响应策略与完整跨站测试；Rust 服务真实全链路浏览器验证；除已审计的管理员本地凭证查看外 UI 不显示上游 secret，401/403/迟到请求分离、静态目录不可写 |
| G-09 审计故障、篡改、保留与 DoS | Audit + persistence + SRE；D-008、P1-04、P8-04/06 | 管理审计故障门控/有界完成已验收；继续Agent失败策略/持久队列、外部append-only sink/最小DB权限；90 天保留与删除/导出；metrics、并发/慢上游/存储故障和恢复负载证据 |
| G-10 真实 secret backend 与动态租约 | Credential + secret 平台运维；P3-01a、P5-01 | 实际 Infisical 版本/区域/TLS/权限撤销验收；workload identity、动态数据库签发/续租/撤销及到期断连。Env 进程内值重读、access-token cache TTL 不等于动态 credential lease |
| G-11 MCP 未完整协议/业务 surface | MCP + transport；P4-01/02/05/06/09 | 完成本轮 version/session/cancellation 独立审查与集成；Origin/Host与固定audience见I-20/I-21；OAuth资源发现另验收；resources/progress/status、业务分页、contract 兼容与真实客户端/Agent 矩阵。两版本 tools 测试不等于全规范认证 |
| G-12 DB 与发布运维灾难恢复 | Persistence + 发布运维；P1-03、P8-03/05/06 | PostgreSQL TLS/HA/最小角色、备份恢复/保留删除、版本升级与 rollback；身份迁移停旧服务演练；remote CI、AMD64/目标架构与全新机器复现。当前 Linux arm64 产品 smoke 不替代这些证据 |

## 7. 复验规则与当前判断

信任边界变化（新增 secret provider、broker operation、网络 route、管理员接口、
协议版本或缓存）必须更新对应 I/G 行，并增加穿过公开 seam 的负例。测试只验证自己运行的环境：
fixture、真实服务、rootful/rootless、Linux 架构、浏览器 API fixture 应在验收记录中明确标注。
具有外部依赖而被 `ignored` 的测试不能计为通过，远程 CI 定义存在也不等于已在 CI 执行。

剩余验收重点包括外部身份部署、上游凭据服务、审计运维及授权范围内的使用风险。原生连接记录包含访问元数据，SQL、命令和响应正文不进入记录。 [原生连接运行说明](84-native-connection-operations.md#访问记录)
