# Veilway 实施任务计划

版本：v0.8（2026-10-09）  
状态：实施中；MVP tracer bullet、插件运行时、Direct/Discovery MCP 和安全包准入已落地，本文保留剩余阶段与验收计划

## 0. 路由判断与交付策略

项目最初只有调研和架构文档；现在已经有可运行的 Rust/Vue tracer bullet。按 `ask-matt` 的流程，这不是一个适合一次性完成的单一 feature，而是一个需要多个 session 的 greenfield effort：

```text
/setup-matt-pocock-skills
        ↓
/wayfinder       解决身份、策略、凭据、部署和首发能力的关键决策
        ↓
/to-spec         把决策地图收束成可构建规格
        ↓
/to-tickets      生成带 blocking edges 的 tracer-bullet tickets
        ↓
/implement       每张 ticket 独立执行 TDD，再做 Standards + Spec review
```

本文件是进入 wayfinder 前的初始 shared map 和建议的交付顺序，不替代后续规格评审。实现阶段应从本文件和最终规格中领取 ticket，不应直接把整份计划作为一个大 ticket 开发。

## 0.1 当前基线与下一步优先级

已完成的可验证基线：

- Core 不依赖具体应用 SDK；应用以签名、digest-addressed、out-of-process 插件接入。
- 插件生命周期为 `installed → verified → enabled → workspace bound → capability granted`；未绑定插件不进入 Agent surface。
- MCP 同时支持 Direct 与 Discovery：小而稳定的固定业务 action 直接暴露；大目录只暴露 `search_actions`、`get_action_guide`、`execute_action`，并在调用时重新授权。
- 插件包已支持 manifest/runtime/SBOM digest、Ed25519 publisher signature、quarantine、启动时 digest 复验、RPC 超时/崩溃恢复和 circuit breaker。
- ProcessPluginHost 默认启用平台可用的 CPU/内存/进程数、`no-new-privileges` 和独立 session 约束；已增加受信任 Docker/Podman launcher，支持非 root、只读 rootfs、network none、capability drop、tmpfs、memory/pid/cpu、seccomp/AppArmor 参数；实际部署仍需提供经过审核的 base image/runtime profile。
- 每次调用的管理审计都保留 contract version、connector ref，以及插件的 id/version/immutable artifact digest/signer；Core action 的 implementation 为 `null`。
- `tools/list` 已支持稳定排序和 opaque HMAC cursor 分页；cursor 绑定 workspace、agent、MCP session、catalog revision 和 15 分钟过期时间，跨主体、篡改、过期或目录变化都会拒绝。
- 管理面已提供只读 Plugin Catalog seam 和 `/api/v1/plugin-catalog` 搜索/按需安装 API；catalog 元数据与已安装状态分离，安装仍必须经过 immutable package admission，且不会自动绑定 workspace 或暴露 Agent 工具。
- 远程 HTTPS Catalog 已支持独立 Ed25519 信任根、原始索引字节签名、过期时间、有界拉取和五分钟刷新；安装请求固定用户选中的 digest，拒绝刷新后发生变化的条目。
- 升级和回滚切换 runtime 后会排空旧版本已接收的调用，再异步停止旧进程；停用也先撤销可见面，再等待在途调用完成。
- 插件整次同步调用（含启动与多轮 Broker RPC）按签名 Manifest 的 `timeout_ms` 限制，最大 120 秒；超时终止该进程实例，避免复用失步的 RPC 流。长任务应返回运行 ID 并单独查询进度。
- MCP SSE 对 workspace 绑定和能力授予先按事件归属过滤，再按当前 session 的 Direct/Discovery catalog 指纹过滤 `tools/list_changed`；跨 workspace 的无关变更不会触发目录重算，流会定期复核会话并在撤销/过期后关闭。

下一阶段按以下顺序推进，避免先把大量应用 SDK 重新塞回 Core：

1. **包分发治理**：OCI Distribution puller、detached attestation、固定 digest admission、基础 SBOM denylist/severity admission 和运行时启动失败 quarantine 已完成；外部漏洞数据库扫描仍待补齐。
2. **运行时隔离**：容器 launcher、默认 deny 参数、持久 owner 恢复和可选 rootless 服务端预检已落地；仍需在 rootless 部署环境中完成内核隔离/生命周期、镜像供应链和真实 egress 验证。
3. **凭据与连接**：插件 Credential Broker continuation 已完成 manifest operation/host/path/method 校验和 secret-shaped response 拒绝；Vault KV-v2、Infisical Universal Auth provider、流式响应上限、统一 wiring、环境 provider 默认零缓存/有界 TTL 已完成。Infisical 已通过协议/Agent fixture 回归，真实部署、更多 workload identity、动态凭据签发/续租/撤销和 connector-specific response schema 仍待完成。进程环境重读不等于外部 shell 在线轮换。
4. **升级运维**：side-by-side upgrade、健康检查、旧 revision 持久化、rollback、manifest diff acknowledgement、catalog revision、旧缓存失效、运行时 drain、动作总时限及 workspace 级 MCP 事件过滤已完成；生产环境仍需压测高并发长调用和事件流负载。
5. **开发者生态**：插件 SDK、manifest/schema/conformance kit、只读 JSON catalog、签名 HTTPS/OCI catalog 及 Redis/MySQL 独立插件已完成；更多官方插件、私有 registry 完整认证矩阵仍待补齐，默认关闭。Redis/MySQL 连接与实测边界见第 9–15 节及后续验收检查点。

> **2026-10-19 范围决策**：统一审批/幂等/补偿状态机（P4-07、MCP-D-005/006、MCP-008、T-010c）不纳入当前产品范围，见 [ADR-0016](adr/0016-no-unified-approval-idempotency.md)。现有 `approval_required` 仅作为静态拒绝门禁；重复调用安全由 Agent 客户端/框架和上游系统负责。未来开放 Redis/MySQL 写操作时须重新评估重试与结果未知语义。

工具数量治理的默认决策：每个 workspace/session 先给 3–5 个高频 Direct tools，Direct pack 通常不超过 20 个；超过该范围按 domain/权限拆 pack，或切换 Discovery。Discovery 的 action id、schema、连接和风险由 Core catalog 固定，绝不等价于 `run_sql`、`run_redis`、`call_url` 或 shell 等万能工具；任何发现结果都不能替代 `tools/call` 时的 capability、资源、审批和连接重授权。

同类产品与协议依据见：[插件生态调研](08-plugin-ecosystem-research.md)、[官方工具发现机制调研](08-official-tool-discovery-research.md)、[MCP 竞品调研](06-mcp-competitor-research.md)。

完整 P0–P8 状态及后续缺口请以[完成账本](18-completion-ledger.md)对照本计划核验；上述插件优先级不能替代生产身份、存储、治理、管理 UI 和交付要求。

## 1. 目标、边界和首发版本

### 1.1 产品目标

让 Codex、Zcode、Claude Code 等 agent 在不接触上游用户名、密码、API key、私钥或长期 token 的前提下，安全使用内部 API、MySQL 和 Redis。控制面提供账号、能力、分组、客户端密钥、出站代理和审计管理；数据面负责 session 校验、策略授权、凭据 broker、协议适配、响应脱敏和审计。

### 1.2 首发版本（MVP）

首发只承诺以下闭环：

1. 管理员登录并管理 workspace、agent、connector、credential reference 和 capability。
2. Agent 通过短期 session token 调用固定 MCP action；上游凭据只存在 gateway/connector 信任域。
3. 提供受 host/path/header allowlist 约束的 HTTPS 代理，默认 deny 未匹配目标，禁止任意 URL/任意 CONNECT。
4. MySQL 先提供固定业务 action；原生 MySQL connector 作为第二阶段显式 capability，默认关闭。
5. 每次请求都有结构化审计事件、延迟、结果状态和脱敏后的 usage 信息。
6. Rust 单端口服务同时提供 API 和 Vue SPA 静态文件，并支持 Docker 运行。

### 1.3 明确不放入 MVP

- 任意 SQL、任意 Redis command、任意 URL 或任意 TCP 的万能代理。
- 将 Vault、云 STS、数据库密码或上游 OAuth token 返回给 agent。
- 复杂多租户计费、完整商业套餐体系、跨区域高可用控制面。
- 在没有隔离和授权模型前开放原生 MySQL/Redis 端口。

## 2. 待 wayfinder 先解决的决策

这些决策会影响多个模块，不能在实现过程中临时拍板：

| 决策 ID | 问题 | 当前建议 | 影响 |
|---|---|---|---|
| D-001 | 控制面数据库 | PostgreSQL 生产、SQLite 仅本地开发；Rust 使用 SQLx migrations | 所有资源模型、审计查询、部署依赖 |
| D-002 | Agent 身份 | MVP 使用 OIDC device/PKCE 或受 audience 约束的短期 JWT；长期支持 DPoP/mTLS | session、撤销、CLI bootstrap |
| D-003 | 凭据来源 | 定义 `CredentialProvider` seam，先接 Vault/Infisical 之一，禁止 `get_secret()` 出现在业务 interface | connector、轮换、部署安全 |
| D-004 | 首发数据面 | MCP fixed action + 受限 HTTPS proxy；原生数据库协议后置 | MVP 范围和安全审计成本 |
| MCP-D-001~011 | MCP 专项设计 | 见 [MCP Capability Gateway 设计](05-mcp-design.md)，先锁定 transport、manifest、版本、审批、长任务、工具密度和 Direct/Discovery surface 语义 | MCP 扩展性、agent 可用性和兼容性 |
| D-005 | 管理员认证 | OIDC 优先；本地开发允许单管理员 bootstrap，生产禁用静态默认密码 | Admin API、前端登录态 |
| D-006 | 多租户边界 | 资源主键均带 workspace，策略决策显式绑定 workspace/agent/run | 数据模型、审计、查询过滤 |
| D-007 | 前端状态 | Vue 3 Composition API；服务端状态用 query composable，Pinia 只放跨页 UI/session 状态 | 组件结构和测试方式 |
| D-008 | 审计保留 | 默认保留 90 天，正文只存 schema 允许字段和 hash，不存 Authorization/cookie/secret | 存储成本、合规和导出 |
| D-009 | 静态资源交付 | 生产从 `/app/web/dist` 读取，Rust fallback 到 `index.html`；是否编译进二进制留作后续优化 | Docker、升级和缓存策略 |
| D-010 | 应用插件运行时 | 生产使用签名 OCI artifact + out-of-process PluginHost + versioned Plugin RPC；不使用 Rust cdylib 作为首发扩展接口 | 核心体积、隔离、升级和第三方接入 |

wayfinder 阶段的产出应是这些问题的 ADR/decision ticket，而不是代码。

## 3. 目标架构和模块边界

### 3.1 Rust workspace 建议

```text
crates/
  domain/          纯领域类型、错误、策略输入输出，不依赖 HTTP/数据库
  application/     session、authorize、execute-action、audit 等用例
  policy/          能力匹配、资源约束、速率/配额和审批决策
  credential/      CredentialProvider、短期 token/动态凭据租约
  adapters/
    http-proxy/    host/path/header allowlist、SSRF/redirect 防护
    mcp/           tool schema、参数校验、结构化结果
    mysql/         参数化查询和未来 session-scoped connector
    redis/         ACL、key namespace 和命令 allowlist（后置）
  transport/       Axum routes、auth middleware、request limits、SPA fallback
  persistence/     SQLx repositories、migrations、审计查询
  observability/   tracing、metrics、request correlation
  bin/             配置加载、启动、依赖组装和 graceful shutdown
```

关键 seam：

- `SessionService::validate`：把入口 token 解析成不会携带上游 secret 的 `Principal`。
- `PolicyAuthorizer::authorize`：输入 `Principal + Intent`，输出 capability、约束和过期时间。
- `CredentialProvider::execute`：只执行带凭据的 outbound operation，不返回 secret 字节。
- `ProtocolAdapter`：把已授权 intent 编译成受约束的上游请求。
- `ResponseSanitizer`：字段 allowlist、敏感值过滤、大小/错误统一。
- `AuditSink`：接收结构化事件，明确禁止记录 secret、原始 Authorization、cookie 和完整请求正文。

### 3.2 前端应用结构

```text
web/
  src/
    app/             router、auth/session、全局错误和 query client
    components/base/ BaseButton/Input/Card/Modal/Table/Pagination/Skeleton...
    components/domain AccountPlanBadge、UsageWindow、HealthTimeline、TransportBadge
    features/
      dashboard/
      accounts/
      groups/
      client-keys/
      usage/
      proxies/
      settings/
    composables/     useDashboard、useAsyncAction、usePagedQuery、useUiClock...
    lib/             API client、日期/格式化、权限和图表适配
    styles/          Tailwind v4 theme、design tokens、字体和 dark mode
```

页面路线：`/dashboard`、`/plugins`、`/accounts`、`/groups`、`/client-keys`、`/usage`、`/proxies`、`/settings`。业务页面只通过 API client 和 composable 访问数据，不在组件内拼接裸 fetch 或后端 DTO。

建议采用 Vue 3 + `<script setup>`、Vite/Rolldown、Tailwind CSS v4、ECharts、Lucide Vue、Day.js、Inter/JetBrains Mono；首发不引入 Element Plus/Ant Design，基础组件由项目维护以保持状态、无障碍和主题一致。

MCP 不作为普通业务页面或某个 connector 的附属功能实现。其专门设计见 [docs/05-mcp-design.md](05-mcp-design.md)，应用接入与插件生命周期见 [docs/07-plugin-architecture.md](07-plugin-architecture.md)，领域词汇见根目录 [CONTEXT.md](../CONTEXT.md)，架构取舍见 [ADR-0001](adr/0001-fixed-business-actions-for-mcp.md) 和 [ADR-0002](adr/0002-out-of-process-application-plugins.md)。设计包括 Tool Contract、Capability、Invocation、Result Projection、transport adapter、版本生命周期、审批、分页/取消和 agent eval。Phase 4 的实现必须以该文档的 `McpGateway` seam 为准；应用 action 只能通过启用的 Plugin Runtime 进入 catalog。

## 4. 阶段计划与依赖关系

### Phase 0：工程基线与决策地图

**目的**：把高风险的身份、凭据、存储、部署和首发协议决策锁定。

**任务**

- P0-01：执行 `/setup-matt-pocock-skills`，初始化 tracker、docs layout 和 labels。
- P0-02：建立 Rust workspace、Vue workspace、统一 lint/format/test 命令和 CI 基线。
- P0-03：完成 D-001 至 D-010 的 ADR/decision tickets；标注 unresolved assumptions。
- P0-04：定义 threat model、信任域、secret non-leak invariant 和最小审计字段。
- P0-05：定义 OpenAPI/MCP contract 生成策略，确定 DTO 与 domain 类型的边界。
- P0-06：完成 D-010 与 PLUG-D-001~008 的决策，锁定插件包、Plugin RPC、隔离、签名、workspace binding 和默认关闭策略。

**出口条件**：能从全新机器启动空服务和空 SPA；所有 blocking decisions 有 owner、验证方式和默认答案。

### Phase 1：控制面基础和持久化

**依赖**：Phase 0。

**任务**

- P1-01：实现配置加载、环境变量校验、启动日志、健康检查和 graceful shutdown。
- P1-02：创建 workspace、agent、connector、credential_ref、capability、policy_version、audit_event 等 migrations。
- P1-03：实现 repository trait 和 PostgreSQL/SQLite adapter；禁止 repository 返回 secret 明文到 API 层。
- P1-04：实现 request ID、structured tracing、metrics 和统一错误 envelope。
- P1-05：搭建 Axum API 分层和 SPA fallback；静态资源目录由配置/env 覆盖。

**出口条件**：`GET /healthz`、数据库迁移、错误格式、trace ID 和 `/app/web/dist` fallback 在集成测试中稳定通过。

### Phase 2：身份、session 和 capability policy

**依赖**：Phase 1；身份方案由 D-002/D-005 决定。

**任务**

- P2-01：实现管理员认证 middleware、workspace/agent principal 和 bootstrap 流程。
- P2-02：实现 session 创建、验证、过期、撤销、audience/scope 校验和 replay 防护。
- P2-03：实现 `authorize(principal, intent)`，覆盖 action、resource、tenant、TTL、quota、approval。
- P2-04：实现 client key 的创建、hash 存储、轮换、撤销、最后使用时间；只在创建响应中显示一次明文。
- P2-05：实现 policy versioning 和 deny-by-default。

**出口条件**：未授权、跨 workspace、过期、撤销、audience 错误和越权 action 均有红灯测试；成功路径不会产生上游 credential 字段。

### Phase 3A：应用插件运行时

**依赖**：Phase 1、Phase 2；详细设计见 [应用插件架构](07-plugin-architecture.md)。

**任务**

- P3A-01：定义 Plugin Manifest、namespace、action/resource/prompt contract、plugin API compatibility 和 conformance lint。
- P3A-02：实现 OCI catalog、签名/digest/SBOM 校验和 quarantine；未校验 artifact 不得启动。
- P3A-03：实现 out-of-process PluginHost、versioned Plugin RPC、health、资源限制和 crash recovery；禁止 Rust cdylib 作为首发扩展接口。
- P3A-04：实现 Credential Reference、plugin egress policy、broker client 和结果二次 sanitizer；插件不能拿到任意 secret 或 Core DB。
- P3A-05：实现 installed → enabled → workspace bound → capability granted 生命周期；默认插件不运行、不可见。
- P3A-06：实现 plugin action 到 Direct/Discovery MCP catalog 的映射；卸载/禁用后 call-time authorization 立即失效。
- P3A-07：实现 side-by-side upgrade、manifest diff、rollback 和 plugin provenance audit。
- P3A-08：提供独立 Plugin SDK/conformance runtime；至少用 GitHub 只读插件验证“不改 Core 即可安装新应用”。

**出口条件**：Core 不依赖具体应用 SDK；独立 SDK/示例插件不进入 `veilway-server` 依赖图；未安装/未绑定插件不出现在 Agent surface；插件崩溃不影响 Core；插件升级可回滚；从 plugin input/output、日志、审计和 MCP result 中无法取得上游 secret。

### Phase 3A-应用接入策略：按需安装的插件目录

应用接入不作为 Core 的编译期功能清单。Core 只交付稳定的插件协议、目录、策略、凭据 broker、MCP gateway 和管理页面；GitHub、Slack、飞书、MySQL、Redis、内部 SaaS 等都以独立 artifact 发布，用户按 workspace 需要安装和绑定。这样应用数量增长时，Core 二进制大小、升级频率和供应链风险不会随 connector 数量线性增长。

| 层次 | 随 Core 发布 | 按需插件发布 |
|---|---|---|
| 运行时 | PluginHost、RPC、sandbox seam、health/circuit breaker | 应用 SDK、协议适配、action handler |
| Agent 面 | policy、Direct/Discovery、schema validation、projection、audit | manifest 中声明的 action/resource/prompt contract |
| 凭据 | Credential Broker、opaque reference、租约/轮换接口 | 所需 credential type、scope 和 egress host 声明 |
| 前端 | Plugin Catalog、安装/启停/绑定、通用 config schema 表单 | 可选的 schema，不把应用专属页面打进 Core |

插件安装流程必须是显式的：`catalog → install → verify/quarantine → enable → workspace bind → capability grant`。仅安装不能让 Agent 看到工具；仅启用也不能获得 workspace 凭据。插件升级采用 immutable digest + side-by-side health/contract check + rollback，卸载后保留审计 provenance，但立即阻止新调用。

首批插件按风险和复用价值排序：

1. GitHub/HTTP SaaS 只读插件，验证 OAuth、egress、分页和 Direct/Discovery 体验。
2. Slack/飞书等消息插件，验证写操作 approval、幂等和结果投影。
3. MySQL/Redis 插件，默认只提供固定业务 action；原生连接器必须是独立、显式 capability，不阻塞 MCP/HTTPS MVP。
4. 内部应用插件，复用同一 manifest/RPC/conformance kit，不向 Core 增加内部 SDK。

插件阶段的完成证据：在不重新编译 Core 的情况下安装一个新应用；未绑定 workspace 的插件完全不出现在 `tools/list`；启停、撤销、升级和回滚都能让旧 Agent 缓存立即失效；插件包、runtime、凭据、日志和审计中均不存在可回收的上游 secret。

### Phase 3：凭据 broker 与受限 HTTPS proxy

**依赖**：Phase 2、D-003；应用级出站调用由 Phase 3A 的 PluginHost 承载，但 HTTPS proxy core path 可独立先行。

**任务**

- P3-01：定义 `CredentialProvider`，接入 Vault KV-v2/环境 provider；按 opaque reference 读取受限 `value` 字段，流式限制响应，不暴露 `get_secret()`。
- P3-01a：接入 Infisical 或云 secret manager；实现 workload identity、短租约/轮换和 provider-specific response contract。
  - Infisical Universal Auth、固定 scope 读取和 token 有界缓存已实现，验证边界见第 23 节；更多身份、动态租约和真实部署验收保持待办。
- P3-02：实现 host/path/header allowlist、固定 upstream、超时、响应大小、redirect 和 DNS rebinding 防护。
- P3-03：实现禁止任意 CONNECT、内网/metadata 地址和未匹配 host 的规则。
- P3-04：实现出站凭据注入和响应脱敏；错误中不泄露内部 URL、header、堆栈或 secret。
- P3-05：完成代理运行指标：请求数、状态、延迟、上游错误、字节数和拒绝原因。

**出口条件**：代理可以调用一个真实或 mock HTTPS upstream；从 agent 请求、日志、审计和错误响应中都无法取得上游 secret；SSRF/redirect/allowlist 测试通过。

### Phase 4：MCP fixed-action gateway

**依赖**：Phase 2、Phase 3A 的 PluginHost/catalog seam，以及 Phase 3 的 credential/response seam。

**任务**

- P4-01：按 [MCP 设计文档](05-mcp-design.md) 实现 `McpGateway` protocol adapter、initialize、版本协商和 capability fallback；HTTP/stdio/SSE 差异不得进入 policy/executor。
- P4-02：实现 Core + Plugin Manifest 合并后的 ToolContract catalog、schema lint、发布/弃用生命周期、Capability Pack 和 discovery filtering；tool list 过滤不能替代 call-time authorization。
- P4-03：定义第一批有界业务 action（例如 `customer.summary.read`、`orders.recent.list`、`project.read(view=overview|deployments|cache)`），禁止任意 SQL/URL/Redis command，并为每个 action 声明风险、幂等、资源绑定和 output profile。
- P4-04：为每个 Capability Pack 设定可见 toolset 和数量评估；小目录使用 Direct，大目录切换到受控 Discovery；超过阈值时拆 pack/endpoint，不开放无约束 meta-tool。
- P4-05：用 JSON Schema/typed input 校验参数，绑定 capability resource constraints；cursor 必须 opaque 且绑定 session/tool/filter/expiry。
- P4-06：实现 `ActionExecutor`、`ResultProjector` 和结构化 error codes，执行字段 allowlist、PII/secret scrub、output schema、分页、大小上限、timeout、cancel 和 progress。
- P4-07：**不纳入当前范围**（2026-10-19，见 [ADR-0016](adr/0016-no-unified-approval-idempotency.md)）。不再实现 approval/idempotency state machine；现有 `approval_required` 仅为静态拒绝门禁。未来写操作若需要重试/去重，须另开决策；不得把 approval 或 connector_ref 设计成 agent 可改写的 tool input。
- P4-08：记录 MCP invocation 的 request/run/session、contract version、decision、connector、latency、bytes、token/usage（如适用）、状态和拒绝原因。
- P4-09：增加 protocol/security/agent eval，分别验证 Direct 与 Discovery：模型能选对 tool 或 action、正确读取 schema、处理错误/分页/审批，且不会被 upstream prompt injection 引导越权。

**出口条件**：MCP client 只能发现当前 profile 授权的 Direct tools 或 Discovery meta tools；即使 action/tool 曾出现在 discovery 结果中，撤销/改策后的 execute/call 仍会重新拒绝；token audience 错误被拒绝；上游 token 不会被透传；结果和错误均经过 sanitizer；transport、contract version、分页、取消和错误语义有兼容性测试。

### Phase 5：MySQL connector（显式 capability）

**依赖**：Phase 2、D-004；不阻塞 Phase 3/4 的 HTTP/MCP MVP。

**任务**

- P5-01：先实现只读、库/表受限的动态账号租约和连接生命周期。
- P5-02：优先把业务需求包装为参数化 action；仅在明确批准后开放 session-scoped native connector。
- P5-03：限制连接数、查询超时、结果行数、事务、危险语句和 schema 探索。
- P5-04：审计 query fingerprint、表范围、行数、耗时和结果状态，不记录完整 SQL 参数中的敏感值。

**出口条件**：connector 默认不可用；启用时只能访问指定 schema/table；动态账号过期或 session 撤销后连接停止工作。

### Phase 6：Redis connector（后置）

**依赖**：Phase 5 的 connector seam 和 D-004。

**任务**

- P6-01：实现 Redis ACL、key namespace/prefix、命令 allowlist 和 TTL 上限。
- P6-02：实现固定 action 优先的 get/set/list 能力，禁止未经策略批准的命令透传。
- P6-03：记录 key namespace、command 类别、耗时、字节数和拒绝原因，过滤值内容。
- P6-04：覆盖 cluster、断线重连、超时和撤销场景。

**出口条件**：跨 namespace、危险 command、超限 payload 和 session 过期均被拒绝；connector 不返回 ACL/连接凭据。

### Phase 7：管理后台与设计系统

**依赖**：Phase 1 API shell；按页面可与 Phase 2-6 并行，但页面 contract 必须先固定。

**任务**

- P7-01：搭建 Vue 3 app shell、路由、登录态、主题 tokens、暗色/亮色切换和全局错误处理。
- P7-02：完成基础组件：Button、Input、Textarea、Switch、Checkbox、Card、Modal、Popover、Segmented、Tag、Pagination、Skeleton、ColorPicker。
- P7-03：Dashboard：并发、成功/失败率、模型调用、token 吞吐、延迟图表和实时刷新。
- P7-04：Accounts：多平台凭据引用/OAuth 状态、套餐徽标、配额窗口、并发限制、权重和出站代理绑定。
- P7-05：Groups 与 Client Keys：分组策略、key 创建/轮换/撤销、限额和使用概览。
- P7-06：Usage：分页、筛选、请求阶段耗时、requested/upstream/upstream-response model、token 明细和脱敏详情。
- P7-07：Proxies 与 Settings：节点、健康探针、主题、系统参数和危险操作确认。
- P7-08：Plugins：插件 catalog、签名/版本/权限、安装/启用/停用、workspace binding、Capability Pack、manifest diff 和 runtime health。
- P7-09：为 loading/empty/error/permission/expired/quarantine/upgrade-failed 七类状态补齐页面级 UX 和可访问性。

**出口条件**：每个管理资源都有列表、详情、创建/编辑/撤销或删除的明确状态；无页面依赖 secret 明文；移动窄屏和键盘操作通过基本验收。

### Phase 8：安全、可观测性和发布

**依赖**：Phase 3-7 的功能闭环。

**任务**

- P8-01：安全测试：SSRF、DNS rebinding、header injection、token audience、replay、越权、跨 workspace、secret log leak。
- P8-02：契约测试：OpenAPI/MCP schema、前后端 DTO、分页/错误 envelope 和版本兼容。
- P8-03：集成测试：PostgreSQL、mock Vault/credential provider、mock upstream、MySQL/Redis testcontainer。
- P8-04：负载和混沌测试：并发、上游慢请求、限额、撤销中的连接、broker 不可用和审计写入失败。
- P8-05：Docker image、migration job、非 root 运行、只读 filesystem、egress allowlist、health/readiness probes。
- P8-06：发布 runbook、备份/恢复、密钥轮换、审计保留/删除和 incident response。
- P8-07：插件安全与兼容性：签名/digest、SBOM、sandbox、崩溃隔离、跨 workspace、manifest diff、side-by-side upgrade/rollback 和 secret leak regression。

**出口条件**：CI 通过 format/lint/unit/integration/e2e/security；镜像可在单端口启动；发布回滚和 credential rotation 有演练记录。

## 5. 首批 tracer-bullet tickets（建议拆分）

这些不是最终 tickets，而是 `/to-tickets` 应生成的粒度和阻塞关系示例：

| Ticket | 结果 | Blocking edges |
|---|---|---|
| T-001 | Rust/Vue workspace、CI、启动空壳 | P0-01、P0-02 |
| T-002 | 配置、`/healthz`、Axum 错误 envelope、SPA fallback | T-001 |
| T-003 | workspace/agent/connector/capability migrations + repositories | T-001、D-001 |
| PLUG-001 | Plugin Manifest、namespace/action collision 和 conformance lint | T-001、D-010、PLUG-D-001 |
| PLUG-002 | Versioned Plugin RPC + mock adapter | PLUG-001、PLUG-D-003 |
| PLUG-003 | OCI catalog、signature/digest/SBOM verification、quarantine | PLUG-001、PLUG-D-001、PLUG-D-008 |
| PLUG-004 | Out-of-process PluginHost、health、limits、crash recovery | PLUG-002、PLUG-D-002 |
| PLUG-005 | Credential Reference、egress policy 和 broker client | PLUG-004、PLUG-D-004 |
| PLUG-006 | Installed/enabled/bound lifecycle + workspace binding | PLUG-003、PLUG-004、PLUG-D-005 |
| T-004 | principal、session validate/revoke/expiry | T-002、T-003、D-002 |
| T-005 | deny-by-default policy authorizer | T-004、D-006 |
| T-006 | client key hash、轮换、撤销 API | T-004、T-003 |
| T-007 | credential provider seam + mock provider | T-005、D-003 |
| T-008 | 受限 HTTPS proxy vertical slice | T-007、T-002 |
| T-009 | MCP initialize/tool/call vertical slice | T-005、T-007 |
| T-010 | 一个固定 MCP action 到 mock upstream | T-009 |
| T-010a | ToolContract manifest/catalog/version/deprecation | T-009、MCP-D-002、MCP-D-003 |
| T-010b | Result projection、error codes、pagination/cancel/progress | T-010、MCP-D-008 |
| T-010c | **不纳入当前范围**（[ADR-0016](adr/0016-no-unified-approval-idempotency.md)）：不做 approval/idempotency state machine | — |
| T-010d | MCP protocol/security/agent eval suite | T-009、T-010、T-010a、T-010b |
| T-010e | Capability Pack/tool density filtering | T-010a、MCP-D-010 |
| T-010f | Discovery surface/action guide/constrained execute | T-010a、MCP-D-011 |
| PLUG-007 | Plugin actions → MCP Direct/Discovery catalog exposure | PLUG-006、T-010a、T-010f |
| PLUG-008 | Generic plugin admin API/UI and config schema form | PLUG-006、T-011 |
| PLUG-009 | Side-by-side plugin upgrade/rollback and audit provenance | PLUG-004、PLUG-006 |
| PLUG-010 | Example GitHub/internal HTTP plugin + conformance suite | PLUG-005、PLUG-007、PLUG-009 |
| T-011 | Vue shell + tokens + auth/session states | T-002、D-007 |
| T-012 | Accounts/Groups/Client Keys 管理页面 | T-003、T-006、T-011 |
| T-013 | Usage audit API + paged table | T-003、T-011 |
| T-014 | Dashboard metrics + ECharts cards | T-013、T-011 |
| T-015 | MySQL fixed action / connector spike | T-007、D-004 |
| T-016 | SSRF/secret-leak/security regression suite | T-008、T-009、T-010 |
| T-017 | Docker single-port release image | T-002、T-011、T-016 |

每张最终 ticket 都应包含：用户价值、明确的输入/输出 contract、测试先行场景、非目标、blocking edges 和完成证据。数据库/Redis 原生 connector 不应成为 MCP/HTTPS MVP 的 blocker。

## 6. 测试与质量门槛

### 后端

- Domain/policy：纯 Rust 单元测试、property tests，覆盖 deny-by-default、TTL、workspace 隔离和 quota。
- HTTP/MCP：Axum integration tests，覆盖认证、错误 envelope、取消、超时、大小限制和 schema。
- Credential：mock provider 断言“只收到执行请求，不向调用者返回 secret”；日志捕获测试扫描敏感模式。
- Persistence：migration/repository tests；关键查询包含 workspace 条件。
- Security：SSRF payload corpus、redirect/DNS 变化、header 注入、replay、越权和撤销竞态。
- Connector：testcontainers 或等价隔离环境；MySQL/Redis credential/ACL 到期后必须失效。

### 前端

- 组件：键盘、focus、禁用、loading、错误、暗色模式和响应式快照/交互测试。
- Composable：分页、重试、取消、乐观更新、过期 session 和权限拒绝。
- 页面：每个 feature 的 happy path + empty/error/permission/expired states。
- E2E：登录 → 创建 capability → 调用 mock action → Usage 查看审计 → 撤销 session 的最小闭环。

### 统一 DoD

1. 代码、迁移、API schema、前端页面和测试在同一 ticket 内闭环。
2. 不把 secret 写入 response、日志、审计、浏览器 localStorage 或构建产物。
3. 失败行为有可观察的 request ID、结构化错误和审计结果。
4. 通过 lint、format、unit、integration、e2e 和与 ticket 相关的安全回归测试。
5. 完成 `/code-review` 的 Standards + Spec 双轴 review。

## 7. 推荐交付顺序

先交付一条可演示、可审计且安全边界清晰的 tracer bullet：

```text
空壳启动
  → workspace/session
  → deny-by-default capability
  → plugin manifest + mock PluginHost
  → workspace 绑定一个插件和 capability pack
  → mock credential provider
  → 一个 Direct MCP action
  → 审计事件
  → Vue 管理页查看结果
  → Docker 单端口发布
```

然后并行扩展受限 HTTPS proxy、Discovery surface、更多插件、真实 credential backend 和 MySQL；Redis 原生 connector 最后进入独立决策和实现周期。这样可以尽早验证“用户选择插件后，agent 能完成业务动作，但永远拿不到上游 secret”这一核心不变量，而不会把所有应用 SDK 提前打进 Core。

## 8. 初始落地顺序（保留设计背景）

在开始编码前，建议按以下顺序继续：

1. 执行 `/setup-matt-pocock-skills`，确认 tracker 和 docs 目录约定。
2. 运行 `/wayfinder`，逐项关闭 D-001 至 D-009，尤其是身份、凭据 backend、MVP 协议和多租户边界。
3. 用 `/to-spec` 把已确认的决策整理为 API、数据模型、威胁模型和验收标准。
4. 用 `/to-tickets` 生成真正可领取的 tickets；每个 ticket 结束后 fresh session 执行 `/implement`。
5. 第一张实现 ticket 从 T-001/T-002 开始，随后完成 PLUG-001~006 的最小插件运行时，再完成 T-004、T-005、T-007、T-009、T-010 的 Direct MCP 安全闭环。

## 9. 实施检查点：2026-09-29

按 ask-matt 的实现路径，优先完成已选公共 seam 的可运行闭环；不是将所有初始 tickets 宣布完成。

| 交付 | 状态 / 验收范围 |
|---|---|
| SSH / Redis 共享连接路由 | `veilway-connect`：直连、HTTP CONNECT、SOCKS5、最多 4 级 SSH 跳板；路由仅管理员可配 |
| SSH 主机身份与部署凭据 | 目标/逐跳指纹先验；密码不进入 command；stdin、临时 Docker config 和回显脱敏已实现 |
| SSH 管理面 | 创建、列表、更新路由与指纹；部署页面可配置、编辑；旧目标缺指纹明确阻断 |
| SSH Agent 回归 | MCP → 本地代理 → 真 SSH 跳板 → 真 SSH 目标；命令行为由 fixture 模拟；含跨 workspace 和路由越权负例 |
| Redis 独立应用插件 | `plugins/redis` 单独构建；固定 `project.cache.get`；不进入 server 应用依赖图 |
| Redis 凭据与网络 | Core 固定协议 broker；ACL 凭据、namespace、TLS 默认、代理/跳板、响应/时间限制 |
| Plugin connection binding | migrations 0009、按 workspace 持久化，恢复/升级/回滚验证，Core-only RPC context，通用管理 JSON 表单 |
| Redis Agent 回归 | 独立进程 + 签名准入 + MCP + HTTP CONNECT/SOCKS5 + SSH；namespace 隔离、拒绝万能参数、重启恢复与即时撤权 |

配置示例和测试命令见 [连接路由说明](09-connection-routing.md)。明确保留以下未完成项：

1. 真实 Docker image pull、rootless Docker/Podman sandbox 集成验收。真实 Redis 验收见下一检查点。
2. MySQL 独立插件与更多应用；Redis 原生客户端兼容仍需单独决策，不以 `run_redis` 替代。
3. Vault 短租约与自动轮换、Infisical、SSH 私钥/证书认证。Redis 私有 CA/mTLS 见下一检查点。
4. 原始阶段计划中的身份、生产存储、审批/长任务和前端完整 E2E 等仍须逐项核对，不能由本检查点推断完成。
5. 当前目录没有 Git 基线，不能执行基于 fixed-point diff 的双轴 code-review 或提交；继续进行源码边界检查、测试和静态分析。

## 10. 实施检查点：2026-09-30

- 新增 `VEILWAY_TEST_REDIS_SERVER` 可选实测模式：只启动临时 loopback 子进程，不接入既有数据库。
- 已在 Redis 8.0.5 兼容性基线上实跑两条 Agent 链路：独立签名插件 → MCP → HTTP CONNECT / SOCKS5 → SSH 跳板 → Redis。
- 验证 workspace namespace 隔离、绑定重启恢复、ACL 密码轮换后的旧凭据失败、更新凭据恢复、禁用 Redis 用户和停用插件撤权。
- 默认协议 fixture 继续保留，用于畸形帧、超大响应、secret 回显和 TLS 不降级等负例；不能以实测模式替代安全负例。
- Redis 私有 CA / mTLS：管理员只保存 credential refs，Core 每次解析受限 PEM/identity；新增真实 rustls 握手与 Agent → SOCKS5 → SSH → mTLS 协议 fixture 闭环，拒绝错误 CA/主机名和证书越权。
- HTTP 插件修复：合法 `/repos/...` 不再被错误拒绝；manifest、ProcessPluginHost 和 Core broker 共用规范路径校验，拒绝编码 traversal、空路径段和 URL parser 歧义。现阶段是 path-only contract，query 参数需另行设计。
- Core-only 凭据边界加固：manifest 准入和 ProcessPluginHost 均拒绝 `resolve_secret`，即使旧 manifest 声明该 operation，也不会进入注入的 broker；回归测试已复现并修复该纵深防御缺口。
- 当前 Docker daemon 未启动，未自动更改系统服务；真实 Docker/rootless 验收及第 9 节其余事项仍未完成。
- 本检查点执行结果：`cargo fmt --all -- --check`、`cargo clippy --workspace --all-targets -- -D warnings`、`cargo test --workspace --quiet` 均通过；真实 Redis 模式的两条服务链路与第三条 mTLS fixture 测试也通过。Redis 子进程已退出；server normal dependency tree 不含应用插件二进制、plugin SDK 或仅测试使用的 rcgen。
- 仍存在上游 `russh 0.54.5` 的 future-incompatibility 提示；不影响当前测试/Clippy 通过，但不能将此检查点称为完整生产发布验收。

## 11. 实施检查点：2026-09-30 SSH 私钥认证

- 新增管理员控制的 `password` / `private_key` 模式，目标及每一跳可独立配置。Core 解析未加密私钥并在指纹核验后签名；不增加 Agent 工具或私钥参数，不做密码自动回退。
- 迁移 0010 保留旧目标的密码模式；旧跳板 JSON 同样默认密码。新增真实 SQLite 升级回归，验证原凭据、指纹、镜像范围和跳板保留。
- 现有连接更新 API 支持原子切换认证方式与凭据引用；省略这些字段保留原值，避免旧客户端更新指纹时降级。部署 UI 和跳板编辑器均提供模式选择及引用编辑，不接收私钥材料。
- SSH Agent 测试共 14 项：新增真实目标私钥认证、目标与跳板不同私钥、管理员切换及兼容更新、错误/加密/超限私钥拒绝，证明模式误配时不会将 PEM/OpenSSH 私钥作为密码发送。Docker 命令行为仍由 fixture 模拟。
- Redis Agent 测试增至 6 项：4 条真实 Redis 8.0.5 链路覆盖 HTTP CONNECT/SOCKS5 与密码/私钥跳板组合，另 2 条为密码/私钥跳板上的 mTLS 协议 fixture；全部验证固定业务工具、越权拒绝、绑定恢复、隔离和撤权。真实 Redis 分支额外验证 ACL 密码轮换。
- 验证：工作区测试、14 项部署测试、6 项真实 Redis 模式测试、SQLite 升级回归、前端 vue-tsc/Vite 构建已通过。严格 Clippy 与格式检查继续作为出口门槛。
- 调试记录：早期独立 Redis 测试曾在插件初始化处触发既有 10 秒超时。直接握手探针及后续原始测试、完整工作区和真实 Redis 重跑通过；未放宽超时、未关闭沙箱，也没有把尚未确定的启动波动根因宣称为已修复。
- 环境凭据 provider 仍按引用缓存；测试负例使用不同引用隔离，生产在线更新应切换引用或使用无该缓存的 Vault provider，不能把宿主 shell 的环境变化视为运行中服务的轮换。
- 未完成目标不变：SSH certificate/加密私钥口令、Vault 短租约/自动轮换、Infisical、MySQL 独立插件、真实 Docker/rootless 验收、生产身份/存储/审批/长任务及完整前端 E2E。第 9 节的私钥条目由本检查点完成，不能推断其中其余事项完成。

## 12. 实施检查点：2026-09-30 加密 SSH 私钥

- 目标与跳板沿用 `private_key` 模式及单个 `credential_ref`。新增严格 JSON secret 包 `{private_key_pem, passphrase}`，仅 Core 解析；不增加管理 API 的明文 secret 字段、Agent 参数或应用插件依赖。现有原始未加密私钥保持兼容。
- 加密包仅支持 OpenSSH/bcrypt，secret 上限 64 KiB，口令 1–1024 字节，KDF 轮数 1–64、salt ≤64 字节；拒绝缺失/重复/额外字段、未加密 key 包和无口令加密文本。先限制参数，再在线程池解密，仍受连接 deadline 约束。
- TDD 已实际复现并修复两条泄露路径：密码模式误引用 JSON 密钥包会将整个包发送给 SSH 服务端；只清理完整 JSON 时，单独口令/密钥组件仍能经输出到达 Agent。回归使用真实本地 SSH 服务，经管理 API → MCP → executor 验证，包括 Unicode 转义包；不测试私有 helper。
- SSH Agent 回归增至 18 项：加密目标与加密跳板正例、模式误配、组件回显、错误/超长口令及 KDF 超限负例全部通过；密码与私钥无自动回退。
- Redis Agent 回归增至 9 项并全部实跑：6 条真实 Redis 8.0.5 链路覆盖两类代理 × 密码/未加密私钥/加密私钥跳板；另 3 条为对应认证方式下的 rustls mTLS 协议 fixture。包括错口令、模式误配、namespace 隔离、绑定恢复、ACL 轮换和即时撤权；未把 TLS fixture 宣称为真实 Redis TLS daemon。
- 部署 UI、跳板 UI、README 与连接路由文档已更新；前端仍只输入凭据引用，密钥和口令共同保存在凭据后端，不代表额外认证因素。
- 本轮出口验证已通过：`cargo test --workspace --quiet`、`cargo clippy --workspace --all-targets -- -D warnings`、`cargo fmt --all -- --check`、`pnpm build`，及设置 `VEILWAY_TEST_REDIS_SERVER` 的 9 项 Redis Agent 实测。仍有上游 russh 0.54.5 future-incompatibility 提示。
- 第 11 节中的加密 OpenSSH 私钥口令项已完成；SSH certificate、加密 PKCS#8/传统 PEM、agent forwarding 尚未实现。真实 Docker/rootless、MySQL 独立插件、凭据短租约/自动轮换与 Infisical、生产身份/存储/审批/长任务、完整前端 E2E 等原目标仍未完成，整体目标保持进行中。

## 13. 实施检查点：2026-09-30 SSH 用户证书

- 新增管理员控制的 `certificate` 认证，目标与每一跳均可独立选择。严格 secret bundle 绑定私钥、OpenSSH 用户证书和可信 CA 指纹，可选加密私钥口令；不新增 Agent 参数、任意 shell/URL/Redis 工具或 Core 应用依赖。
- Core 校验 CA/签名、有效期、User 类型、配置用户与 principals、证书公钥与私钥匹配；保持目标/逐跳主机指纹先验。上游独立授权 CA 并执行 critical options/撤销策略；失败不降级。证书签发、续签、agent forwarding 不在本实现中。
- 迁移 0011、管理 API 类型、部署页面与跳板编辑器同步支持证书模式。真实 SQLite 升级测试保留密码/私钥目标、原路由、镜像范围、workspace 外键与唯一约束。
- SSH Agent 20 项回归通过：新增证书目标、加密证书私钥轮换、不同 CA 的目标与证书跳板、两端错误主机指纹、签名篡改、有效期/principal/type/CA/键证错误和上游 critical option 拒绝。该组使用真实 SSH 握手，Docker 命令仍为 fixture。
- Redis Agent 12 项实测通过：8 条真实 Redis 8.0.5 链路（两类代理 × 四种 SSH 凭据），另 4 条 rustls mTLS 协议 fixture。证书跳板使用加密私钥；包括非法模式/CA、绑定修复、隔离、重启恢复、ACL 轮换和撤权。
- TDD 发现并修复：三次合法 broker 调用的 workspace 凭据错误误触发整个插件 runtime 熔断，阻断其他 workspace。返回的 broker 错误现不再计入 runtime crash；丢弃未完成 continuation 后允许安全重启。Redis MCP 回归验证即时恢复，已有真实崩溃/超时/协议和 secret 边界测试仍通过。
- 本轮已通过：`cargo test --workspace --quiet`、严格 Clippy、20 项 SSH Agent、12 项 ProcessPluginHost、2 项迁移测试、12 项真实 Redis 模式测试及 `pnpm build`（vue-tsc/Vite）。
- 本机独立插件初始化超时仍是未关闭事项：已抓到失败子进程加载阶段的采样差异，但 runner 环境对照未能唯一确认根因。后续原始全工作区和真实 Redis 命令通过，不等于修复完成；见 [诊断记录](10-plugin-runtime-startup-diagnostics.md)。未增大超时、关闭沙箱或提交测试 runner 绕过。
- 第 12 节的 SSH certificate 项由本检查点推进；加密 PKCS#8/传统 PEM、agent forwarding、真实 Docker/rootless、MySQL 独立插件、Vault 短租约/轮换和 Infisical、OCI catalog index、生产身份/存储/审批/长任务及完整前端 E2E 等仍需完成或决策。整体目标继续保持进行中。

## 14. 实施检查点：2026-09-30 超时归属与取消清理

- TDD 实际复现：三次 broker 等待触发 action deadline 后，另一 workspace 被误熔断。Host 现区分经过校验的 broker 等待与 Runtime RPC 等待；只取消并丢弃前者的 continuation，不将其计为共享 runtime 崩溃。慢 invoke/resume、协议错误和真实进程崩溃仍执行原有熔断策略。
- TDD 实际复现：取消 broker 中的调用后，进程仍保留上次 continuation，下一 workspace 调用被拒绝。新增作用域清理，取消时通过 child kill-on-drop 与管道释放丢弃进程，不需要等待下一请求到来，也不计为插件故障。health RPC 取消采用相同清理。
- ProcessPluginHost 16 项回归已通过：覆盖连续三次取消、上游 deadline、invoke/resume/health 中途取消、跨 workspace 恢复，以及恢复阶段的真超时仍熔断。测试采用真实独立进程和可观测的外部 broker/协议边界。
- Redis Agent 增至 13 项并已实跑：新测试经两类代理和 SSH 跳板，连续取消三次等待 AUTH 的服务端请求，确认上游 EOF、其他 workspace 恢复以及停用正常排空。该测试是请求 future 取消，不把它宣称为 MCP 取消通知或 HTTP 断连传播的协议验收。真实 Redis 模式覆盖恢复访问；故障注入与 mTLS 测试仍明确使用协议 fixture。
- 已通过工作区测试（含 20 项 SSH Agent 与 16 项 Host 回归）、新增 Agent 取消单测、13 项真实 Redis 模式 Agent 套件、严格 Clippy 和格式检查。当前未修改前端，不据此新增前端验收声明。既有启动波动及 russh future-incompatibility 提示仍未关闭。
- 原总目标保持进行中；这些验证不替代 Redis/SSH 的 Agent 全链路、真实 Docker/rootless、MySQL 等尚未完成交付，也不将取消视为远端写操作回滚。

## 15. 实施检查点：2026-09-30 独立 MySQL 与真实数据库

- 新增独立 `plugins/mysql` artifact，固定 `orders.recent.list`；Core 只包含通用 `veilway-mysql` 协议 broker。server normal dependency graph 不包含 MySQL/Redis/GitHub 应用 runtime、SQL fixture 或证书生成器。
- 管理员按 workspace/credential alias 绑定 endpoint、database、声明式只读计划及共享代理/SSH 路由；不接受 SQL 文本，输入必须符合 manifest 与已授权客户范围。配置留在 Core，不进入 Agent 工具或插件 RPC。
- SQLx 预编译 SELECT、绑定参数/行数和只读事务；字段/输出/流量/期限有界；每次重新解析凭据、建立连接，取消时释放连接/跳板。TLS 默认校验原始目标身份，可使用私有 CA/mTLS；SQLx 私有 CA 是添加到公共 roots，并非独占 CA pin。
- 私有单次 Unix driver socket 同时核验 peer UID/PID，仅当前 Core 进程可用，不开放 TCP relay；不支持这些 peer credentials 的平台失败关闭，不据此替代 OS sandbox。
- 5 项 broker 回归通过：预编译恶意字面值、私有 CA/mTLS、错误 CA/hostname/缺客户端证书/明文降级、取消上游 EOF、secret 回显/超大字段/超行数/上游错误脱敏。两项管理 API → 签名独立插件 → MCP → 代理 → SSH → mTLS 协议回归通过，包含越权、隔离、恢复和停用。
- Docker 已可用，先前环境阻塞在本检查点解除。固定镜像 digest `sha256:6ea90827b1100f8f2ae306a539f86d2c264a26ed435a2a9f75551dd5c3aeb242` 的 MySQL 8.4.11（arm64）两条真实 Agent 链路均通过：HTTP CONNECT/SOCKS5 → SSH → MySQL mTLS，`caching_sha2_password`、视图授权/底表拒绝、密码轮换、视图撤权隔离和账号锁定。
- 真实模式仅创建随机标签、非 root、loopback 的临时数据库容器；退出清理自身容器/匿名卷/生成证书，未连接或改动已有数据库。真实 OpenSSL 拒绝了协议 fixture 接受的同名 CA/leaf 证书；诊断复现 `UnknownCA` 后改为不同 subject，再通过原始全链路，未放宽 TLS 校验。
- 已完成：工作区测试（真实模式加入前）、5 项 broker、默认/真实两种 MySQL Agent 套件、13 项真实 Redis 模式回归、严格 Clippy、格式检查与前端 vue-tsc/Vite 构建。新容器 sandbox 验收正在进行，不能从数据库容器运行成功推断完成。
- 原目标仍未完成：真实 SSH Docker pull、rootless sandbox、其他数据库版本/原生客户端、凭据短租约/自动轮换/Infisical、OCI catalog index、生产身份/存储/审批/长任务及前端完整 E2E 等；启动波动和 russh future-incompatibility 仍保留。

## 16. 实施检查点：2026-09-30 容器真实隔离与生命周期

- 新增五项真实 Docker `ProcessPluginHost` 验收：读取内核 UID/capabilities/NoNewPrivs/seccomp/cgroup，检查 rootfs/runtime mount 的只读标志和写入拒绝、tmpfs 可写不可执行、无活跃非 loopback 网卡。默认测试显式 ignored，必须指定固定 image/endpoint 后执行，不把没有 daemon 的空运行算通过。
- 实测复现并修复两条启动问题：plugin 的 RLIMIT 被误加给 OCI CLI；tmpfs 的字节数后缀不受 Linux mount 接受。容器约束仍由 OCI/cgroups 执行，没有放宽资源限制。
- 实测复现取消后容器继续运行：OCI CLI child 并不拥有 daemon 中的 plugin。增加 UUID 级容器所有权与独立有界清理，验证正常 shutdown、action deadline、invoke/initialize future 取消及 Host drop 均删除自身容器。没有全局 prune，也没有触碰已有容器。
- 配置入口的 TDD 复现 `user=00` 绕过字符串 root 检查；改用数值 UID/GID，拒绝零/保留值/溢出。17 项 ProcessPluginHost 回归通过，既有故障计数、跨 workspace 与取消语义继续保留。
- 全 workspace 测试及严格 Clippy 通过，包含 20 项 SSH Agent 和 13 项 Redis Agent；单独执行当前五项 Docker 测试全部通过（4.91 秒），确认没有该标签残留容器。格式检查和 shell probe 语法检查通过。
- 并行全量编译/测试时曾有一次容器 suite 出现两个启动等待超时；单独重跑通过不证明根因已修复。未增加期限或关闭沙箱，记录保留在 [容器验收](11-container-sandbox-verification.md)。
- 当前 Docker Desktop 非 rootless，不用非 root UID 冒充 rootless daemon。SIGKILL/主机掉电/daemon 不可达后的持久化 owner reconciliation、自定义 profile、真实 SSH Docker pull 等仍待完成；第 15 节其余总目标保持进行中。

## 17. 实施检查点：2026-09-30 真实 SSH Docker 拉取与失败审计

- 已运行管理 API → MCP → HTTP CONNECT / SOCKS5 → SSH 跳板 → loopback SSH 目标执行固定脚本 → 真实 Docker → 临时认证 registry。三项真实用例通过：内容摘要匹配的拉取、错误密码拒绝、缺失 tag 后恢复。实际目标是测试 russh 服务，不冒充外部 OpenSSH 主机兼容性验收。
- 每次调用的临时 Docker 配置在成功、登录失败、拉取失败后均已删除；密码仅经 SSH stdin，命令/结果/公开审计不含密码。退出清理测试自己的容器与唯一镜像引用，未修改用户服务或 Docker daemon 配置。
- TDD 复现并修复两个产品问题：管理 API 原先拒绝私有 registry 端口；Docker 非成功退出原先仍返回 MCP `isError:false` 并导致 success 审计。现在允许严格校验的 hostname/IPv4 + 可选端口，prepare/login/pull 失败返回稳定安全的 tool error 与 error 审计。
- 默认 SSH Agent 回归为 22 项，另 3 项真实 Docker 测试显式 ignored、已独立启用运行。默认工作区全量测试、严格 Clippy、格式检查及前端 vue-tsc/Vite 构建均通过；完整命令、故障复现和限制见 [SSH Docker 验收](12-ssh-docker-verification.md)。
- 本机 Docker Desktop 的宿主 localhost 与 daemon localhost 不等价；诊断确认宿主 401、daemon connection refused 后，仅对临时 registry 显式选择 daemon-loopback 模式，认证监听与 debug 都绑定回环，不将 host networking 引入插件 sandbox。
- 第 16 节的真实 SSH Docker pull 子项由本检查点验证；不能据此关闭远端取消/SIGKILL 清理、rootless Docker/Podman、持久化容器 owner reconciliation、自定义 sandbox profile、其他数据库/原生客户端、凭据短租约/自动轮换/Infisical、OCI catalog index、生产身份/存储/审批/长任务及前端完整 E2E。已有启动波动与 russh future-incompatibility 提示仍保留，总体目标继续进行。

## 18. 实施检查点：2026-09-30 MCP 取消与原生 SSH 清理

- TDD 先复现取消时未发送 SSH TERM，以及 MCP 取消通知被忽略。现在 Direct/Discovery 业务调用支持同会话、精确类型 request ID 的取消；无 id 的业务消息不执行，未知/晚到/畸形取消不影响其他调用，登记数量有界。
- 已授权取消进入 `INVOCATION_CANCELLED` 错误审计，保留关联和 MCP request ID；无 JSON-RPC 响应体，不记录自由文本 reason，不宣称回滚或自动重试安全。
- SSH 在取消/超时后保留整条代理/跳板连接，发送 TERM 并有界等待退出。显式启用的两条原生 OpenSSH 用例实际验证阻塞进程退出、临时凭据目录删除（不是用 mock 的信号回执冒充清理）。
- Redis 新增 MCP 取消 → AUTH 对端 EOF → 同/跨 Workspace 插件恢复 → 停用排空，覆盖两种代理和 SSH 跳板。原有 future-abort 回归仍保留。
- 完整边界、命令及剩余事项见 [取消验收](13-invocation-cancellation-verification.md)。不将网络断开、SIGKILL、远端无响应或其他未完成原计划任务标记为完成。

## 19. 实施检查点：2026-09-30 MySQL 测试协议生命周期

- 全量回归复现 MySQL fixture 偶发把完整绑定参数解析为空。定向 wire 证据和强制合并 EXECUTE/CLOSE 的红绿回归定位到 `opensrv-mysql 0.7.0` 异步 packet reader 的悬空引用，而非生产 SQLx/TLS/代理链路。
- 仅对测试依赖建立有来源、checksum、许可证及局部修改说明的 vendored patch；正常 server/plugin 产物不携带此测试库。原有参数、安全与投影断言全部保留，broker 套件增加为 6 项。
- 根因、复现和验证范围见 [MySQL 协议依赖验收](14-mysql-protocol-fixture-verification.md)。总体目标仍保持进行中，其余未完成事项不因测试依赖修复而关闭。
- 新增第三项 MySQL Agent 回归，覆盖两类代理 + SSH 跳板中连续三次 MCP 取消、对端 EOF、公开取消审计、跨 workspace 隔离、配置恢复及停用排空；默认协议 fixture 已通过。不是用单纯的 future-abort 代替 Agent 取消，也不宣称远端事务回滚。
- 当前源码的默认全工作区测试、严格 Clippy、格式检查和前端构建均已通过。随后 MySQL 真实模式 3 项、Redis 配置真实 daemon 模式 14 项及原生 SSH 2 项单独通过；真实/fixture 边界与清理检查见第 18 节引用。早前插件初始化超时仍保留为未解决问题，不能用最新一次全量成功关闭它。

## 20. 实施检查点：2026-09-30 Plugin 容器 owner 与恢复

- 持久 owner + 独占锁、活动实例登记、启动前恢复和周期重试已接入 ProcessPluginHost。Server 容器模式必须配置私有持久 `VEILWAY_PLUGIN_SANDBOX_STATE_DIR`；Agent/plugin 不能指定归属、runtime 或清理目标。
- TDD 实际复现 Core SIGKILL 后遗留容器，再验证重启回收且保留另一个 Core 的运行实例。暂时不可达后的重试、同 owner 活动实例保护及延迟创建另有真实 daemon 用例；没有全局 prune。
- 4 项状态保护测试及 8 项容器行为场景已通过，另有 1 项子进程 helper 不计为独立安全证据。细节、命令、环境和限制见 [崩溃恢复验收](15-container-recovery-verification.md)。
- 后续全 workspace 默认测试、严格 Clippy、格式及 Bash fixture 语法检查通过，包含 SSH/Redis/MySQL Agent 回归；本轮未修改前端。Docker test-run 标签无残留，既有启动波动和 russh future-incompatibility 仍不标记为解决。
- 旧版无标签容器、真实断电、owner 丢失/损坏、永久 daemon 故障、SSH 远端 SIGKILL、rootless/Podman 等未验证边界仍明确保留；原整体目标继续进行，不由本检查点缩小或关闭。

## 21. 实施检查点：2026-10-01 凭据短租约与轮换

- `EnvCredentialProvider` 默认零缓存，SSH/Redis/MySQL 下一次受控建连会重新读取引用；可选短 lease 上限 300 秒，过期自动刷新，非法/过长配置拒绝启动。Vault KV provider 继续每次请求读取，不保留 secret cache。
- TDD 回归验证同一个 provider 在不重启进程的情况下从旧值切换到新值，并验证租约上限；测试只在 Core trust-domain seam 内断言原始 secret，不把它送入 Agent、插件 RPC、MCP 或审计。
- 该检查点解决环境/Vault provider 的读取缓存与轮换边界，不等同于动态数据库账号签发、Infisical workload identity、租约撤销回调或 SSH certificate 续签；这些仍需独立适配器和实测。

## 22. 实施检查点：2026-10-08 Rootless 预检与 Podman 恢复

- 接续上次中断的 runtime preflight：新增管理员开关 `VEILWAY_PLUGIN_SANDBOX_REQUIRE_ROOTLESS`（默认 false），服务启动恢复前及每次插件启动/重启前检查同一 Docker/Podman runtime。只接受明确 rootless 报告；未知/冲突/非零退出/超时/超大输出均拒绝，取消终止 CLI，错误不回显操作者数据。
- 公开入口红绿验证覆盖 rootful 被接受、容器 run 先于预检、错误开关静默忽略、本地模式误配，以及 Podman inspect 无 `/` 前缀导致恢复失败。现在两种名称格式均须通过完整 owner/name/generation/ID 验证，活动实例保护与按完整 ID 删除继续保留。
- 11 项预检回归、17 项 ProcessPluginHost 回归、8 项 owner 恢复回归及 3 项真实 server 启动测试已通过。CLI fixture 不等于真实 Docker/Podman；本机 Docker Desktop 的真实启动负例另已验证 rootless 拒绝且未创建 owner 状态。
- 凭据 provider 补齐默认零缓存、TTL 未过期/过期、删除后失败关闭、0/300/非法配置及 Vault 每次读取回归，共 9 项通过。只证明进程内环境与 Vault 读取语义，不把修改外部 shell 当作运行中服务在线轮换。
- 更新过期缓存/崩溃恢复说明；真实容器 suite 可用 `VEILWAY_TEST_CONTAINER_REQUIRE_ROOTLESS=true` 强制检查。实现范围、命令和证据见 [rootless 预检验收](16-rootless-runtime-verification.md)。
- 出口验证：全工作区 228 passed、14 ignored，严格 Clippy 和格式检查通过；单独启用真实 Docker suite 9 passed（8 项行为场景 + 1 项子进程 helper，17.86 秒）。本机真实 daemon 仍为 rootful，本轮未修改前端，不能据此新增 rootless/前端 E2E 验收声明。
- 整体目标仍未完成：真实 rootless/Podman 内核与生命周期验收、自定义 profile、Infisical/动态租约、OCI catalog index、生产身份/存储/审批/长任务和完整前端 E2E 等继续开放。插件启动波动和 russh future-incompatibility 仍保留。

## 23. 实施检查点：2026-10-09 Infisical 与 HTTP 凭据回显

- 新增 Infisical Machine Identity Universal Auth provider：固定项目/环境/目录和 shared secret 名称，关闭 imports/reference expansion，每次读取 secret；token 单飞缓存上限 300 秒并遵守 expiresIn。401 仅清对应旧 token，当前操作失败、下次重新登录，不重放业务或回退环境后端。
- 认证、锁等待、secret 查询/响应体共受 10 秒 deadline；HTTPS 默认、无重定向、流式体积限制和严格响应 scope/schema 校验。部分配置、非法 HTTP 开关及 Vault/Infisical 同时配置均拒绝启动。Agent/插件不能指定后端或读取原生 secret。
- 核对官方 API、v0.166.2 与固定源码提交后，13 项真实 provider 协议 fixture 通过；Redis Agent suite 增至 15 项，新增轮换、删除/拒绝、恢复、跨 workspace 和公开审计无 secret 验证。真实 Infisical 部署尚未验收。
- 公共 HTTP provider 红绿复现并修复上游凭据通过明文、JSON Unicode 转义、重复 JSON 键或 Content-Type 回显到返回 envelope 的缺口；base64 编码前拒绝已知凭据，5 项回归保留正常响应。该范围不等于识别所有恶意变换，业务 schema/投影边界仍必需。
- 4 项 server 启动回归验证配置选择。实现、来源、命令和限制见 [Infisical 验收](17-infisical-verification.md)。一次性 bootstrap/periodic token 续期、更多 workload identity、动态账号签发/续租/撤销仍未实现；其他原计划待办不因本检查点关闭。
- 最终全工作区 252 passed、14 ignored，严格 Clippy、格式及关闭 HTTP feature 的构建检查通过。首次全量回归暴露代理原有“已知凭据回显脱敏后 200”的预期差异：现明确为凭据层拒绝、代理 502/error 审计，另保留普通敏感文本脱敏 200，共 8 项代理回归通过。server 正常依赖树仍无应用插件/SDK/测试 fixture；本轮未修改前端、未把真实 Infisical 或既有 daemon 用例计为本次实测。


## 24. 实施检查点：2026-10-09 完整账本、生产基础与交付

- 建立覆盖全部 P0–P8、出口、D/MCP/PLUG 决策和 tickets 的[完成账本](18-completion-ledger.md)，明确生产 OIDC、Agent audience/replay、quota/policy version/审批、完整管理页面、动态 lease、DNS/egress、长任务等仍未完成。
- 修复 HTTPS proxy 忽略 approval_required 的执行缺口；真实 GET/POST 在 broker 前拒绝，返回 409 并审计，上游零请求。默认启动要求强管理员凭据，显式开发默认值限制 literal loopback；这不是生产 OIDC 或审批状态机的替代。
- 完成真实 OCI catalog manifest/blob 读取、独立验签、hash/大小/过期、300 秒刷新失败关闭及管理安装闭环；真实临时 registry 发布和 tag/digest 读取通过，安装仍不自动启用。见[OCI 验收](19-oci-catalog-verification.md)。
- 控制面接入共享 DatabaseStore / SQLx Any，保留原 SQLite migrations，并新增独立 PostgreSQL schema 与真实服务仓库/并发契约；修复迁移接入中的内存池共享/FK问题及 PG 并发 revision 前驱丢失。见[数据库验收](20-postgres-verification.md)。
- Vue 补齐基础组件、Settings 外观、light/dark/system、响应式/键盘导航及安全的登录过期处理；16 单测、7 Chromium 交互测试、format/lint/types/build通过。浏览器使用 API fixture，不冒充完整业务 E2E。见[Web 验收](21-web-foundation-verification.md)。
- 新增 Makefile、固定工具链与 CI 定义、固定基础镜像 digest 的 Dockerfile、compose migration job；真实 Linux arm64 build/smoke验证 UID 10001、只读、readiness、SPA、401 与 SIGTERM。未知 API 不再 fallback 为 SPA，目录外 symlink 不可读取。见[交付验收](22-startup-and-delivery-verification.md)。
- GitHub Actions 尚未远程运行；生产 TLS/HA、备份恢复/retention、egress 网络策略、rootless 与发布回滚不因本次本地测试关闭。整体目标仍保持进行中。

## 25. 实施检查点：2026-10-09 Key 生命周期、MCP 协商与威胁模型

- 完成 client key metadata 列表、同 workspace Agent 绑定、原子轮换、幂等撤销及派生 session 失效；同 key 写锁串行化签发与撤销，SQLite 和真实 PG 的并发/隔离/回滚/旧 schema 契约分别 4 项通过。HTTP 5 项生命周期测试通过。见 [Key 验收](23-client-key-verification.md)与 [ADR-0004](adr/0004-client-key-lifecycle.md)。
- 迁移一次性撤销无法追溯来源的旧 active session，要求停止旧 gateway 后迁移，不支持新旧二进制滚动共存；撤销保证后续鉴权拒绝，在途操作取消仍开放。
- 工作区页面补齐 key 生命周期、一次性明文、确认/错误/pending/迟到响应隔离。19 Vue/API 和 10 fixture Chromium 测试通过；新增独立生产 SPA + 真实 Rust/SQLite 浏览器测试，从页面轮换/撤销到 MCP 401 的闭环 1 项通过。
- MCP initialize 校验客户端 params 与 request ID，协商两版已实现 tools 表示；独立协议会话绑定授权 session、initialized 状态与 HTTP 版本，POST/GET 一致。不同 MCP session 使用同 request ID 不再冲突或误取消，真实 loopback SSH 回归通过。HTTP/server 三套局部完整回归共 57 passed、5 ignored，独立复核无新增发现。见 [MCP 验收](24-mcp-negotiation-verification.md)。
- 发布 [威胁模型](25-threat-model.md)：主体/资产、9 信任流、17 不变量到测试映射、8 攻击路径以及剩余缺口的 owner/验收方式；这是安全模型交付，不代表列出的防护缺口已修复。
- CI 定义增加 PG key 契约和真实服务浏览器检查。远程 CI、OIDC/audience/replay、quota/审批、March batch/Origin/Host、完整业务 UI、DNS/动态 lease、rootless/运维发布等仍开放。
- 统一最终验证：全部 worker 冻结后 `cargo test --workspace --locked --quiet` 退出 0，299 passed、23 ignored；格式、全 targets 严格 Clippy、credential 无 HTTP feature 构建通过。`make web-check`（19 单测）、10 项 fixture Chromium 和 1 项真实服务 Chromium 均通过，Core 正常依赖树仍无 SDK/应用插件/协议测试库。本次 PG key 4 项已另外显式执行，不把 default ignored 视为实跑；真实 fixture 容器清理确认无残留。
- 前一轮全量运行在新增协商代码同时落盘时，rustdoc 使用旧 MCP 编译产物而报类型缺失；冻结后完整重跑已通过。检查点 24 的 Linux arm64 镜像 smoke 证据仍属于当时镜像，本检查点没有重建镜像或声称生产/远程 CI 已通过。


## 26. 实施检查点：2026-10-09 管理员 OIDC 与故障审计

- 新增独立 `veilway-identity`，固定 issuer discovery、Code + S256、state/nonce、严格 RS256/JWKS 与 claims 验证；网络无重定向、有界响应、单飞与失败缓存、轮换刷新节流、取消与 deadline。24 项公开 HTTP fixture 测试和独立审查通过；明确 query response mode，避免继承 provider endpoint 的冲突参数。见 [提供器验收](26-oidc-provider-verification.md)。
- 管理身份独立于 Agent Principal，仅允许明确 issuer/sub 的 platform_admin；OIDC 与 bootstrap 配置互斥，不因 provider 失败回退。SQLite/PG 持久化一次性浏览器登录、管理会话与独立审计，事务保证并发消费/原子替换/撤销和容量限额。修复池等待跨 expiry 仍放行；17 项仓库矩阵已单独执行，含真实 PG 与双进程。见 [仓库验收](27-admin-identity-store-verification.md)。
- 控制面统一 guard，Agent 交换/MCP/proxy 保留原有鉴权。管理 cookie 使用 HttpOnly/host-only（HTTPS下Secure/__Host），所有 cookie 写请求检查精确 Host、Origin 和 session CSRF。未绑定回调不清除有效 pending cookie；匿名错误不无界写审计。重放、跨浏览器、并发回调、主体移除、旧cookie替换隔离、DB故障、安全redirect和trace非泄露已回归。
- 管理 handler 前必须持久化授权事件；每次审计含池/SQL锁等待最多两秒。业务已提交后完成审计失败不改变成功响应。真实 PG trigger 故障矩阵 6 项通过：前置拒绝零写入、完成失败保持201/204、登录事件失败无cookie；四个挂起场景均先复现超时红灯。见 [HTTP及故障验收](29-admin-oidc-transport-verification.md)和 [ADR-0005](adr/0005-administrator-oidc.md)。
- Vue 根据公开auth/config与auth/session发现模式，OIDC不留bootstrap bearer，csrf只在内存，刷新恢复/服务端退出/过期和迟到401隔离已实现。独立审查修复storage写失败后内存token丢失。31单测、15fixture Chromium、2真实Rust/SQLite+标准OIDC fixture的Chromium链路及8启动/迁移测试通过，见 [浏览器验收](28-admin-oidc-web-verification.md)。
- 威胁模型补充I-18/I-19和残余风险；CI定义加入管理员PG契约/故障测试。
- 首轮全量发现既有容器 owner 锁竞态：无关 fork 子进程在 exec 前继承持锁描述符，延迟空闲 owner 释放。公开回归取得 10/10 红灯，确定性 pre-exec 屏障确认根因；最后一个 owner 引用显式解锁，并通过创建者 PID 保护和活动 Arc 保持原有所有权边界。修复后 11 项恢复回归、10/10 压测、两项真实 Docker SIGKILL 恢复/Host 清理均通过，独立审查无阻塞项，见[容器恢复验收](15-container-recovery-verification.md)。首轮失败日志保留，不把本次修复扩大为解决所有历史启动波动。
- 最终冻结源码的 `cargo test --workspace --locked --quiet` 退出 0：**358 passed、0 failed、38 ignored**；其中 HTTP 套件 42 passed、6 ignored。格式、全 targets 严格 Clippy、credential 无 HTTP feature 构建均通过；最新服务二进制的两项真实 Chromium 回归再次通过（8.9 秒）。Core 正常依赖树仍无 SDK/应用插件/协议测试库，测试容器清理确认无残留。真实 PG 故障与 Docker 验收已按各自记录显式执行，不把默认 ignored 计作实跑。最终日志为 `/tmp/veilway-checkpoint26-workspace-final.log`；既有 russh future-incompatibility 提示保留。
- 外部IdP注册/HTTPS/反代/轮换运维、workspace角色/Groups、Agent audience/scope/proof/replay、配额/审批/幂等、DNS/动态lease、完整UI与rootless/发布出口仍开放；不会将本机协议fixture称作真实企业IdP验收。本轮没有重新构建产品镜像或执行远程CI。
- 下一切片的[Agent Session audience/scope 草案](30-agent-session-scope-plan.md)已保存为待实施计划，未新增 API、迁移或测试证据，不关闭 D-002。

## 27. 实施检查点：2026-10-09 Agent Session 签发与入口权限

- 为 opaque Agent Session 接入固定 audience、`mcp:access` / `proxy:access` 封闭入口 scope、client key 签发 ceiling 与严格 TTL。`VEILWAY_AGENT_AUDIENCE` 必填且不由请求头推导；服务器默认上限 30 分钟、绝对上限 60 分钟；显式超限拒绝，轮换完整继承策略。合同见 [30](30-agent-session-scope-plan.md)及 [ADR-0006](adr/0006-agent-session-issuance-bounds.md)。
- 仓库在来源 key 写锁内复检身份和策略，锁后生成生命周期时间，session、来源关系与 last_used 原子提交；消费严格核验状态、时间、audience 和所需 scope。修复 future-created session 放行、损坏时间回退 epoch 和异常行读取 panic 的边界。SQLite 19 项与真实 PostgreSQL 11 项通过，见 [仓库验收](31-agent-session-persistence-verification.md)。
- SQLite 0015 / PostgreSQL 0005 保留历史和来源关系，撤销缺策略的旧 key 及旧活动 session。必须停止旧服务后迁移，管理员重建 key，Agent 重新交换；不支持旧二进制滚动共存。旧 schema fixture 使用真实历史迁移和显式 SQL 种子，重复迁移及重开不撤销新记录。
- 两个旧二进制 HTTP 红灯证明 scope 扩张可签发、MCP-only session 可进入 proxy 规则查询；新实现均在入口返回 403。MCP POST/GET、proxy 共用验证路径，错误 audience 或缺 scope 时真实上游零请求；重复 Authorization 拒绝。SSE 事件/周期复检，并在原会话期限关闭空闲流，不承诺撤销同步断开。HTTP 49 passed / 6 ignored，proxy 10 passed，server 76 passed / 5 ignored；见 [传输层验收](33-agent-session-transport-verification.md)。
- Web 显式选择入口 scope 与 TTL，展示固定 audience 和 key 策略；非法策略响应失败关闭，历史 key 提示重建，一次性明文和迟到响应隔离保留。39 单测、16 fixture Chromium、lint/format/types/build 通过；冻结后的最新 Rust/SQLite 服务二进制再次通过两项真实 Chromium（6.1 秒），见 [Web 验收](32-agent-session-web-verification.md)。OIDC 上游仍是本地标准协议 fixture。
- 最终 `cargo test --workspace --locked --quiet` 退出 0：**377 passed、0 failed、44 ignored**。格式、全 targets 严格 Clippy、credential 无默认 feature 构建通过；Core 正常依赖仍无 Plugin SDK、应用插件或协议测试库。默认 ignored 不计为实跑；真实 PG 11 项已按独立记录执行，两类测试容器标签无残留。最终日志 `/tmp/veilway-checkpoint27-workspace-final.log`。
- 首轮全量发生一次 `runtime_preflight` 即时 shell fixture 超时；单项 50 次和同一完整 suite 10 次对照均通过，最终全量重跑也通过。没有改动源码、放宽期限或添加重试；根因仍未确认，原失败及边界记录于 [启动调查](10-plugin-runtime-startup-diagnostics.md)，不把它与已修复的 fork/flock 竞态混同。既有启动波动及 russh future-incompatibility 仍保留。
- Compose 与两个产品镜像 smoke 脚本已适配显式 audience，仅执行配置和语法检查；本轮未重建产品镜像或执行远程 CI。JWT/Agent OIDC、发送方 proof/replay、逐工具 scope、OAuth 客户端兼容、配额/审批/幂等、DNS/动态 lease、完整 UI 及生产发布等原始待办继续开放，总体目标未完成。
- 下一切片的 [JWT/DPoP 合同](34-agent-jwt-dpop-plan.md)选择 D-002 允许的短期 JWT 路线，覆盖管理员预绑定公钥、受控 Agent 参考客户端、共享数据库原子 proof 消费、撤销和迁移。文档已做独立一致性复核，当前仍为待实施计划，不新增 JWT/DPoP 验收声明。

## 28. 实施检查点：2026-10-09 受控Agent JWT/DPoP与共享防重放

本检查点完成 [实施合同](34-agent-jwt-dpop-plan.md) 和 [ADR-0007](adr/0007-agent-jwt-dpop.md)
选择的受控短期JWT/DPoP路线，P2-02在该范围内标为已证实。此前检查点27的opaque身份与
下一切片描述保留为历史记录；整个Phase 2和P0–P8目标继续进行，不把本切片扩大成通用OAuth或生产发布完成。

- `veilway-identity::agent` 实现离线RS256 access JWT与ES256/P-256 DPoP、RFC7638 thumbprint、严格有界JOSE/JSON与URI规范化。管理员预绑定public JWK，bootstrap不能首次认领或改绑；issuer、audience、public origin分别固定配置。28个非法JWT与30个非法proof由独立Node/OpenSSL向量驱动，identity完整回归29项通过，包含原管理员OIDC的24项。首次密码学运行3 passed / 2 failed，发现非法URI path字符与JWK `alg:null` 被接受；修复后原target 5 passed。见 [身份与客户端验收](36-agent-jwt-dpop-identity-verification.md)。
- SQLite0016 / PostgreSQL0006保留历史、来源与旧hash，撤销旧active opaque session和未绑定key；新JWT grant不保存raw token/hash。必须停止旧网关后迁移、由管理员重新绑定并发key，不支持混跑旧Bearer入口。仓库按guard → key → session锁序、锁后DB时间检查完整grant、nonce、期限、撤销与容量；提交后锁外签名，已消费proof不退还。可靠提交水位阻止回拨，GC先提交截止水位再有界删除。SQLite与真实PG各12项合同分批通过，含双OS进程竞争、锁等待跨期限、容量、故障与真实旧schema升级。PG首轮10 passed / 1 failed，失败为SQLx Any无法解码索引元数据NAME类型；仅fixture查询显式转TEXT后单项通过，另补容量并发项。见 [持久化验收](35-agent-jwt-dpop-persistence-verification.md)。
- Agent HTTP统一要求DPoP；无proof、Bearer/opaque资源请求、错sender、错误完整claims或请求绑定均拒绝。重复proof只准入一次，失败请求不触达上游；JWT与DPoP不透传。MCP初始SSE消费一次proof，事件/周期复检不重消费，到期由DB剩余期限与单调时钟派生。初轮transport/proxy 76项通过，另有origin边界回归、已消费proof遇upstream/handler失败不退还，以及DB比主机快3600秒仍按两秒期限关闭空闲SSE的定向证据。见 [HTTP验收](37-agent-jwt-dpop-transport-verification.md)。origin补强前测试已绿，不称已复现漏洞；bootstrap 4097字节凭据则实际先返回500而非401，增加显式长度/ASCII graphic边界后原测试转绿，这是输入边界修复而非授权绕过。
- 交付 `tools/agent-dpop-client/` 无第三方npm依赖的可运行Node客户端：受限私钥文件、public JWK导出、nonce bootstrap、JWT保存和逐请求MCP/proxy/SSE签名。4项公开CLI测试通过；保留空userinfo拒绝和跨CLI进程nonce缓存的实际红绿，fresh proof仍每次生成新jti。仅明确nonce challenge重试一次，不自动重试不确定业务结果，不携带认证跟随redirect。最终服务二进制（mtime 2026-10-09 06:24:22）在SQLite与自有真实PG两种模式均通过本地TLS双网关E2E，覆盖管理员绑定、独立RS256验签、被盗client key无私钥拒绝、MCP/proxy、同proof竞争恰好一次上游调用、key撤销与SSE关闭；显式信任测试CA，未关闭TLS校验。
- Web新增可信public JWK录入、thumbprint展示、历史未绑定key重建提示；保留轮换继承、一次性明文和workspace切换隔离。server启动要求运维key ring，严格校验URI、文件权限/大小、签名与验签key匹配及容量配置；不自动生成生产密钥，`--migrate`仍与运行身份配置分离，后台有界GC在shutdown取消。完整Web 40项单测、16项fixture Chromium通过；最终二进制的生产SPA+真实Rust/SQLite两项Chromium回归再次通过（18.2秒）。管理员IdP仍为本地协议fixture，浏览器Agent链路使用显式dev loopback HTTP；TLS证据来自上一项独立客户端。见 [Web/启动验收](38-agent-jwt-dpop-web-startup-verification.md)。
- 首轮server suite在OCI完整配置启动fixture遗漏必填issuer处失败（该target 2 passed / 1 failed），保留 `/tmp/veilway-checkpoint28-server.log`。补共享测试key-ring环境后，`cargo test -p veilway-server --test oci_catalog_install --locked --offline` 为3 passed、退出0，日志 `/tmp/veilway-checkpoint28-oci-startup-green.log`；没有放宽产品启动门禁或测试断言。随后冻结产品源码，完整工作区统一回归成功。

本轮实际统一出口如下；分层数量与工作区数量有重叠，不相加成独立测试总数。

| 实际命令 / 验证 | 结果 | 日志 |
| --- | --- | --- |
| `cargo test --workspace --locked --offline --quiet` | 退出0；78个suite合计 **414 passed、0 failed、57 ignored** | `/tmp/veilway-checkpoint28-workspace-final.log` |
| `cargo fmt --all -- --check` | 退出0 | `/tmp/veilway-checkpoint28-fmt.log` |
| `cargo clippy --workspace --all-targets --locked --offline -- -D warnings` | 退出0；上游russh future-incompatibility提示保留 | `/tmp/veilway-checkpoint28-clippy.log` |
| `cargo check -p veilway-credential --no-default-features --locked --offline` | 退出0 | `/tmp/veilway-checkpoint28-credential-minimal.log` |
| `cargo tree -p veilway-server --edges normal --locked --offline` | 退出0；无Plugin SDK、应用插件或`opensrv-mysql` | `/tmp/veilway-checkpoint28-server-tree.log` |
| Web format/types/lint/test/build与fixture Chromium | 全部退出0；40单测、16 Chromium | `/tmp/veilway-checkpoint28-web-{format,types,lint,unit,build,browser}.log` |
| 最终服务二进制的真实Rust/SQLite Chromium | 2 passed、退出0，18.2秒 | `/tmp/veilway-checkpoint28-web-live-final.log` |
| 最终服务二进制的SQLite / PostgreSQL本地TLS双网关 | 两种模式各退出0 | `/tmp/veilway-agent-live-{sqlite,postgres}-final.log` |

默认57项ignored不当作本命令实跑；真实PG的显式分批执行由35记录。两类测试容器owner标签
检查均无残留。CLI和TLS首次及最终运行日志均保留，真实TLS四次运行没有失败或放宽断言。
检查点27的runtime预检偶发超时根因仍未确认；本次最终全量没有失败，不能据此关闭历史启动波动。

验收限于已记录的故障与环境：同主机双进程不证明跨主机时钟漂移或HA，水位不保护未观测/
未可靠提交的任意跳变，全局guard生产QPS尚未测量。取消注入覆盖等待锁阶段，未逐一注入每个
中间写入位置；签名失败后的proof保留由事务结构和源码审查支撑，未做专门signer故障注入。
FIFO误配置与GC持锁中shutdown也没有专门进程测试。DPoP不签body/query，不提供业务
exactly-once、在途副作用回滚或完整proof首次使用竞争防护；私钥失陷、OS keychain/HSM、
外部IdP、通用OAuth/MCP客户端、生产密钥/时钟/数据库运维仍独立验收。

Compose、CI与产品镜像smoke脚本已适配JWT配置，本轮只核对配置/脚本，未重建产品镜像或执行
远程CI。下一切片为 [Capability分钟配额](39-capability-quota-plan.md) 与
[ADR-0008](adr/0008-capability-minute-quota.md)：当前只完成合同和设计选择，配额字段尚未执行；
不将DPoP防重放视为业务quota，也不关闭approval、policy version、幂等及其余原始计划缺口。

## 29. 实施检查点：2026-10-09 Capability固定分钟配额

完成 [实施合同](39-capability-quota-plan.md) 和 [ADR-0008](adr/0008-capability-minute-quota.md)
中的固定UTC分钟配额。本检查点只关闭该切片；P2-03/P2-05、完整Phase 2和P0–P8仍未完成。
上节的“尚未执行”保留为检查点28结束时的历史状态。

- `admit_execution` 在workspace → capability → usage事务锁边界内，以数据库时间选择稳定首个grant、复核完整策略和期限、原子扣额并提交；创建grant也锁workspace。额度按capability在动作、Agent、session及网关间共享，None无限，新零值拒绝，损坏历史配置失败关闭。无匹配、到期、审批和配额拒绝也提交可靠时间水位；回拨/数据库故障不降级到本地计数。见 [仓库验收](40-capability-quota-persistence-verification.md)。
- SQLite8项和真实PG10项合同已执行，覆盖独立池及OS进程竞争、窗口/共享/隔离、锁后策略与时间复查、取消/故障/提交回滚、真实旧schema升级。持久化默认回归60 passed /47 ignored，显式PG聚合10 passed；这些分层数字与最终工作区重叠，不相加。
- Proxy先检查方法/路径，MCP先检查contract/schema；Direct、Discovery和兼容执行入口消费同一预算，发现/列表/指南/SSE免费。拒绝保留选中capability ID；准入后的上游、executor或投影失败不退款。修复MCP等待quota锁时已取消调用仍消耗额度的缺陷，真实PG红→绿验证；提交竞态不承诺退款。最终MCP6项（含显式PG取消）、proxy15项、管理API2项通过。见 [执行入口验收](42-capability-quota-transport-verification.md)。
- 管理创建/列表明确返回有限值或null，Vue新增输入、严格整数校验和共享固定分钟说明；51单测、17项fixture Chromium、format/lint/types/build通过。最终新Rust二进制通过3项真实Chromium，包含两个Agent/session共享额度及上游计数。首次真实浏览器超时来自必填label的星号，仅修fixture为按可访问角色定位后3项复跑通过；原日志保留。见 [Web验收](41-capability-quota-web-verification.md)。
- 独立TLS脚本先在旧二进制实际复现8次全部200、上游增量8；新二进制在SQLite和PG两种数据库下均得到3×200、5×429、上游增量3，两个Rust进程各收到4次fresh-proof请求。原JWT/DPoP、重放、来源key撤销和SSE断流仍通过。这是同主机TLS双进程证据，不是生产跨主机HA或吞吐验收。

冻结Rust源码后的统一命令均exit0：

| 命令 | 实际结果 / 日志 |
| --- | --- |
| `cargo fmt --all -- --check` | `/tmp/veilway-checkpoint29-fmt-final.log` |
| `cargo clippy --workspace --all-targets --locked --offline -- -D warnings` | `/tmp/veilway-checkpoint29-clippy-final.log` |
| `cargo check -p veilway-credential --no-default-features --locked --offline` | `/tmp/veilway-checkpoint29-credential-minimal.log` |
| `cargo test --workspace --locked --offline --quiet` | **79 suites、432 passed、0 failed、69 ignored**；`/tmp/veilway-checkpoint29-workspace-final.log` |
| `cargo tree -p veilway-server --edges normal --locked --offline` | 无Plugin SDK、应用插件或opensrv-mysql；`/tmp/veilway-checkpoint29-server-tree.log` |
| `cargo build -p veilway-server --locked --offline` | 最终独立binary；`/tmp/veilway-checkpoint29-server-build.log` |
| `VEILWAY_SERVER_BIN=… pnpm --dir web test:e2e:live` | 3 passed；`/tmp/veilway-checkpoint29-web-live-rerun.log` |
| `node tools/agent-dpop-client/test/gateway-live.mjs` | SQLite TLS通过；`/tmp/veilway-checkpoint29-quota-tls-sqlite-green.log` |
| `VEILWAY_LIVE_POSTGRES=1 node tools/agent-dpop-client/test/gateway-live.mjs` | PG TLS通过；`/tmp/veilway-checkpoint29-quota-tls-postgres-green.log` |

默认ignored不当作实际执行；本轮PG配额10项及MCP取消已分别显式执行。
最后两类自有容器标签 `dev.veilway.agent-live-owner` 和 `com.veilway.test=postgres-persistence`
均为空；子进程和临时目录按所有权清理，没有全局prune。
CI定义补入PG配额/MCP取消和TLS双网关命令，YAML格式检查通过，远程CI尚未运行。

升级须停止旧网关，完成SQLite0017 / PG0007后仅运行新版本；旧有限额度现在开始生效。
固定分钟允许边界突发，同workspace准入串行化，None期间不记录调用用量；新grant是独立授权和预算。
本轮未重建产品镜像，既有runtime预检波动根因及russh future-incompatibility仍保留。
后续依 [生命周期计划](43-capability-lifecycle-plan.md) 和 [ADR-0009](adr/0009-capability-revocation.md)
先实现同一grant幂等撤销，再完成不可变版本发布和精确绑定的审批；这些仍是未实施任务。

> **2026-10-19 更新**：上述“精确绑定的审批”及幂等状态机已由 [ADR-0016](adr/0016-no-unified-approval-idempotency.md) 决定不纳入当前范围；不可变版本发布仍开放。本检查点其余历史状态不变。


## 30. 实施检查点：2026-10-13 工作区凭证管理

完成 [55](55-workspace-credentials-spec.md) 的工作区凭证切片：四种认证原语的加密持久化、
管理员 CRUD/轮换/受审计查看、Agent MCP 元数据发现与只写托管、工作区约束解析及引用删除保护、
控制台管理与目标选择器。生产必须显式注入稳定主密钥；开发文件原子创建，无零密钥回退，
已有凭证的错误/缺失密钥拒绝启动。协议与引用的实际边界以 [56 验收](56-workspace-credentials-verification.md) 为准。

本切片相关验证通过：SQLite 3 项、启动 6 项、统一服务/真实 HTTP/SSH 7 项、显式真实 PG 1 项；
Web 80 单测、26 fixture Chromium、5 真实 Rust/SQLite Chromium，以及全目标严格 Clippy、
format/types/build、credential 无默认 feature、Core 正常依赖检查。数字与全工作区有重叠，
不相加成独立总数。

默认和串行全工作区命令均退出 101，报告 203 passed / 5 failed / 66 ignored，停在同一组
容器恢复 fixture 的状态验证超时；该组单独默认并行执行为 11 passed。原始失败及预入口加载
调查均保留，期限、运行时和断言未放宽，根因仍未确认。不能据局部通过声称达到全量出口。
该限制及原有 P0–P8 待办继续开放；本轮未重建产品容器或运行远程 CI。
