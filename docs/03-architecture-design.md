# Agent Gateway 架构设计方案

版本：v0.1（基于 2026-09-20 的开源竞品调研）

## 1. 目标与非目标

### 目标

让 Codex、Zcode、Claude Code、opencode 等 coding agent 能够使用 MySQL、Redis 和其它内部应用，但满足：

* 上游用户名、密码、API key、私钥和长期 token 永不进入 agent 进程、提示词、MCP 参数、工作区文件或 agent 日志。
* agent 接入尽量零代码：优先使用标准 `HTTPS_PROXY`、单一 MCP server 配置或标准数据库客户端。
* 每个 agent session 只有明确的 capability：资源、动作、租户、数据范围、TTL 和配额都可限制。
* gateway/connector 负责凭据轮换、上游认证、审计、错误映射和响应脱敏。

### 非目标

* 不把“凭据隐藏”误认为“数据不可见”。agent 被授权读取的数据仍可能被它看到或外传。
* 第一版不做任意 URL、任意 Header、任意 TCP 的全能代理；这会放大 SSRF、内网探测和跨租户访问风险。
* 不把 Vault、SPIRE 或数据库端口直接暴露给 agent。

## 2. 总体形态

```text
                         Control Plane
             ┌────────────────────────────────┐
             │ workspace / agent / capability │
             │ policy / connector / audit     │
             └───────────────┬────────────────┘
                             │ short-lived session
                             ▼
┌────────────────┐   ┌───────────────────────────────┐   ┌─────────────────────┐
│ Codex / Zcode  │──▶│ Agent Gateway                 │──▶│ Connector Runtime   │
│ sandbox        │   │                               │   │                     │
│                │   │ session + policy + routing    │   │ HTTP / MCP action   │
│ no upstream    │   │ credential broker             │   │ MySQL / Redis wire  │
│ network        │   │ response sanitizer + audit    │   │                     │
└────────────────┘   └───────────────┬───────────────┘   └──────────┬──────────┘
                                    │                               │
                                    ▼                               ▼
                           ┌────────────────┐              ┌──────────────────┐
                           │ Vault /        │              │ upstream apps,   │
                           │ Infisical /    │              │ MySQL, Redis     │
                           │ cloud STS      │              │                  │
                           └────────────────┘              └──────────────────┘
```

核心原则是：**secret 只在 connector/gateway 的实现内部出现，不存在返回 secret 的 interface。**

应用接入不编译进 Core：GitHub、MySQL、Redis 和内部 SaaS 通过独立 Plugin Runtime 提供 Connector/Tool/Resource/Prompt contract。Core 只负责 plugin catalog、签名/digest、生命周期、workspace binding、policy、credential broker、sanitizer 和 audit；未安装或未绑定的插件对 agent 完全不可见。详见 [应用插件架构](07-plugin-architecture.md)。

## 3. 面向 agent 的三种接入模式

### 3.1 HTTP/HTTPS 透明代理：最容易接入

借鉴 Infisical Agent Vault、Postern：agent 只需要获得一次 session 配置，然后设置标准代理变量。

```bash
agent-gateway init --workspace my-repo --profile dev
eval "$(agent-gateway env)"

# Codex/Zcode 原有的 curl、npm、git、SDK 调用无需修改。
```

代理规则使用 host/path/header allowlist。agent 发出的请求不包含真实 key；gateway 根据规则在出站请求中注入 Basic Auth、API key 或短期 OAuth token。

Interface：

```text
ProxySession start(workspace, requested_capabilities) -> session_config
HTTPProxy forward(session, request) -> sanitized_response
```

`session_config` 只含 gateway 地址、短期 gateway token、代理 CA（如需要）和过期时间；不含任何上游凭据。

### 3.2 MCP capability gateway：安全性优先

借鉴 OpenConnector、agentgateway、Docker MCP Gateway：agent 只连接一个 MCP server，看到的是固定的业务工具，不看到上游的认证字段。

示例工具：

```text
db_read_customer_summary(customer_id)
redis_get_project_cache(project_id, key)
github_create_issue(repo, title, body)
deploy_preview(branch, environment)
```

不提供：

```text
run_sql(sql)
run_redis(command)
call_url(url, headers)
```

MCP interface 应只描述业务参数和结构化结果。gateway/connector 内部将 action 映射到参数化 SQL、Redis ACL 或上游 API。

### 3.3 原生数据库 connector：兼容现有客户端

借鉴 CyberArk Secretless Broker：为确实需要 `mysql`、数据库迁移工具或 Redis 客户端的场景提供独立 connector。

```text
agent -> session-scoped local/remote port
      -> MySQL/Redis connector
      -> dynamic credential / ACL
      -> upstream database
```

agent 只使用 session-scoped endpoint；connector 在连接建立时完成上游认证。MySQL 首先支持只读、库/表受限的动态账号；Redis 首先支持 ACL、key namespace 和命令 allowlist。

该模式的安全等级低于固定 MCP action：agent 仍可能执行 connector 所允许的全部 SQL/Redis 命令。因此默认关闭，只作为显式 capability 开启。

## 4. Module 设计与 seam

### 4.1 Session & Identity Module

职责：确认“哪个 agent、哪个 workspace、哪个 run”正在请求。

Interface：

```text
open_session(bootstrap_credential, workspace) -> AgentSession
validate_session(session_token, request) -> Principal
revoke_session(session_id) -> void
```

实现可以使用 OIDC device flow、OAuth PKCE、短期 JWT、mTLS 或 SPIFFE；不要让该 interface 暴露 Vault token 或上游 credential。

### 4.2 Capability Policy Module

职责：把 agent 身份映射成可执行的动作和约束。

```text
authorize(principal, intent) -> Decision

Decision = {
  allow: boolean,
  connector_ref,
  resource_constraints,
  input_schema,
  output_profile,
  rate_limit,
  approval_requirement,
  expires_at
}
```

示例 capability：

```yaml
id: project-db-read
subject: workspace:repo-123
connector: mysql:dev-read
actions: [read_customer_summary, list_recent_orders]
tables: [customers_summary, orders_read_model]
output_profile: redact-pii
ttl: 30m
rate_limit: 60/min
```

### 4.3 Credential Broker Module

这是最关键的 deep module。它的 interface 只能执行带凭据的动作，不返回 secret 字节：

```text
execute_with_credential(credential_ref, outbound_request, context)
  -> outbound_response
```

环境 provider 默认采用零缓存（每次受控协议调用重新读取引用），以便 SSH、Redis、
MySQL 等连接在轮换后下一次建连使用新材料。生产若需减少 backend 读取，可配置
`VEILWAY_SECRET_CACHE_TTL_SECONDS`，范围为 0–300 秒；过期自动重新解析，非法/过长
配置失败关闭。Vault provider 当前每次调用直接读取 KV，不缓存 secret。任何 lease 都
只存在 Core 信任域，不能成为 Agent 可见字段，也不改变插件只能请求业务 broker 的约束。

实现内部可以调用 Vault、Infisical、云 STS、Secretless 或数据库动态 secrets engine；调用方永远不能调用 `get_secret()`。

这个 seam 让上游凭据存储和轮换可以替换，而不会扩散到 agent adapter、MCP server 或业务代码。

### 4.4 Protocol Adapter Module

每种协议都是满足统一 policy/credential interface 的 adapter：

* `HttpAdapter`：host/path/header allowlist、OAuth/key 注入、redirect/SSRF 防护。
* `McpActionAdapter`：工具 schema、参数验证、上游调用、结构化结果。
* `MysqlAdapter`：session-scoped port、参数/账号限制、只读或受控写操作。
* `RedisAdapter`：ACL、key prefix、命令 allowlist、TTL 限制。

新增协议只需增加 adapter，不应改变 Session、Policy、Credential Broker 的 interface。

### 4.5 Response Sanitizer Module

统一处理三类输出：

* schema allowlist：只返回工具声明的字段。
* 敏感数据过滤：token、密钥、Authorization、Cookie、私钥、PII。
* 规模与错误控制：限制响应大小，统一上游错误，不透传内部 URL、Header 和堆栈。

### 4.6 Audit Module

记录 request id、session、workspace、agent identity、capability、connector、决策、结果状态、延迟、字节数和 token 指纹 hash；不记录 secret、完整 Authorization、cookie 或原始凭据。

### 4.7 Plugin Runtime Module

职责：在 Core 与应用插件之间提供稳定的 out-of-process seam，负责插件安装、签名校验、启动/停止、健康、资源限制、RPC 版本兼容和 workspace binding。

Interface：

```text
install(plugin_package) -> InstalledPlugin
activate(binding) -> PluginHandle
invoke(plugin_handle, action_ref, input, context) -> PluginResult
health(plugin_handle) -> PluginHealth
deactivate(plugin_handle) -> void
```

插件不实现 MCP transport，也不能绕过 Core 的 Session、Policy、Credential Broker、Response Sanitizer 和 Audit。Rust `cdylib` 不是第一版扩展接口；生产插件以签名 OCI artifact 运行在独立进程/容器中。

## 5. 请求流程

```text
1. agent-gateway init 通过 device/OIDC flow 获取短期 agent session
2. agent 通过 HTTPS_PROXY、MCP 或 connector endpoint 发起请求
3. Session Module 校验 session、workspace 和 run
4. Policy Module 校验 action、参数、资源、租户、TTL、配额
5. Adapter 或 PluginHost 生成受约束的 outbound operation
6. Credential Broker 在内部取得动态 credential/token
7. Adapter/Plugin 调用上游；secret 不离开 gateway/connector/plugin trust domain
8. Response Sanitizer 脱敏、裁剪并生成结构化结果
9. Audit Module 写入不可篡改的调用事件，并记录 plugin id/version/digest
10. session 到期或撤销，connector/plugin 停止接受请求并回收租约
```

## 6. 控制面与数据面

### Control Plane

管理以下资源：

* workspace、agent、session、capability
* connector 和 secret reference（只存引用，不存明文）
* plugin catalog、installed artifact、workspace plugin binding 和 capability pack
* policy、审批规则、配额和数据分类
* audit 查询、撤销、轮换和版本发布

控制面不处理业务请求，也不把 secret 下发给 agent。

### Data Plane

保持无状态或最小状态，负责低延迟路径：

* session 验证
* policy decision 缓存
* protocol adapter
* PluginHost 和 plugin RPC adapter
* credential broker 调用
* response sanitizer
* audit event emission

数据面可以水平扩展；secret store、connector 和 policy decision 应有明确的超时、失败关闭和重试策略。

## 7. 部署建议

### 本地开发

```text
Codex/Zcode sandbox
  - no direct DB/app network
  - only gateway address

Gateway + connector
  - separate container/VM or remote dev service
  - secret store access only here
```

不要把 gateway、Vault token、数据库 secret volume、管理 socket 和 agent 放在同一可读目录或同一用户权限下。

### 团队共享环境

gateway 部署在私有网络，按 workspace/项目分配 session 和 capability；每个 connector 使用独立上游身份。生产和开发信任域分开。

### 生产环境

使用 SPIFFE/SPIRE、Kubernetes workload identity 或云 IAM 认证 gateway/connector；gateway 到上游优先使用 mTLS、OAuth token exchange 或动态数据库凭据。

## 8. Agent 接入体验

目标是把接入压缩为一次初始化：

```bash
agent-gateway login
agent-gateway bind --workspace repo-123 --profile dev
agent-gateway doctor
```

`doctor` 应检查：

* agent 是否能直连 MySQL、Redis 或上游应用（应失败）。
* `HTTPS_PROXY`、MCP 配置和 connector endpoint 是否指向 gateway。
* gateway token 是否即将过期、是否包含错误的 capability。
* 日志、环境变量、工作区和 MCP 返回值中是否出现 secret pattern。

对于 MCP 客户端，生成一个标准配置片段；对于 CLI/SDK，生成 `HTTPS_PROXY` 和 session 环境；对于数据库客户端，生成临时 endpoint 和 capability 文档。三种入口都映射到同一 Policy/Connector interface。

## 9. MVP 路线

### Phase 1：HTTP/API secretless

* session bootstrap 和 workspace binding
* HTTPS forward proxy
* host/path/header allowlist
* Vault/Infisical credential provider
* request/response redaction、审计和 unmatched-host deny

### Phase 1A：Plugin runtime baseline

* plugin manifest、catalog、签名/digest 校验
* out-of-process PluginHost 和 versioned Plugin RPC
* installed/enabled/workspace-bound lifecycle
* plugin egress、credential reference、health 和 crash isolation

### Phase 2：MCP capability gateway

* 单一 MCP endpoint
* 工具 schema registry
* Direct/Discovery action surface
* OAuth audience/scope、审批、限流和工具级审计

### Phase 3：MySQL connector

* 动态只读账号
* database/schema/table allowlist
* 参数化 query action
* 兼容模式下的 session-scoped MySQL port

### Phase 4：Redis 与高风险操作

* ACL/key namespace/command allowlist
* key/value 脱敏和大小限制
* 写操作审批、幂等键和回滚/补偿记录

## 10. 必须先验证的安全性质

1. agent 环境、工作区、进程参数、日志、MCP tool result 中没有上游 secret。
2. agent 直接连接 MySQL、Redis、Vault、云 metadata endpoint 和内部应用会失败。
3. agent 伪造 audience、scope、workspace 或 capability 时被拒绝。
4. token、session、DPoP/mTLS proof 重放会失败或只在极短窗口内有效。
5. HTTP redirect、DNS rebinding、任意 Header、SSRF 和错误响应不会绕过 policy。
6. SQL、Redis 命令和敏感字段按 capability 限制，并且审计能关联到 agent/run/workspace。
7. connector 轮换或撤销上游凭据时，不需要重启 agent，也不会把新 secret 下发给 agent。

## 11. 竞品借鉴映射

* Infisical Agent Vault / Postern：透明 HTTP proxy 和最小接入摩擦。
* CyberArk Secretless Broker：协议 connector 与“credential 不返回”的实现方式。
* OpenConnector / Jentic One / AgentCordon：action schema、credential boundary、默认拒绝和调用审计。
* Docker MCP Gateway / agentgateway：单入口 MCP、tool allowlist、容器化和 agent 流量治理。
* Hoop：数据库 wire-level guardrail、字段脱敏和高风险操作审批。
* Vault / Infisical / SPIRE：动态凭据、secret lifecycle 和 workload identity。

最终产品形态应是：**透明代理负责易接入，MCP action 负责强约束，原生 connector 负责遗留协议兼容；三者共享同一个 Session、Policy、Credential Broker 和 Audit interface。**

## 12. 技术选型建议

### MVP

* Data plane：Rust（Tokio + Axum）。以清晰的 Session、Policy、Credential Broker、MCP、HTTP proxy 和 connector 深 module seam 组织 HTTP、MCP、TCP connector、secret store client 和并发 session；具体选择以实现规格为准。
* Control plane：Rust API + PostgreSQL；管理 UI 使用 Vue 3/TypeScript，但不把策略逻辑复制到 UI。
* Policy：先用版本化 YAML/JSON capability policy，内部编译成统一 Decision；需要多租户/属性规则时再接 Cedar 或 OPA。
* Secret backend：先接 Infisical/Vault 二选一，再增加云 secret manager；connector 只接 `Credential Broker` interface。
* Observability：OpenTelemetry trace/metrics，加上不可写回的 audit sink；默认不采集原始请求/响应 body。

### 为什么不把 Envoy 当作第一版核心

Envoy 适合做成熟的 data-plane 和 ext_authz seam，但 MySQL/Redis 语义授权、credential injection、MCP action 和响应脱敏仍需大量自定义 filter。第一版直接实现清晰的深 module interface，后续再把 HTTP data-plane adapter 替换成 Envoy，不应让 Envoy API 扩散到 Policy 或 Credential Broker。
