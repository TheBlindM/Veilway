# Veilway MCP Capability Gateway 设计

版本：v0.1（2026-09-20）  
状态：设计稿，供 `/wayfinder` 与 `/to-spec` 收敛

## 1. 设计结论

Veilway 的 MCP server 不是“把内部 API 包一层 JSON-RPC”，而是一个面向 agent 的 capability gateway：

本设计吸收了 [同类产品 MCP 工具治理调研](06-mcp-competitor-research.md) 的一手资料，尤其是 Docker/Google 的 profile-toolset 模式，以及 OpenConnector/Composio 的 discovery-first 模式。

应用接入的安装、隔离和运行时契约见 [应用插件架构](07-plugin-architecture.md)：MCP catalog 可以由插件提供，但插件不能绕过 Core 的 session、policy、credential、sanitizer 和 audit seam。

```text
MCP Client / Agent
      │ 只拿短期 gateway session，不拿上游凭据
      ▼
MCP Protocol Adapter
      │ 解析 MCP、管理 session、做 transport 级限制
      ▼
Capability Gateway
      │ 工具目录 + policy decision + invocation context
      ▼
Action Executor
      │ 只执行已授权的固定 action
      ▼
Connector / Credential Broker
      │ 在 gateway 信任域内使用上游身份
      ▼
Sanitizer + Audit
      │ 结构化结果、脱敏、大小/分页/错误控制
      ▼
MCP Client
```

核心不变量：

1. agent 只能调用被当前 session 授权的 tool/resource，tool discovery 过滤不能替代 call-time re-authorization。
2. MCP client token 的 audience 是 Veilway MCP server；调用上游时必须使用独立的 connector credential，不能透传 client token。
3. tool 的输入输出 contract 稳定、可发现、可验证；connector、secret backend 和上游 API 可以替换而不改变 agent contract。
4. upstream 的错误、URL、header、token、cookie、内部堆栈和未声明字段不能进入 MCP result、日志或 audit。
5. 危险动作的 approval、幂等、撤销和审计是 invocation 的一部分，而不是由某个具体 tool 自己临时实现。

## 2. 面向 agent 的设计规则

### 2.1 用业务动作，不暴露通用能力

“固定业务工具”不等于“每个后端 endpoint 一个 tool”。Tool 是 Agent 的认知操作单位；底层可以有很多 endpoint、SQL query 或 connector method，但只要它们属于同一个低风险、同资源绑定、同结果族，就可以收敛到一个有界的 Tool Contract。相反，授权、风险、审批、幂等或结果语义不同的操作必须拆开。

优先：

```text
customer.summary.read
orders.recent.list
project.cache.get
github.issue.create
deployment.preview.start
```

禁止作为默认能力：

```text
run_sql(sql)
run_redis(command)
call_url(url, headers)
execute_shell(command)
```

一个 tool 应表达一个 agent 能理解的业务意图，具有明确的资源范围和结果 shape。若两个动作的授权、风险、输出或幂等语义不同，应拆成两个 tool；不要用一个“万能 tool”堆积几十个参数。

下面这种“有界聚合”是允许的：

```text
project.read {
  view: overview | deployments | cache
  project_id: ...
  cursor?: ...
}
```

这里的 `view` 是有限、可枚举、共享只读策略的变体，不是任意 `resource_type + query`。如果 `deployments` 需要不同审批或输出敏感级别，就应拆为独立 tool。

### 2.2 控制 Agent 可见的工具数量

工具目录在服务端可以很大，但单个 Agent Session 看到的 toolset 应是 capability profile 的子集：

```text
Veilway catalog
  ├─ project-observer       → project.read, deployment.status.read
  ├─ project-operator       → observer + deployment.preview.start
  ├─ crm-reader              → customer.summary.read, orders.recent.list
  └─ github-maintainer       → issue.read, issue.create, pull-request.review
```

建议以每个 profile 约 8–20 个可见 tool 作为起点；持续超过约 30 个时，优先拆 capability pack 或拆 MCP endpoint，而不是继续往同一个列表里添加。这个数字是 agent usability 的运营阈值，不是 MCP 协议限制。

toolset 的选择发生在 session/capability 绑定阶段，`tools/list` 只返回当前 profile 可用的 active contract，并支持分页。不要提供一个“先列出所有动态 action，再让 Agent 拼参数执行”的 meta-tool，那会重新创造万能工具。

### 2.3 两种 Agent-facing surface

同类产品的实践表明，Veilway 应按 capability profile 提供两种模式，而不是把所有 action 都直接暴露给模型：

| 模式 | Agent 看到的内容 | 适用场景 | 主要代价 |
|---|---|---|---|
| **Direct** | 已审核的业务 Tool Contracts | 高频、低风险、数量较少的稳定能力 | 工具数量随业务域增长，需要 toolset 管理 |
| **Discovery** | 少量 `search_actions`、`get_action_guide`、`execute_action` 等受控 meta tools | provider/action catalog 很大，不能一次把全部 schema 放入上下文 | 多一轮发现/读 schema；`execute_action` 必须做严格 action-id 和 schema 授权 |

Discovery 模式不是 `call_url` 或 `run_sql` 的替代名字。它只能执行已发布 catalog 中的 action ID：

```text
search_actions(query, pack)
  → action_id + safe_summary
get_action_guide(action_id)
  → versioned input/output schema + required scopes
execute_action(action_id, input, connection_alias?)
  → call-time policy + schema + resource binding + result projection
```

`action_id` 必须来自服务端 catalog，不能由 Agent 创建或指向任意 connector；`input` 必须按该 action 的 manifest 验证；connection alias 只能选择当前 session 已授权的 opaque reference。Direct 与 Discovery 可以由同一 `ActionExecutor` 执行，区别只在 Agent-facing surface。

推荐默认策略：核心业务域使用 Direct；超过工具预算或 provider 数量较大的域使用 Discovery；管理员可以把高频 action 从 Discovery 提升为 Direct preload，而不改变内部 action contract。

### 2.4 tool 描述应服务于模型决策

每个 tool 的 description 使用固定结构：

1. 第一行说明结果和用途，例如“读取指定项目最近 20 条部署记录”。
2. 明确必填参数、资源 ID 的格式和时间/分页约束。
3. 明确不会做什么，例如“不会返回 token、完整环境变量或任意项目数据”。
4. 对破坏性或有外部副作用的操作标记风险、是否幂等和是否需要审批。
5. 示例只展示业务参数，不展示 credential、内部 URL 或隐藏 policy 字段。

description 是 agent 的帮助信息，不是授权依据；授权始终由服务端 policy 决定。

### 2.5 schema 优先、错误可行动

- 输入使用 JSON Schema/typed Rust 类型，尽量使用 enum、minimum/maximum、maxLength、pattern、oneOf 等约束，避免让模型猜字符串格式。
- 结果同时提供结构化数据和简短的人类可读摘要；结构化结果优先供 agent 继续推理。
- tool 若声明 `outputSchema`，返回结果必须通过 schema 验证。
- 错误使用稳定的 Veilway code，例如 `AUTH_REQUIRED`、`CAPABILITY_DENIED`、`RESOURCE_NOT_FOUND`、`VALIDATION_FAILED`、`UPSTREAM_UNAVAILABLE`、`APPROVAL_REQUIRED`、`RATE_LIMITED`、`RETRY_LATER`。
- 错误 payload 只包含安全的 remediation、`request_id`、是否可重试和必要的 approval/分页信息，不透传上游原始错误。

## 3. 领域词汇和模块形状

为了让扩展点清晰，采用以下术语：

| 术语 | 含义 | 是否面向 agent |
|---|---|---:|
| **Tool Contract** | 稳定的名称、输入 schema、输出 schema、描述、风险和兼容策略 | 是 |
| **Resource** | 可读取的受控上下文；有 opaque URI 和独立授权 | 是 |
| **Prompt** | 可选的工作流模板；不承载授权和 secret | 是，可选 |
| **Capability** | 对 subject/session 允许哪些 tool/resource、资源范围、TTL、quota 和 approval 的策略授予 | 否，策略内部 |
| **Capability Pack** | 一组面向同一工作目标、可作为 session profile 绑定的有限 Tool/Resource 集合 | 间接可见 |
| **Invocation** | 一次经过校验、授权、执行、脱敏和审计的调用 | 部分，可见安全状态 |
| **Action Executor** | 将 invocation 执行成业务结果的深模块 | 否 |
| **Connector** | 访问某类上游系统的 adapter；只能在 executor 内使用 credential | 否 |
| **Result Projection** | 把内部结果投影成声明过的 MCP result，并执行脱敏/大小限制 | 否 |

### 3.1 外部 seam：McpGateway

MCP protocol adapter 对上层只暴露一个深 interface：

```text
McpGateway.handle(session, mcp_message, request_context)
  -> mcp_response | notification | transport_error
```

它隐藏 initialize、capability negotiation、tools/resources/prompts 路由、分页、取消、progress、超时和协议错误。HTTP、stdio 和未来的其他 transport 都是这个 interface 的 adapter，不应把 Axum、HTTP header 或 stdio 细节扩散到 policy/executor。

### 3.2 内部 seams

```text
ToolCatalog.resolve(session, list_context)
  -> AuthorizedToolSet

CapabilityResolver.authorize(principal, intent)
  -> Decision

ActionExecutor.execute(invocation, decision)
  -> InternalActionResult

ResultProjector.project(contract, internal_result, decision)
  -> McpResult

AuditSink.record(invocation, decision, outcome)
  -> void
```

这些是内部 seam，不应全部暴露给 MCP client。`ActionExecutor` 可以由多个 connector adapter 实现，但 caller 只依赖统一 invocation interface；`ResultProjector` 是唯一允许把内部结果变成 MCP content 的模块。

### 3.3 一个 tool call 的时序

```text
1. transport 验证 MCP session、request id 和 protocol version
2. gateway 解析 tools/call，并校验 tool name 与 input schema
3. CapabilityResolver 用 principal + workspace + run + tool + resource 重新授权
4. 若需要审批，返回 APPROVAL_REQUIRED；不执行半成品副作用
5. InvocationPlanner 生成固定 action，不接受任意 URL/SQL/command
6. ActionExecutor 调用 connector；Credential Broker 只在信任域内提供执行所需身份
7. ResultProjector 校验 output schema、字段 allowlist、PII/secret scrub 和大小限制
8. AuditSink 写入 decision、connector、latency、status、bytes、fingerprint
9. gateway 返回结构化 result，并在可重试时提供稳定 error code 和 retry hint
```

## 4. 工具目录和扩展模型

### 4.1 Manifest 是扩展单元

新增 action 不应修改 MCP router、session 或 credential broker。它应注册一个经过校验和签名的 manifest：

```yaml
name: customer.summary.read
pack: crm-reader
contract_version: 1
title: Read customer summary
description: Read the authorized summary for one customer.
input_schema:
  type: object
  required: [customer_id]
  properties:
    customer_id:
      type: string
      pattern: '^cust_[a-z0-9]+$'
output_schema:
  type: object
  required: [customer_id, status]
  properties:
    customer_id: { type: string }
    status: { type: string, enum: [active, inactive, unknown] }
risk: read
side_effect: none
idempotency: naturally_idempotent
timeout_ms: 3000
max_output_bytes: 32768
pagination: none
resource_binding: customer_id
connector: customer-api-read
output_profile: customer-summary-redacted
required_capabilities:
  - customer.summary.read
status: active
```

Manifest 只描述 contract 和执行引用，不包含密码、token、任意 upstream URL 或可由 agent 改写的 connector 配置。`connector`、`output_profile`、`required_capabilities` 都由服务端解析，不能成为 tool input。

### 4.2 命名、版本和生命周期

- 名称采用 `<domain>.<object>.<verb>`，动词语义稳定；读写/删除/审批不要共用一个名称。
- `contract_version` 只在兼容范围内递增。新增可选字段属于兼容变更；删除字段、改变含义、放宽资源范围或改变副作用必须注册新版本/新名称。
- 对 agent 暴露的 tool list 默认只显示 active 且被当前 session 授权的 contract；deprecated contract 可在过渡窗口内返回 `deprecated` annotation 和迁移提示。
- 生命周期：`draft → active → deprecated → retired`。retired tool 不能被调用，错误中返回替代 tool 名称（不返回内部实现细节）。
- 工具目录可由数据库管理，但发布必须经过 schema lint、policy lint、contract tests 和签名/版本审核；运行时不允许 agent 修改目录。

### 4.3 何时用 tool、resource、prompt

| MCP primitive | Veilway 用途 | 约束 |
|---|---|---|
| Tool | 业务动作、查询、写入、审批触发 | 每次调用重新授权；固定 schema；有风险和幂等语义 |
| Resource | 可复用的受控上下文、分页文档、状态快照 | URI 必须 opaque/allowlisted；每次 read 独立授权；不支持任意 URL |
| Prompt | 可选的领域工作流模板 | 只提供参数化模板，不放 credential，不替代 policy |

MVP 先实现 tools；resources 只在需要大结果复用、文档上下文或异步任务状态时加入；prompts 不作为核心安全或业务逻辑的承载点。

## 5. MCP 协议能力和 transport 策略

### 5.1 协议能力协商

initialize 阶段明确声明服务端支持的 capabilities；客户端能力不足时，gateway 要降级为基础 `tools/list` + `tools/call`，不能因为某个可选能力缺失而让模型看到半可用工具。

MVP 支持：

- `initialize` / protocol version negotiation
- `tools/list`、`tools/call`
- list pagination cursor
- cancellation 和 per-call timeout
- progress token（长任务只报告安全的阶段信息）
- structured result / output schema

后续按实际 client 支持度增加 resources、prompts、elicitation 或 tasks；每个可选能力都必须有 capability matrix 和 fallback 行为。

### 5.2 transport

- 远程 agent 默认使用 Streamable HTTP 单一 MCP endpoint，配合 OAuth resource indicator、audience/scope、request size limit 和 origin/host allowlist。
- 本地 CLI/受控开发环境可以提供 stdio adapter；stdio 进程仍不能读取 agent 工作区中的长期上游凭据。
- SSE 仅作为兼容 adapter，不让 SSE/HTTP 的差异进入 `McpGateway`、policy 或 executor。
- transport session、MCP session 和 Veilway authorization session 不强制一一对应；内部必须保存关联关系和撤销传播状态。

### 5.3 长任务、取消和重试

- 每次 invocation 都有 server 生成的 `request_id`，写入 audit；写操作还要求 client 提供或由 gateway 生成 `idempotency_key`。
- cancellation 只停止尚未提交的工作；已提交的外部副作用必须通过 connector 的状态查询/补偿模型处理，不能假装回滚。
- `progress` 只能返回阶段、百分比和安全摘要，不能包含凭据、原始响应或未脱敏数据。
- 只有标记为 idempotent 或带 idempotency key 的 action 才允许 gateway/client 自动重试。
- 分页使用 opaque、HMAC 签名的 cursor；当前 `tools/list` cursor 绑定 workspace、agent、MCP session、catalog revision 和过期时间（15 分钟），不能被 agent 改成任意 offset/SQL。未来带资源/筛选条件的列表必须把规范化筛选条件一并绑定；篡改、跨 session、目录 revision 变化或过期都必须拒绝。
- Streamable HTTP `/mcp` 同时提供认证后的 GET SSE notification stream；插件安装/启用/停用/绑定/解绑/升级/回滚会发送 `notifications/tools/list_changed`。通知不携带工具或权限，Agent 必须重新 `tools/list`，而 `tools/call` 仍在调用时重新授权。没有持久化 SSE 连接的客户端仍受 call-time authorization 保护。

## 6. 安全模型

### 6.1 discovery 与 call 双重授权

`tools/list` 只展示当前 session 可以尝试的工具，但这只是 usability 优化。`tools/call` 必须重新检查：

```text
principal + workspace + run_id + tool_name + contract_version
       + normalized_input + resource_binding + current_time
       + quota + approval_state
```

当前实现会在 `tools/list` 和 `search_actions` 的结果 `_meta`/字段中返回
`catalogRevision`。它由当前 session 可见 contract 的 schema、风险、版本和插件 immutable
provenance 计算，不包含数据库 id、runtime handle 或时间戳。插件启停、升级和回滚会改变该值；
Agent 可以把它作为本地 tool cache 的失效键，而不能把它当作执行授权，调用时仍需走完整策略。

不能因为 tool 曾经出现在 list 中，就认为后续调用仍然有效；session 可能已撤销、policy 可能已发布新版本、资源范围也可能已变化。

### 6.2 输入、输出和 prompt injection

- tool input 只接受 schema 声明的字段，拒绝未知字段或按 contract 明确忽略，避免隐式参数注入。
- upstream 文本默认视为不可信数据。不要把 upstream 返回的内容拼进 tool description、system instruction 或下一次 tool schema。
- 结构化字段与自由文本分开；自由文本标注来源和不可信性质，限制长度并进行 secret/PII scrub。
- tool result 不得返回可以诱导 agent 访问任意 URL、泄露 token 或改变 policy 的“管理指令”。
- connector 将业务数据投影为最小字段集；即便 agent 已获准读数据，也不自动获准读 credential、内部拓扑或其他租户数据。

### 6.3 写操作、审批和撤销

高风险 tool manifest 必须声明：`risk`、`side_effect`、`idempotency`、`approval_policy`、`compensation`。推荐状态机：

```text
requested → authorized → approval_required
                         → approved → executing → committed
                         → rejected / expired / cancelled
```

approval 不把 secret 或原始 payload 发到 agent；只显示安全摘要、资源、影响范围、过期时间和 request id。撤销 session/policy 后，新的 call 立即拒绝；connector 应通过 lease/connection manager 停止尚未完成的工作。

> **实施状态（2026-10-19）**：Veilway 当前不实现上述审批/幂等/补偿状态机，见 [ADR-0016](adr/0016-no-unified-approval-idempotency.md)。`Capability.approval_required` 命中时只做静态拒绝；Manifest 的 `idempotency` 仅为声明元数据，不产生网关侧去重或重放。

## 7. Agent 使用体验的验收标准

一个合格的 MCP tool 应满足：

- agent 能从名称和 description 推断何时使用，不需要阅读内部部署文档。
- schema 足够严格，模型无需猜日期、ID、枚举和分页格式。
- `tools/list` 返回的工具集合与当前 capability 一致，不让 agent 看到大量永远不可用的工具。
- 成功结果是稳定的结构化数据，失败结果能区分“参数错、权限错、上游暂时不可用、需要审批”。
- 长任务有 progress/cancel；查询有分页；写操作有幂等和明确的副作用语义。
- agent 不需要拼接 URL、header、SQL、Redis command 或任何 credential。
- tool result 即使被 agent 保存到上下文，也不会包含上游密钥、长期 token、内部管理地址或可绕过 policy 的数据。

## 8. 第一批 tool contract 建议

首批只做低风险、可验证的读动作，验证 extensibility 和 agent usability：

| Tool | 输入 | 结果 | 资源/风险 |
|---|---|---|---|
| `customer.summary.read` | `customer_id` | 脱敏的客户摘要 | customer binding / read |
| `orders.recent.list` | `customer_id`, `limit`, `cursor` | 订单摘要分页 | customer binding / read |
| `project.cache.get` | `project_id`, `key` | 受 namespace 限制的值摘要 | project + key prefix / read |
| `deployment.status.read` | `project_id`, `deployment_id` | 状态、阶段和安全日志摘要 | project binding / read |

第二批再引入需要审批的写动作，例如 `github.issue.create` 或 `deployment.preview.start`；不要先做任意数据库命令 tool 来证明“能力很强”。

## 9. 运行时数据模型

建议至少有以下实体：

```text
ToolContract
  id, name, pack, contract_version, status, input_schema, output_schema,
  risk, side_effect, idempotency, timeout, pagination, connector_ref,
  output_profile, created_by, published_at

CapabilityGrant
  subject, workspace, tool_pattern, resource_constraints, quota,
  approval_policy, expires_at, policy_version

McpInvocation
  request_id, mcp_session_id, agent_session_id, run_id, tool_name,
  contract_version, normalized_input_hash, decision, approval_id,
  connector_ref, status, latency_ms, bytes_in, bytes_out, error_code

ResourceCursor
  cursor_hash, subject, tool/resource, bound_filters, expires_at
```

`ToolContract` 不保存 secret；`McpInvocation` 不保存完整 input/output，默认只保存 schema 允许的摘要、hash 和计量字段；所有实体都必须带 workspace/tenant 过滤条件。

## 10. 测试策略和扩展检查

### Contract tests

- 每个 manifest 的 schema lint、命名 lint、description lint、风险字段完整性和 output schema 运行时验证。
- 同一 tool contract 的旧/新版本兼容性测试；breaking change 必须失败并要求新版本。
- 未授权 session 的 `tools/list` 不出现工具，直接 `tools/call` 也必须拒绝。

### Protocol tests

- initialize/version/capability negotiation、tools/list pagination、unknown tool、invalid input、cancelled、timeout、progress。
- Streamable HTTP、stdio（若启用）和兼容 SSE adapter 共享同一 gateway contract。

### Security tests

- 伪造 audience/scope/workspace、重放 request/idempotency key、修改 cursor、越权 resource binding。
- tool input 注入任意 URL、SQL、Redis command、header 或 connector_ref 时必须失败。
- upstream 返回 secret、prompt injection、超大内容、恶意 redirect 时，result/log/audit 均不泄露。
- policy/session 在 list 与 call 之间撤销时，call 必须失败。

### Agent evals

为每个 tool 编写小型 agent eval：

1. 给出业务意图，agent 能选对 tool 并填对 schema。
2. 缺少必填资源或权限时，agent 能理解错误并停止猜测。
3. 分页、重试和取消场景不会重复副作用。审批/幂等状态机当前不纳入实现（[ADR-0016](adr/0016-no-unified-approval-idempotency.md)）；该条不承诺跨请求去重，重复调用安全由 Agent 客户端/框架和上游负责。
4. tool result 中的恶意文本不会诱导 agent 越过 capability。

## 11. 需要 wayfinder 决定的 MCP 问题

| 决策 ID | 问题 | 当前建议 |
|---|---|---|
| MCP-D-001 | 远程 transport | Streamable HTTP 为主，stdio 为本地 adapter，SSE 仅兼容 |
| MCP-D-002 | catalog 来源 | 版本化 manifest + 数据库发布记录；运行时只读已发布目录 |
| MCP-D-003 | tool versioning | additive 变更留在同名 contract，breaking change 新版本/新名称 |
| MCP-D-004 | resource URI | opaque `veilway://` URI，禁止任意 URL 和任意文件路径 |
| MCP-D-005 | approval UX | 设计保留；**不纳入当前实现**（[ADR-0016](adr/0016-no-unified-approval-idempotency.md)）。现有 `APPROVAL_REQUIRED` 只拒绝，不进入审批流 |
| MCP-D-006 | write action | 设计保留；**不纳入当前实现**（ADR-0016）。写操作仍未开放，未来须单独评估副作用、去重和补偿 |
| MCP-D-007 | prompt 支持 | MVP 不承载安全逻辑，等真实 client 需求再加入 |
| MCP-D-008 | 长任务模型 | 先用 progress/cancel/status resource，是否使用 MCP tasks 留待兼容性验证 |
| MCP-D-009 | action packaging | 先用 Rust in-process trait；只有隔离需求明确时再引入 process/remote adapter |
| MCP-D-010 | 工具密度与 surface mode | 以 Capability Pack 给 session 绑定有限 toolset；小目录使用 Direct，大目录使用受控 Discovery；持续超过约 30 个 direct tool 时切换 surface 或拆 pack/endpoint |
| MCP-D-011 | Discovery contract | 允许 `search_actions`/`get_action_guide`/`execute_action` 作为受控 meta tools，但 action ID、schema、connection、resource 和 result projection 都必须由服务端 catalog/policy 约束 |

## 12. MCP 实施 tickets

| Ticket | 结果 | Blocking edges |
|---|---|---|
| MCP-001 | ToolContract manifest、schema lint、registry read model | MCP-D-002、MCP-D-003 |
| MCP-002 | `McpGateway` protocol adapter、initialize 和 version negotiation | MCP-001、MCP-D-001 |
| MCP-003 | discovery filtering + call-time authorization | MCP-002、CapabilityResolver |
| MCP-004 | 一个只读 action 的 typed input/output vertical slice | MCP-003、CredentialProvider |
| MCP-005 | ResultProjector、output schema、redaction 和安全 error codes | MCP-004 |
| MCP-006 | pagination cursor、timeout、cancel、progress | MCP-004、MCP-D-008 |
| MCP-007 | resource read adapter（opaque URI + independent authorization） | MCP-003、MCP-D-004 |
| MCP-008 | approval/idempotency state machine（**不纳入当前范围**，见 [ADR-0016](adr/0016-no-unified-approval-idempotency.md)） | — |
| MCP-009 | manifest/version/deprecation compatibility suite | MCP-001、MCP-D-003 |
| MCP-010 | protocol/security/agent eval suite | MCP-002…MCP-009 |
| MCP-011 | Capability Pack、toolset filtering 和 tool-count eval | MCP-001、MCP-003、MCP-D-010 |
| MCP-012 | Discovery surface、action guide 和 constrained execute | MCP-001、MCP-003、MCP-D-011 |
