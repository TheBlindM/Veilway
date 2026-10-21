# 同类产品 MCP 工具治理调研

调研日期：2026-09-20  
目标：验证同类产品如何控制 Agent 看到的工具数量、分组与发现方式，并核对 resources/prompts、动态更新、授权/审批和扩展边界。本文只引用官方文档、官方仓库源码或 MCP 官方规范；所有链接均为访问日期 2026-09-20 时核对的版本。

## 结论先行

同类产品没有一个统一答案，但可以归纳为四种模式：

1. **Profile/allowlist 网关模式（Docker MCP Gateway）**：服务端可以有很大的 catalog，连接某个 Agent client 时通过 profile 选择 server，再用 tool allowlist 精确启用/禁用工具。Agent 看到的是当前 profile 的有效工具，而不是所有 catalog 条目。[D1][D2]
2. **Multiplex + policy 模式（agentgateway）**：把多个 MCP target 合并成一个端点，默认给工具名前缀避免冲突；用 MCP-specific authorization/CEL 在请求时间按 tool、prompt、resource 和身份做治理。它也能把 OpenAPI 方法自动转换成工具，因此必须把生成的工具纳入命名、冲突和授权策略。[A1][A2][A3]
3. **Toolset/Group 模式（Google MCP Toolbox）**：在声明文件中定义 tool、toolset、prompt、resource 和 resource template；客户端连接 `/mcp/{toolset_name}` 只加载一个工具组，配置默认动态 reload。它适合数据库/企业数据的“预定义操作 + 工具组”，但预构建配置也明确包含 `execute_sql` 等通用能力，不能直接当作最小权限业务 action 设计。[G1][G2][G3]
4. **Meta-tool / action catalog 模式（OpenConnector、Composio）**：MCP 只暴露少量固定 discovery/guide/execute 工具，Agent 先搜索或获取 schema，再调用具体 action；另有 direct/preload 模式给窄任务直接暴露少量固定工具。这样能避免把数百或上万 action 的 schema 一次塞进上下文，但 `execute_action`/`proxyExecute` 本身必须由服务端 action allowlist、连接授权、schema 和目标边界约束。[O1][O2][C1][C2]

对 Veilway 最重要的共识是：

- **目录很大，session/toolset 很小**；通过 profile/toolset/session 绑定一个有限视图。
- **发现和执行分离**；动态 discovery 返回候选能力和 schema，但执行端再次授权，不能因为工具曾出现在 list 中就自动放行。
- **允许有界的元工具，但不允许万能代理**；`search_actions` + `get_schema` + `execute_action` 的输入必须是受控 action id/connection/input，而不是任意 URL、header、SQL 或命令。
- **resources/prompts 不是 tools 的别名**；MCP 规范将 tools 定义为 model-controlled，resources 定义为 application-driven 上下文，prompts 定义为可发现的模板，三者应独立授权和呈现。[M1][M2][M3]
- **动态更新必须有版本/失效语义**；MCP 提供 `listChanged` 通知和分页，但不替服务端完成 capability policy。配置变更后，已缓存的工具列表需要在 call-time 重新校验。[M1][M4]
- **高风险动作应有人类确认**；MCP 工具规范明确建议始终提供能够拒绝 tool invocation 的 human-in-the-loop，并在 UI 中显示暴露工具和调用确认。[M1]

## 1. Docker MCP Gateway

### 工具规模与 profile

Docker MCP Gateway 将多个 MCP server 放在一个 Gateway 后面；官方 README 将“动态 tool/prompt/resource discovery”和“每个 MCP client 共享同一 Gateway 配置”列为功能。配置模型是 **catalog → profile → client/gateway**：catalog 保存可用 server 定义，profile 保存某个工作集，Gateway 运行时通过 `--profile` 选择它。[D1]

一个 profile 不仅列 server，还能按 `server.tool` 维度启用/禁用工具：`--enable github.create_issue`、`--disable github.search_code`，以及 `--enable-all/--disable-all`。因此 Docker 的答案不是把每个后端 action 都抽象成单个统一 tool，而是将原 server 的工具目录过滤后再暴露给 client。[D1]

Profile 可以导入/导出并通过 OCI registry 共享；server 可以来自 catalog、OCI image、MCP Registry URL 或本地定义文件。这个机制适合把“项目/Agent 的可见工具集合”作为可审计、可复用配置发布。[D1][D2]

### 动态发现、resources/prompts 与扩展

Gateway 可以列出、检查和调用多个 server 的 tools、resources、prompts，并自动发现运行中 server 的这些 primitive。它在多 server 合并时还会检查 tool、prompt 名称、resource URI 和 resource-template URI 的冲突；动态注册/reload 也必须经过相同的冲突检查。[D1][D3]

### 安全边界与 Agent UX

官方安全模型把 Gateway 定义为 MCP client 与 server 之间的安全边界：默认 HTTP transport 要求 Bearer token；非本地 Origin 的浏览器请求被拒绝；远程 URL 默认只允许公共 HTTPS 并校验重定向；server 容器使用 Docker 隔离、`no-new-privileges`、资源限制和受信任路径校验。[D3]

Secret 按 server 作用域传递，默认启用 secret-like 值扫描，默认 call log 只记录 tool 名和参数形状而不记录原始值；默认还做 tool schema dialect 转换并限制遍历深度/节点数。值得注意的是，网络 egress 不是全局默认拒绝，需用 `disableNetwork`、`allowHosts` 或 `--block-network` 收窄。[D3]

Agent 侧的体验是“client 连接一个 profile 后，看到 profile 中可用工具”；运维侧则通过 `docker mcp tools ls/count/inspect` 检查最终工具面。这是最直接的 **静态 profile + 动态下游 discovery** 组合，而不是把 catalog 全量暴露给模型。[D1][D2]

### 对 Veilway 的启示

- 采用 profile/capability pack 作为 session 的第一层过滤；每次 `tools/list` 只返回 profile 的已授权子集。
- 将 server/tool 的名称冲突、resource URI 冲突作为发布时和动态 reload 时的硬错误。
- 把 schema、secret scanning、egress allowlist 和容器隔离视为 Gateway 基线；不要把“工具列表过滤”误当成完整安全边界。

## 2. agentgateway

### Multiplex、prefix 与动态 discovery

agentgateway 的官方 MCP multiplex 示例把多个 target 暴露成一个 MCP server；多 target 时默认给工具名前加 target 名以避免冲突。`prefixMode: never` 可以保留原始工具名，但要求跨 target 唯一，并会为每个工具名额外 discovery 哪个 target 提供它；重复名称会被丢弃。这个例子直接展示了“工具数量变多时，命名策略和 discovery 成本会影响 Agent UX”。[A2]

agentgateway 还支持从 OpenAPI schema 生成 MCP 工具：官方示例说明 OpenAPI 的每个方法都会暴露成 MCP tool 并代理到后端。该能力是扩展性的优势，但也意味着 OpenAPI operation 数量会直接膨胀工具面；应在路由/配置层先筛选 schema 或拆分 endpoint，而不是盲目把整份 OpenAPI 给模型。[A3]

### policy、授权和审计上下文

官方 CEL 架构文档说明，request-time CEL 可以读取 `mcp.methodName`、`mcp.tool`、`mcp.prompt`、`mcp.resource`、`mcp.task`，因此策略可以区分“列工具”和“调用工具”等操作；post-request logging/tracing/metrics 还可以读取 `mcp.sessionId`、tool arguments/result/error。官方测试配置展示了按 `mcp.tool.name` 与 `jwt.sub` 的 allow/require 规则，并支持绑定到 Gateway 或 HTTPRoute。[A4][A5]

MCP authentication 示例将 agentgateway 作为 resource server，验证 issuer/JWKS/audience，并暴露 Protected Resource Metadata；对不符合 MCP Authorization 细节的 Keycloak/Auth0/Okta 等 provider，Gateway 可做协议适配，但仍在 Gateway 内验证 token。[A5]

### resources/prompts/UI 与 Agent UX

agentgateway 的 MCP Apps 示例保留 tool `_meta.ui` 和 `ui://` resource，并只为 client 有权读取的 resource 广告 UI metadata；`_meta.ui.visibility: ["app"]` 是否从模型工具列表隐藏、以及 app 是否可调用，由 host 负责。这说明 resource/tool 的可见性需要 host 与 Gateway 协作，不能把 UI-only tool 当作普通 Agent tool。[A6]

### 对 Veilway 的启示

- 多后端合并必须有稳定的 target prefix 或服务端唯一 tool ID；若选择无前缀，需承担额外 discovery、冲突丢弃和缓存失效成本。
- policy evaluator 的输入应覆盖 `methodName/tool/prompt/resource/session/subject`，并区分 discovery 与 invocation。
- OpenAPI/MCP federation 应是受审核的导入流程；导入后生成 versioned manifest 和 allowlist，不能让远程 schema 在运行时直接扩大 capability。

## 3. Google MCP Toolbox for Databases

### tool、toolset/group 与数据库 action

Google 官方 README 将 Toolbox 定位为数据库 MCP server，同时提供预构建通用工具和“Custom Tools Framework”。自定义 `tools.yaml` 中，`kind: tool` 定义 action、source、参数和 SQL/逻辑；`kind: toolset` 将多个工具分组，README 明确说可按 agent 或 application 定义不同组。[G1]

MCP client 连接默认 `/mcp`，也可以连接 `/mcp/{toolset_name}` 只加载指定 toolset。预构建数据库配置也支持 `<database>/<toolset>`，例如只加载 SQL tools。这是显式的 **toolset URL 作为 capability boundary**。[G1]

不过，预构建数据库工具的官方列表包含 `execute_sql` 等高能力工具；README 同时强调 custom tools 可以用 Restricted Access、Structured Queries 和 Semantic Search 收窄风险。因而 Toolbox 说明了一个重要差别：**toolset 只控制可见集合，不会自动把通用 SQL 变成安全业务动作**；安全还要由查询预定义、数据库只读身份、参数约束和结果投影承担。[G1][G2]

### 动态 reload、resources/prompts

Toolbox 默认开启配置动态 reload，`--disable-reload` 可关闭；官方源码在 reload 时重新解析 sources、tools、prompts、resources、resource templates、groups，并替换 PrimitiveManager。换句话说，Toolbox 的发现面是配置驱动且可运行时刷新，而不是编译期固定。[G1][G3]

README 的配置示例将 prompts、read-only resources 和 parameterized resource templates 独立于 tools 声明；源码中的 Group 同时保存 tools、prompts、resources、resource templates，并在初始化时检查成员存在性。UI resources 被明确禁止纳入普通 group，保持其全局可访问语义。[G1][G4]

### 授权与 Agent UX

官方源码的 generic MCP auth 支持 JWT 本地验证或 opaque token introspection，检查 issuer、audience、过期和 required scopes；README 也将 OAuth/认证作为部署功能。数据库预构建文档还提供 read-only 模式，限制工具并在数据库连接上施加只读锁定。[G5][G2]

Agent 的体验偏向“连接一个明确命名的 toolset，然后直接看到该组原子数据库工具”，而非先搜索一个巨大 action catalog。这个模式对固定数据域很直观，但在工具种类快速增长时需要更细的 toolset 设计和版本管理。

### 对 Veilway 的启示

- toolset/group 可以成为 capability pack 的配置格式；同时绑定 tools、resources、prompts，但每种 primitive 仍独立做授权。
- 支持配置热加载时必须生成 catalog revision，撤销旧 session 的能力或让 invocation 带 revision 检查。
- 数据库 connector 初版应优先复制 Toolbox 的 custom structured-query 思路，避免把 `run_sql` 作为默认 Agent tool。

## 4. OpenConnector

### 固定 meta tools + 动态 action catalog

OpenConnector 的官方 runtime API 明确将 MCP tool list 固定为五个 discovery-oriented tools：`list_apps`、`list_connections`、`search_actions`、`get_action_guide`、`execute_action`。源码注释说明：本地 runtime 可以有数百个 provider action，因此 MCP 暴露小型固定集合，而不是每个 provider action 一个 tool。[O1][O2]

典型 Agent 流程是：

```text
list_apps / search_actions
  → get_action_guide(actionId, connectionName?)
  → execute_action(actionId, input, connectionName?)
```

`search_actions` 返回 action id、operationType、capability 和输入摘要；`get_action_guide` 返回 schema、scope、provider permission、connection 信息和 MCP execute 示例；`execute_action` 只接受 action id、JSON object 和可选连接名。官方测试还验证 connection profile 只暴露安全身份字段，不包含 credential。[O1][O2]

这是“少量固定认知工具 + 受控 action ID”的成功案例：Agent 可在数千 action 中搜索，但不会先把全部 schema 加入上下文。代价是多一轮 search/guide，且 `execute_action` 必须由 server 做未知 action、schema、policy、connection 和输出边界检查。

### policy、连接和 proxy 边界

Persistent runtime token 可以独立配置 `allowedActions`、`blockedActions`、`allowedProxies` 和 `allowedConnections`；runtime discovery 会按 granted connections 过滤，未授权连接在 credential lookup 之前拒绝。Action policy 和 provider proxy policy 是独立的。[O1][O3]

OpenConnector 还提供 `/v1/proxy/:service`，但官方文档明确指出它可以触达 curated action catalog 之外的 provider API，因此 proxy 访问必须单独 allowlist；请求 endpoint 只能是以 `/` 开头的相对路径，绝对 URL 会被拒绝。这个边界比“把 `call_url` 暴露给 Agent”更安全，但仍不等同于固定业务 action。[O1][O3]

Action catalog 的 definition 是源数据，executor 按需加载；action 还声明 `operationType`（read/write/destructive）、requiredScopes 和 providerPermissions。配置文档支持 lazy schema cache，适合大 catalog，但不应让 Agent 通过 metadata 修改 executor 或 credential 配置。[O4]

### 对 Veilway 的启示

- 如果 Veilway 未来接入很多 provider，OpenConnector 的五个 meta-tool 模式比“每个 action 一个 MCP tool”更能控制上下文成本。
- `search_actions` 只能返回候选和安全摘要；`get_action_guide` 作为二阶段 schema 发现；`execute_action` 必须再次按当前 policy、resource binding 和 connection 授权。
- provider proxy 应作为独立高风险能力，默认关闭；即便 endpoint 只能相对路径，也要有 service/host/path/method allowlist 和结果脱敏。

## 5. Composio

### session meta tools、toolkit/tool filters 与 direct preset

Composio 将 session 定义为一个用户的一次 Agent runtime context，绑定 user、toolkit、auth、connected accounts 和 execution state。默认 session 只给 Agent 一小组 meta tools，而不是把数百个 app tool schema 放入上下文；Agent 用 `COMPOSIO_SEARCH_TOOLS` 搜索，再用 `COMPOSIO_GET_TOOL_SCHEMAS`/`COMPOSIO_MULTI_EXECUTE_TOOL` 完成调用。[C1][C2]

Session 默认可发现全部 toolkit，但可通过 `toolkits` enable/disable、按 toolkit 的 `tools.enable/disable`、tags（如 `readOnlyHint`、`destructiveHint`）过滤。`direct-tools` preset 则关闭 meta tools，并只把明确列出的工具放入 session；官方 MCP 文档将其描述为“一个 URL 只暴露所列工具”，并建议 preload 集合保持很小（通常少于 20 个）以免 context bloat。[C1][C3]

这给出一个有用的两档 UX：

- **Broad agent**：只看到搜索/认证/执行 meta tools，按需发现；
- **Narrow agent**：看到预加载的固定业务工具，不需要搜索。

### auth、approval 与 proxy

Connected account 默认按 user 私有，Composio 管理 OAuth redirect、token exchange、refresh；session 选择的 auth config、connected account 同时作用于 MCP endpoint 和 SDK tools。Direct execution 可在每次调用前由应用拦截；session 模式可配置 approval rules，但动态发现会让单调用拦截更困难。[C2][C4]

Composio 的 `proxyExecute` 可以在没有预定义 tool 时代理同一 toolkit domain 的 API，并在服务端注入凭据；官方文档明确禁止跨域请求、禁止客户端自己设置 Authorization，并提醒 proxy 会绕过 session state、tool schema 和 modifiers，Agent 场景应优先使用 session。它是“受限 proxy 作为 escape hatch”，不是默认业务 tool。[C4]

### 对 Veilway 的启示

- 为同一 capability 支持两种呈现：默认 meta/discovery profile 和固定 preload profile；不要强迫所有 Agent 在数百个原子工具中选择。
- `tags`/operationType 可作为只读、写入、破坏性操作的粗筛，但最终仍需服务端 policy 和人工审批。
- 连接身份应是 session/user 绑定的 opaque reference；Agent 可选连接别名，但永远不能看到 access token。

## 6. MCP 规范对三类 primitive 的约束

### Tools

MCP tools 是 model-controlled；server 必须声明 `tools` capability，`tools/list` 支持 cursor 分页，若工具集合变化可发送 `notifications/tools/list_changed`。Tool 定义有 name/description/inputSchema，可选 outputSchema/annotations；规范同时要求 server 校验输入、做访问控制、限流和输出清理，client 应对敏感操作做用户确认。[M1]

### Resources

Resources 是 application-driven 上下文：client 可列出、读取、订阅资源和 resource templates，资源 URI 应作为独立标识并可分页。它们适合 schema、文档、异步任务状态或大结果，不应被悄悄当成可执行 tool；每次 `resources/read` 仍需资源授权。[M2][M4]

### Prompts

Prompts 是可发现的模板，通过 `prompts/list`/`prompts/get` 提供参数化消息，也有 `listChanged` 能力。规范要求校验 prompt 参数和输出，防止注入或未经授权的资源访问。它们可以改善 Agent UX，但不能成为 policy 或 secret 的承载点。[M3]

## 7. 产品对比表

| 产品 | Agent 默认看到什么 | 缩小工具面的机制 | 动态 discovery/update | resources/prompts | 高风险边界 |
|---|---|---|---|---|---|
| Docker MCP Gateway | 当前 profile 合并后的 server tools | profile + per-server tool enable/disable | 运行中 server 的 tools/resources/prompts discovery；reload 做冲突检查 | 一等聚合并转发 | Bearer、Origin、URL/redirect、容器隔离、secret scope、schema limits |
| agentgateway | multiplex 后的 tools（默认 target 前缀） | target routing + MCP/CEL authz | 多 target discovery；无前缀模式需要额外 target lookup | resources/prompts/UI metadata 可代理 | JWT/OAuth、CEL、tool/resource/prompt policy |
| Google MCP Toolbox | `/mcp` 或指定 toolset 的原子工具 | toolset/group、prebuilt database/toolset | 配置文件动态 reload | tools.yaml 独立定义 prompt/resource/template | source/auth scopes/read-only；通用 `execute_sql` 需自行收窄 |
| OpenConnector | 5 个固定 discovery/action meta tools | runtime token action/connection allowlist | action catalog/search/guide 按需发现 | 当前 MCP 重点是 tools；HTTP/OpenAPI/agent guide 补充 metadata | action policy、connection grant、独立 proxy policy、相对路径 |
| Composio | 默认 session 的 meta tools；direct preset 可为固定工具 | toolkit/tool/tag filters、preload/direct-tools | `SEARCH_TOOLS` 按需发现；session 可更新 | hosted MCP 继承 session tool set | user/connected account、approval rules、proxy 同域边界 |

## 8. 对 Veilway 的推荐落地形态

结合上述一手实现，建议不要在“固定业务 tool”与“万能 execute”之间二选一，而是采用两层产品形态：

```text
Capability Pack / Session Profile
  ├─ 默认：5~10 个 discovery / guide / status meta tools
  └─ 可选：经过审核的 5~20 个 direct business tools

受控 Action Catalog
  ├─ action id + version + input/output schema
  ├─ required capabilities + connection/resource binding
  ├─ operation/risk/idempotency/approval metadata
  └─ connector + result projection（服务端私有）
```

第一阶段建议借鉴 OpenConnector/Composio 的 discovery-first UX：`search_actions`、`get_action_guide`、`execute_action` 三个核心 meta tool，加 `list_connections` 和异步 run resource；对高频、低风险动作再提供 direct tools。第二阶段借鉴 Docker/Toolbox 的 profile/toolset：把 tools、resources、prompts 作为可导出、可审计、可版本化的 capability pack。多 target 时采用 agentgateway 的稳定命名与 policy 输入，避免无前缀动态 target lookup。

必须保留的否定约束：

- 不把 `run_sql`、`run_redis`、`call_url`、`execute_shell` 放入默认 profile；
- 不让 discovery 返回未授权的连接、原始 credential、内部 URL 或完整 provider schema；
- 不把 proxy 当作普通 action；proxy 必须独立授权、默认关闭并施加 egress/path/method/response 限制；
- 不依赖 tools/list 的一次性过滤作为安全检查；`tools/call`、`resources/read`、`prompts/get` 都要在当前 policy 下重新授权；
- 不把 prompt 文本当作 policy，也不把上游返回的文本拼入 tool description 或系统指令。

## 一手来源索引（访问日期均为 2026-09-20）

### Docker MCP Gateway

- [D1 Docker MCP Gateway README](https://github.com/docker/mcp-gateway/blob/main/README.md)
- [D2 Profiles](https://github.com/docker/mcp-gateway/blob/main/docs/profiles.md)
- [D3 Gateway security model](https://github.com/docker/mcp-gateway/blob/main/docs/security.md)

### agentgateway

- [A1 agentgateway README](https://github.com/agentgateway/agentgateway/blob/main/README.md)
- [A2 MCP multiplex example](https://github.com/agentgateway/agentgateway/blob/main/examples/mcp-multiplex/README.md)
- [A3 MCP OpenAPI example](https://github.com/agentgateway/agentgateway/blob/main/examples/mcp-openapi/README.md)
- [A4 CEL architecture](https://github.com/agentgateway/agentgateway/blob/main/architecture/cel.md)
- [A5 MCP authentication example](https://github.com/agentgateway/agentgateway/blob/main/examples/mcp-authentication/README.md)
- [A6 MCP Apps example](https://github.com/agentgateway/agentgateway/blob/main/examples/mcp-apps/README.md)

### Google MCP Toolbox

- [G1 MCP Toolbox README](https://github.com/googleapis/mcp-toolbox/blob/main/README.md)
- [G2 Toolbox server/tool examples](https://github.com/googleapis/mcp-toolbox/blob/main/docs/TOOLBOX_README.md)
- [G3 Toolset implementation](https://github.com/googleapis/mcp-toolbox/blob/main/internal/tools/toolsets.go)
- [G4 Group implementation](https://github.com/googleapis/mcp-toolbox/blob/main/internal/group/group.go)
- [G5 Generic MCP auth implementation](https://github.com/googleapis/mcp-toolbox/blob/main/internal/auth/generic/generic.go)

### OpenConnector

- [O1 OpenConnector runtime API and MCP](https://github.com/oomol-lab/open-connector/blob/main/docs/runtime-api.md)
- [O2 OpenConnector MCP server source](https://github.com/oomol-lab/open-connector/blob/main/src/mcp.ts)
- [O3 OpenConnector credentials and action policy](https://github.com/oomol-lab/open-connector/blob/main/docs/credentials.md)
- [O4 OpenConnector catalog format](https://github.com/oomol-lab/open-connector/blob/main/docs/catalog-format.md)
- [O5 OpenConnector repository README](https://github.com/oomol-lab/open-connector/blob/main/README.md)

### Composio

- [C1 Configuring sessions](https://github.com/ComposioHQ/composio/blob/main/docs/content/docs/configuring-sessions.mdx)
- [C2 What is a session / meta tools](https://github.com/ComposioHQ/composio/blob/main/docs/content/docs/how-composio-works.mdx)
- [C3 Using sessions via MCP](https://github.com/ComposioHQ/composio/blob/main/docs/content/docs/sessions-via-mcp.mdx)
- [C4 Tools, proxy execute and connected accounts](https://github.com/ComposioHQ/composio/blob/main/docs/api-overviews/tools.mdx)
- [C5 Connected accounts](https://github.com/ComposioHQ/composio/blob/main/docs/api-overviews/connected-accounts.mdx)

### MCP 官方规范

- [M1 MCP server tools](https://modelcontextprotocol.io/specification/2025-06-18/server/tools.md)
- [M2 MCP server resources](https://modelcontextprotocol.io/specification/2025-06-18/server/resources.md)
- [M3 MCP server prompts](https://modelcontextprotocol.io/specification/2025-06-18/server/prompts.md)
- [M4 MCP pagination and lifecycle](https://modelcontextprotocol.io/specification/2025-06-18/server/utilities/pagination.md)
- [M5 MCP lifecycle/capability negotiation](https://modelcontextprotocol.io/specification/2025-06-18/basic/lifecycle.md)
