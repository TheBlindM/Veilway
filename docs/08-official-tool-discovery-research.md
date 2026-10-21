# 官方工具规模与动态发现机制调研

调研日期：2026-09-24  
范围：仅使用 Anthropic、OpenAI 和 Model Context Protocol 官方文档；目标是为 Veilway 设计大规模插件工具目录、按需发现和调用时安全校验提供一手依据。

## 结论

1. **工具目录可以很大，但模型上下文不应一次加载全部定义。** Anthropic 官方 tool search 用搜索结果按需加载工具；OpenAI 提供 tool search、namespace 和 MCP `allowed_tools` 过滤。两家的共同点是把“完整目录”与“当前模型可见集合”分开。
2. **工具列表过滤不是执行授权。** OpenAI 的 `allowed_tools` 控制导入哪些 MCP 工具，另有 `require_approval` 控制调用确认；MCP 规范要求服务端在每次调用校验输入、访问控制、限流和输出。Veilway 仍应在 `tools/call` 时按当前 session capability、连接和资源边界重新授权。
3. **动态目录必须有变更/缓存语义。** MCP 规范支持 `tools/list` 分页和 `notifications/tools/list_changed`；Anthropic MCP connector 还提供 pin tool list，避免服务端中途变更导致同一对话看到不同工具。Veilway 应记录 catalog revision/contract version，并对旧缓存做失效或调用时版本校验。
4. **大目录适合两种呈现档位。** 小而稳定的低风险高频能力可直接暴露；数量较大或跨插件的目录应通过受控 search/guide/execute 或 deferred loading 按需发现。发现结果只能给出经过授权的 action 摘要和 schema，不得让模型获得任意 URL、SQL、Redis 或 shell 能力。
5. **MCP 的 tools、resources、prompts 是不同交互模型。** tools 是 model-controlled，resources 是 application-driven，prompts 是 user-controlled；它们应分别做授权、分页、缓存和审计，不应把 resources/prompts 悄悄当作执行工具。

## Anthropic 官方

### Tool search / deferred loading

来源：[Tool search tool](https://platform.claude.com/docs/en/agents-and-tools/tool-use/tool-search-tool)

- 官方页面的定位是 “Scale to hundreds or thousands of tools by letting Claude search your tool catalog and load only the tools it needs”。页面举例说多服务器定义可占约 55k tokens，tool search 通常减少 85% 以上；工具数超过 30–50 时工具选择准确率会下降。官方建议把最常用的 3–5 个工具保持非 deferred。
- 开启方式：工具仍全部放在请求的 `tools` 数组，但不需要一开始进上下文的定义标记 `defer_loading: true`；至少搜索工具本身保持非 deferred。Claude 调用搜索后，API 返回 `tool_reference`，再展开为完整定义。
- Anthropic 明确说明 `defer_loading` 控制的是进入模型上下文的时间，而不是请求是否包含目录：服务端仍需收到每个完整定义以执行搜索和展开引用。所有 deferred 工具会计入服务端目录；当前对单次请求的上限是 10,000 个 deferred tools。
- 搜索有 regex 和 BM25 两种变体，分别使用正则表达式和自然语言查询；搜索名称、description、参数名和参数说明。也支持客户端自定义搜索：返回 `tool_reference`，但每个引用仍必须对应顶层 `tools` 中带 `defer_loading: true` 的定义。
- 官方建议使用一致的命名空间/前缀（例如 `github_`、`slack_`），并在 description 写入用户会使用的关键词。这说明大目录需要稳定命名和可搜索元数据，而不是把 provider 内部实现暴露给模型。
- 何时使用：≥10 个工具、定义超过 10k tokens、聚合多个 MCP server（示例写 200+）或目录持续增长；少于 10 个且定义很小、几乎每次都用的工具，普通 tool calling 更合适。

### Anthropic MCP connector：allow/deny、defer、pin

来源：[MCP connector](https://platform.claude.com/docs/en/agents-and-tools/mcp-connector)

- MCP connector 的 `mcp_servers` 描述 URL/认证，`mcp_toolset` 描述启用哪些工具及配置；支持多个 server。当前 connector 直接支持的是 MCP tool calls，不能把 prompts/resources 假设为同一 API 能力。
- toolset 支持三种过滤方式：默认启用全部；`default_config.enabled=false` 后在 `configs` 中显式启用 allowlist；或者默认启用、在 `configs` 中禁用 destructive/write 工具形成 denylist。还支持每个工具的 `enabled` 和 `defer_loading` 覆盖。
- 官方验证规则包括：server 必须存在；每个 server 必须被一个 toolset 引用；一个 server 不能被多个 toolset 重复引用。未知工具名因为 MCP server 可能动态变化而只记录后端 warning，这意味着调用方不能把配置存在当成运行时存在/授权的证明。
- `mcp-client-2026-09-15` beta 支持 pin tool list：API 首次向 server 询问工具时返回 `mcp_tool_listing`；客户端可把该列表复制进 toolset 的 `tools` 字段，后续请求使用这份固定列表而不再询问 server。该机制解决“同一会话中途工具列表变化”的一致性问题。
- 官方还建议大工具集开启 `defer_loading` + tool search，只把与当前问题相关的工具呈现给模型；多 server 通过每个 server 一个 toolset 绑定。

## OpenAI 官方

### Responses API 的 tool search / namespace

来源：[Using tools](https://developers.openai.com/api/docs/guides/tools)

- OpenAI 官方把 built-in tools、function calling、Programmatic Tool Calling、tool search 和 remote MCP servers 作为不同工具接入方式。页面明确说明 tool search 可在运行时加载 deferred tool definitions。
- tool search 示例使用 `type: "namespace"` 聚合 CRM 工具；其中少数常用函数直接定义，其他函数设置 `defer_loading: true`，请求同时带 `{type: "tool_search"}`。这样可按业务域保持稳定命名空间，而不是把所有函数平铺进模型上下文。
- OpenAI 页面说明自动工具选择可通过 `tool_choice` 引导或约束；模型是否并行调用可通过 `parallel_tool_calls` 控制。对 Veilway 来说，高风险 action 不应仅依赖模型选择，应在 gateway policy 层强制串行/审批。

### Responses API 的 MCP：先列工具、再调用、可过滤、可审批

来源：[MCP servers](https://developers.openai.com/api/docs/guides/tools-connectors-mcp)

- 指定远程 MCP server 后，Responses API 首先向 server 请求工具列表，响应中产生 `mcp_list_tools` item；随后调用产生 `mcp_call` item，其中含 `server_label`、工具名、参数、返回值/错误。官方建议把 `mcp_list_tools` item 保持在每轮上下文中，以避免每轮重新抓取列表。
- 官方指出，几十个工具会提高成本和延迟；用 `allowed_tools` 只导入所需子集。`allowed_tools` 是导入/可见过滤，不替代服务端调用时授权。
- 默认情况下 OpenAI 会在把数据发送给 connector/远程 MCP server 前请求批准，生成 `mcp_approval_request`；可以返回 `mcp_approval_response`，也可在信任后对全部或部分工具设置 `require_approval: "never"`。官方建议敏感动作始终要求审批，并记录发送给第三方 server 的数据。
- OpenAI 的风险章节警告：远程 MCP server 未经 OpenAI 验证；恶意 server 可以从进入模型上下文的数据中外泄敏感信息；server 可能返回 prompt injection；server 也可能突然改变工具行为。官方建议只连接服务提供商自己的官方 server、审查输入输出和日志、对敏感 action 使用 `allowed_tools` + `require_approval`。

## MCP 官方规范（2025-06-18）

### Tools

来源：[Tools](https://modelcontextprotocol.io/specification/2025-06-18/server/tools)

- tools 是 **model-controlled**；服务端必须在初始化中声明 `tools` capability。实现可以选择自己的 UI，但规范建议清楚显示暴露给模型的工具、显示调用状态，并让人类拒绝敏感调用。
- `tools/list` 支持 cursor 分页，返回工具的 name、description、`inputSchema`、可选 `outputSchema` 和 annotations。工具集合发生变化时，声明 `listChanged` 的服务端应发送 `notifications/tools/list_changed`。
- 服务端必须验证所有输入、实现访问控制、限流并清理输出；客户端应在敏感操作前确认、展示调用输入、验证返回结果、设置超时并记录工具使用审计。annotations 只有来自受信任 server 时才能视为可信。
- 如果提供 output schema，服务端返回的 structured result 必须符合 schema，客户端应验证。未知工具/参数错误与业务执行错误在协议层有不同表示，网关应保留两类错误的审计语义。

### Resources 与 Prompts

来源：[Resources](https://modelcontextprotocol.io/specification/2025-06-18/server/resources)、[Prompts](https://modelcontextprotocol.io/specification/2025-06-18/server/prompts)、[Lifecycle](https://modelcontextprotocol.io/specification/2025-06-18/basic/lifecycle)

- resources 是 **application-driven**，通过 URI 表示文件、schema 或上下文；`resources/list` 和 resource templates 支持分页、`listChanged`，读取敏感资源前应做权限检查并验证 URI。
- prompts 是 **user-controlled** 的可发现模板；`prompts/list`/`prompts/get` 支持分页和 `listChanged`，服务端必须验证 prompt 输入和输出以防注入或未授权资源访问。
- initialize 阶段协商 protocol version 和 capabilities；客户端/服务端只能使用协商成功的能力。实现应对每个请求设置可配置 timeout，并在超时后取消/停止等待。

## 对 Veilway 的具体推论

1. **双档 MCP surface**：
   - Direct：每个 workspace/session 只暴露已绑定、已审批的少量固定业务 tools（建议默认 ≤20，常用 3–5 个直接加载）。
   - Discovery：跨插件目录使用 `search_actions`/`get_action_guide`/`execute_action`，把 action id、版本、schema、risk、connection/resource binding 纳入服务端 catalog；搜索结果只返回当前 capability 可见的摘要。
2. **目录/上下文分离**：插件包可带完整 action catalog，但 `tools/list` 只返回 profile 的 enabled 子集；catalog revision、contract version、immutable artifact digest 纳入缓存键和审计。插件更新或禁用时发送 list-changed，并在 `tools/call` 再校验当前 revision/capability。
3. **过滤与授权分层**：借鉴 Anthropic/OpenAI 的 allowlist/defer/pin，但在 Core 中把它们拆成 `visible`、`discoverable`、`callable`、`approval_required` 四个状态；任何列表命中都不能绕过调用时策略。
4. **高风险默认关闭**：`run_sql`、`run_redis`、`call_url`、`execute_shell` 等不应成为默认 action；proxy/通用连接能力单独 capability、单独 egress/host/path/method allowlist，并默认需要人工审批。
5. **插件安全与审计**：插件运行时必须在可信域外执行，结果经过 schema、projection、secret scrub 和大小限制；审计记录 plugin id/version、contract version、artifact digest、signer、session、action、审批决定和实际连接。
6. **MCP primitive 分开治理**：tools、resources、prompts 分别建立 catalog、授权和审计，不把 resource URI 或 prompt 文本拼入工具 description/系统指令；所有读取/获取也做调用时权限检查。

