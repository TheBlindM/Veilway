# MCP 官方规范与 SDK：tools/list、动态列表和工具注解

调研日期：2026-09-24  
范围：MCP 2025-06-18 规范，以及官方 TypeScript、Rust、Python SDK 的实现/文档。本文只记录一手来源；SDK 版本和提交号写在来源索引中。

## 结论

MCP 的 `tools/list` 是“当前 server 可提供的工具目录”，不是授权凭证，也不是永久稳定的接口快照。规范允许目录分页，并提供 `listChanged` 能力与 `notifications/tools/list_changed` 通知；通知本身不携带增量，客户端收到后应重新调用 `tools/list`。官方 SDK 也把运行时注册、启用、禁用、删除工具建模成目录变更。

对 Veilway 的直接含义：插件启用/禁用、workspace 绑定变化或 session capability 变化时，可以让目录失效并发出通知；但 `tools/call` 仍必须在调用时重新解析当前 catalog、插件状态和 capability。列表通知只能改善缓存新鲜度，不能代替授权。

## 规范事实

### 1. 工具是 model-controlled，但人类确认仍是安全基线

MCP 工具被定义为 **model-controlled**：模型可以根据上下文发现并调用工具；同时规范明确建议始终保留能拒绝调用的人类，并让 UI 清楚显示暴露的工具、调用状态和敏感操作确认。[M1]

因此 Veilway 的 Agent-facing 工具应保持业务语义和最小范围；插件内部可以有更复杂的 connector，但不能把任意 URL、SQL、命令行作为工具参数暴露给模型。写入、删除、部署等动作仍需在 Core 的 approval/policy seam 中处理。

### 2. 能力协商和动态列表

支持工具的 server **必须**在初始化响应中声明 `tools` capability。`tools.listChanged` 表示 server 是否会在可用工具列表变化时发通知；声明了该能力的 server 在列表变化时 **应该**发送：

```json
{
  "jsonrpc": "2.0",
  "method": "notifications/tools/list_changed"
}
```

通知没有工具增量或版本字段；规范消息流是：client 调 `tools/list` → server 返回目录 → server 发 `tools/list_changed` → client 再调 `tools/list` 获取新目录。[M1] 初始化阶段还规定双方只能使用已经协商成功的能力。[M5]

对 Veilway 来说，`listChanged=true` 应当表示“目录会变化且 Core 负责发通知”，不能被解释成“调用者自动获得新工具”。插件加载、卸载、启用、禁用、绑定、解绑、合同版本切换均应使受影响 session 的目录失效；未受影响的 session 不必收到通知。

### 3. `tools/list` 的形状和分页

`tools/list` 接收可选 `cursor`，返回一页 `tools` 和可选 `nextCursor`。工具定义至少包含唯一的 `name`、描述和 `inputSchema`，可选 `title`、`outputSchema`、`annotations`；声明 `outputSchema` 后，server **必须**返回符合该 schema 的结构化结果，client **应该**验证。[M1]

MCP 分页使用 opaque cursor，不是数字页码：server 决定页大小；server 应提供稳定 cursor 并妥善处理无效 cursor；client **不得**解析、修改或跨 session 持久化 cursor。[M4]

Veilway 建议将 cursor 编码为不可猜测的短期 token，至少绑定 `session_id`、capability/profile 指纹、catalog revision、查询/排序参数和过期时间。插件或授权变更递增 catalog revision，使旧 cursor 失效并返回 `-32602 Invalid params`；不要让模型或前端依赖 cursor 内部格式。

### 4. 注解是提示，不是安全属性

规范把 `annotations` 定义为描述工具行为的可选属性，并明确要求 client：除非来自可信 server，否则必须把工具注解视为不可信。[M1]

官方 SDK 的 `ToolAnnotations` 字段包括：

| 字段 | 语义/默认值 |
| --- | --- |
| `title` | 面向人的显示名 |
| `readOnlyHint` | `true` 表示不修改环境；默认 `false` |
| `destructiveHint` | 可能做破坏性更新；默认 `true`，仅在非只读时有意义 |
| `idempotentHint` | 相同参数重复调用没有额外效果；默认 `false` |
| `openWorldHint` | 是否与开放世界外部实体交互；默认 `true` |

这些字段都是 hints，不保证忠实描述行为；客户端不能基于不可信 server 的注解做工具使用决策。[M1][T2][R1]

Veilway 可以把内部 action manifest 的风险、幂等性和开放世界属性映射到这些字段以改善 Agent UX，但授权、审批、租户范围、配额和字段脱敏必须来自 Core 的可信 manifest/policy，而不能读取 Agent 传入的 annotations，也不能把 annotation 当作审批结果。

### 5. 错误和结果验证

规范区分两类失败：未知工具、无效参数等使用 JSON-RPC protocol error；工具执行中的 API/业务失败可以在结果中返回 `isError: true`。[M1] Veilway 可以将“已禁用/已解绑/不存在的 tool”映射为稳定的 protocol error，同时把 connector 的可重试失败映射为安全的业务错误码；不要透传上游 URL、header、token 或堆栈。

## 官方 SDK 的实现证据

### TypeScript SDK v1.29.0

官方 server 文档的 `registerTool` 示例把 `title`、`description`、`inputSchema` 和 `outputSchema` 作为注册配置。文档明确说明运行时 `registerTool()`、`remove()`、`enable()`、`disable()`、`update()` 会自动通知已连接 client，也可以调用 `sendToolListChanged()` 手动触发。[T1]

官方 client 在初始化之后才根据 server 声明的 `tools.listChanged` 安装 handler；收到通知后重新执行 `listTools()`，而不是接受一个通知内的增量目录。若 server 没声明能力，handler 会被跳过。[T2]

### Rust SDK (`rmcp-v1.8.0`)

RMCP 的 `Tool` 结构包含 `name`、`title`、`description`、`input_schema`、可选 `output_schema`、`annotations`、`execution` 和 `_meta`；`ToolAnnotations` 的字段和“hints、不可信”的说明与规范一致。[R1]

`ServerCapabilities::builder().enable_tools().enable_tool_list_changed()` 用于声明工具目录会发变化。[R2] 官方集成测试把两个动态路由加入 `ToolRouter`，在运行时 `disable_route("tool_a")` / `enable_route("tool_a")`，每次都会触发 client 的 `on_tool_list_changed`；client 随后再次 `list_tools()`，可见工具数由 2 变为 1 再恢复到 2。[R3]

这个测试是 Veilway 插件生命周期的直接参考：插件 action 的暴露状态可以是动态的，但目录通知应由 Core/Router 统一发出，调用时仍由当前 Router/Policy 重新判定。

### Python SDK v2.2.0

官方文档展示了运行时 `mcp.add_tool(...)` 后调用 `ctx.session.send_tool_list_changed()`；接收通知的 client 再调 `tools/list`，就能看到新工具。文档还特别指出，未处理 `notifications/tools/list_changed` 的 host 会保留旧目录，重启只是粗暴的兜底方式。[P1]

Python 低级 `Server` API 的 `on_list_tools` 和 `on_call_tool` 是两个独立 handler；`list_tools` 返回的 JSON Schema 只是广告，低级 API 不会自动对 `params.arguments` 应用 schema，调用 handler 必须自己验证。[P2] 这支持 Veilway 将“目录/contract 校验”和“调用时 schema + policy + projection”拆成两个独立 seam。

## 对 Veilway 的落地约束

1. **目录视图按 session 生成。** `tools/list` 只返回当前 session 已绑定 capability profile、已启用插件和通过 security admission 的 contracts；catalog 可以很大，但 Agent 看到的 Direct surface 应保持窄。Discovery surface 也只暴露固定的 `search_actions`、`get_action_guide`、`execute_action`，不能让 `execute_action` 接受任意 URL/SQL/命令。
2. **动态变更统一失效。** 插件安装不会自动让 Agent 看到工具；只有 verified artifact、enabled 状态、workspace/session binding 和 policy 都满足时，才将 action 加入该 session 的目录。启用/禁用/解绑/合同升级应递增 catalog revision，并向受影响 session 发送 `notifications/tools/list_changed`。
3. **call-time re-authorization。** 即使 tool 曾在 `tools/list` 出现，`tools/call` 也必须重新查当前 contract、plugin lifecycle、artifact digest、workspace binding、subject scope、approval 和 quota；旧缓存 contract 不能绕过 disabled/quarantined/unbound 检查。
4. **cursor 只作分页游标。** cursor 绑定 session/profile/revision/查询并短期有效；不能当作 action ID、权限令牌或可持久化资源。revision 改变后让 cursor 失效，客户端重新从第一页读取。
5. **注解只改善 UX。** `readOnlyHint`、`destructiveHint`、`idempotentHint`、`openWorldHint` 可由可信 manifest 生成，但 Core policy 不依赖它们授权。高风险工具在 UI/Agent host 层显示确认提示，Core 仍强制 approval。
6. **schema 和结果双重验证。** `inputSchema` 在入口校验，执行前再校验 action manifest 和资源绑定；内部结果经 projection/secret scrub/size limit 后再按 `outputSchema` 校验。结构化输出可同时附安全文本摘要，不回传 connector 原始响应。
7. **缓存要按授权上下文隔离。** 若未来给 `tools/list` 加本地缓存，key 至少包括 server、协议版本、session/capability profile、catalog revision 和 principal partition；按用户过滤的目录绝不能标成共享公共缓存。

## 参考来源（官方）

- [M1 — MCP Server Tools（2025-06-18）](https://modelcontextprotocol.io/specification/2025-06-18/server/tools.md)：tools capability、`tools/list`、`tools/call`、`list_changed`、Tool schema/annotations、错误与安全建议。
- [M4 — MCP Pagination（2025-06-18）](https://modelcontextprotocol.io/specification/2025-06-18/server/utilities/pagination.md)：opaque cursor、分页操作、cursor 生命周期和错误。
- [M5 — MCP Lifecycle（2025-06-18）](https://modelcontextprotocol.io/specification/2025-06-18/basic/lifecycle.md)：初始化、能力协商和只使用已协商能力。
- [T1 — TypeScript SDK v1.29.0 server docs](https://github.com/modelcontextprotocol/typescript-sdk/blob/v1.29.0/docs/server.md#tool-change-notifications)：`registerTool` 与运行时工具变更通知。
- [T2 — TypeScript SDK v1.29.0 client source](https://github.com/modelcontextprotocol/typescript-sdk/blob/e12cbd7078db388152f6e839abdbe09ba01f3f32/src/client/index.ts#L180-L295)：按 server `listChanged` 能力安装 handler，并重新 `listTools()`。
- [T3 — TypeScript SDK v1.29.0 protocol types](https://github.com/modelcontextprotocol/typescript-sdk/blob/e12cbd7078db388152f6e839abdbe09ba01f3f32/src/spec.types.ts#L1178-L1237)：ToolListChangedNotification 和 ToolAnnotations。
- [R1 — Rust SDK rmcp-v1.8.0 Tool model](https://github.com/modelcontextprotocol/rust-sdk/blob/rmcp-v1.8.0/crates/rmcp/src/model/tool.rs#L12-L150)：Rust `Tool` 与 `ToolAnnotations`。
- [R2 — Rust SDK rmcp-v1.8.0 capabilities](https://github.com/modelcontextprotocol/rust-sdk/blob/rmcp-v1.8.0/crates/rmcp/src/model/capabilities.rs#L290-L300)：`enable_tool_list_changed()`。
- [R3 — Rust SDK rmcp-v1.8.0 dynamic route test](https://github.com/modelcontextprotocol/rust-sdk/blob/rmcp-v1.8.0/crates/rmcp/tests/test_tool_disable_notification.rs#L77-L169)：disable/enable route、通知和重新 `list_tools()`。
- [P1 — Python SDK v2.2.0 dynamic tool docs](https://github.com/modelcontextprotocol/python-sdk/blob/v2.2.0/docs/handlers/context.md#tell-the-client-the-list-changed)：运行时 `add_tool`、通知、重取目录和 host stale 行为。
- [P2 — Python SDK v2.2.0 low-level server](https://github.com/modelcontextprotocol/python-sdk/blob/v2.2.0/docs/advanced/low-level-server.md)：`on_list_tools` / `on_call_tool` 分离，以及低级 API 不自动应用 schema 的边界。

