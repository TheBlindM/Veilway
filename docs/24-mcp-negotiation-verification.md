# MCP 协商与版本兼容验证

日期：2026-10-09。范围：P4-01 的 initialize、当前 tools surface 的版本表示与 HTTP 协商上下文。

## 规范依据

此次实现核对以下一手来源（2026-10-09 获取）：

- [2025-06-18 lifecycle](https://modelcontextprotocol.io/specification/2025-06-18/basic/lifecycle)：initialize 必须含 protocolVersion、capabilities、clientInfo；支持客户端版本时返回同版本，不支持时返回服务端支持的版本；随后发送 notifications/initialized。
- [2025-06-18 transports](https://modelcontextprotocol.io/specification/2025-06-18/basic/transports)：后续请求的 MCP-Protocol-Version；未知/无效版本头返回 400；无版本头且不能从上下文识别时按 2025-03-26；Mcp-Session-Id 的分配、复用及未知会话 404。
- [2025-06-18 schema](https://github.com/modelcontextprotocol/modelcontextprotocol/blob/2025-06-18/schema/2025-06-18/schema.ts) 与 [2025-03-26 schema](https://github.com/modelcontextprotocol/modelcontextprotocol/blob/2025-03-26/schema/2025-03-26/schema.ts)：ClientCapabilities、Implementation、Tool、CallToolResult 的字段形状。

## Gateway 行为

支持 2025-06-18 与 2025-03-26；其他 initialize 版本返回 2025-06-18。这不是接受未知 HTTP 版本头；HTTP 对不支持的显式版本返回 400。

initialize 必填字段、已知 capability 对象、roots.listChanged、experimental 子对象及 clientInfo 字段做类型验证，错误返回 JSON-RPC -32602，错误不回显输入。capabilities 允许规范所述的扩展字段，但不会据此启动未实现的功能。服务端只声明 tools.listChanged；客户端 capabilities 为空也可使用 tools/list、tools/call。服务器不调用 roots、sampling、elicitation，也不声明 resources、prompts、logging 或 tasks。

工具契约校验、授权与结果投影在两个版本间相同。2025-03-26 的 tools/list 不含 outputSchema 或顶层 title，标题保留在 annotations.title；调用结果不含 structuredContent，已脱敏的同一业务数据仍在 text JSON 中。2025-06-18 保留上述结构化字段。这是目前已实现 tools surface 的版本矩阵，不是整份 MCP 规范或所有客户端的兼容认证。

`McpGateway::handle` 供既有直接调用方使用当前版本表示；需要协商版本的 transport 使用 `handle_with_protocol`，传入该协议会话协商出的强类型版本，以及 transport 已验证绑定的可选协议会话 UUID。后者只限定 request ID 与取消的范围，不替换授权 Principal。

## HTTP 会话与兼容矩阵

成功 initialize 返回随机 UUIDv4 `Mcp-Session-Id` 与协商版本。协议会话绑定已有授权 SessionId，寿命不超过授权会话；POST 与 GET 仍分别经过 SessionAuth。会话表随 router 存活，不入业务数据库；实例重启后旧协议 ID 返回 404，客户端应重新 initialize。

| 输入/阶段 | 行为 |
| --- | --- |
| initialize 参数缺失或类型错误 | JSON-RPC -32602；不分配协议会话 |
| initialize 无 request ID、布尔/数组/对象/浮点 ID | HTTP 400、JSON-RPC -32600；不分配协议会话；ID 字符串上限与调用跟踪一致，为 256 bytes |
| 已协商、尚未 initialized | 允许 ping；业务请求及 GET 通知流返回 400 |
| notifications/initialized | 202 空响应；进入可调用状态；必须为 notification |
| 有协议 ID、省略版本 header | 使用该会话已协商版本 |
| 有协议 ID、版本 header 冲突 | POST/GET 均 400；不会更改会话版本 |
| 未知协议 ID、其他授权会话持有的 ID | POST/GET 均 404；错误不回显 ID |
| 带已有协议 ID 再 initialize | 400；不会覆盖原协商状态 |
| 重复版本/session header、无效/不支持的显式版本 | POST/GET 均 400 |
| 没有协议 ID | 保留既有 stateless 兼容路径；有版本 header 时按其处理，否则默认 2025-03-26 |

stateless 路径仍接受未 initialize 的单消息调用；它与有协议 ID 的 initialized 状态机明确分离。客户端一旦收到协议 ID，按规范应在后续请求带上它。此次没有强制让所有旧调用迁入有状态路径。

每个授权会话最多 32 个 MCP 会话，每个 router 最多 2048 个；满额返回 429，已有会话仍可使用；分配及查找时清理到期记录。当前没有 DELETE 主动终止接口（返回框架 405，为 MCP 允许的行为）；没有 HA 共享存储或 sticky-session 部署验证。吊销凭据后的新请求由既有 SessionAuth 拒绝，已有 SSE 的授权复检周期沿用原实现。

同一授权会话的不同 MCP 会话可以使用相同 JSON-RPC request ID。in-flight 与 cancellation key 包含 workspace、授权会话、可选 MCP 会话 UUID 和精确 request ID；stateless 路径保留独立的 None scope。每授权会话 128 个 in-flight 的上限仍按所有协议会话合计，不能靠创建新协议会话绕过。审计保留原授权 SessionId 与原 request ID。

## 已执行的红绿切片

1. `initialize_negotiates_supported_versions_and_rejects_malformed_params`：红灯复现请求 2025-03-26 仍返回 2025-06-18；修复后与原 initialize 测试共 2 项通过。覆盖已支持版本、未来/旧版回退以及缺字段/字段类型错误。
2. `http_protocol_header_is_validated_and_legacy_clients_get_text_results`：红灯复现未知 HTTP 版本头返回 200；修复后通过。覆盖 POST/GET 非法与未知版本，省略 header 与显式 2025-03-26 的文本回退、现代 outputSchema，以及结果不含原始内部字段。

3. `negotiated_sessions_bind_versions_and_authorization_and_require_initialized`：红灯复现 initialize 没有独立协议 ID；修复后通过。覆盖两个版本的会话状态、GET/POST 一致性、两种版本共用 bearer、跨授权隔离、未知 ID、reinitialize、冲突版本，以及省略 header 时沿用已协商版本。
4. `independent_mcp_sessions_can_use_the_same_request_id_and_cancel_only_their_own_call`：红灯复现第二个同 ID 调用在到达独立 SSH 目标前被拒绝。新增协议 scope 后，两个真实 loopback SSH 路由目标分别进入待执行状态；第三个协议会话、stateless 调用和另一个授权会话均不能取消它们；各自取消只结束对应请求。一个调用走 Direct、另一个走 Discovery；通过公开 audit API 确认两次取消仍记录原授权 session 和 request ID。
5. `malformed_initialize_and_duplicate_headers_never_create_a_protocol_session`：红灯复现布尔 request ID 仍返回 200 并建会话；修复后通过。还验证 malformed params、重复 headers 不占用初始化槽位，未知 optional client capabilities 不会变成服务端能力，32 会话上限返回 429 且不影响已有会话。

已完成的验证命令：

```sh
cargo test -p veilway-transport --test http_api --locked
cargo test -p veilway-server --test deploy_image_pull cancellation --locked
cargo test -p veilway-server --test tracer_bullet --test deploy_image_pull --locked
cargo clippy -p veilway-mcp -p veilway-transport --all-targets --locked -- -D warnings
```

- 完整 HTTP suite：22 passed / 0 failed，包括本次的 3 项协商矩阵与同一工作区并行完成的 client-key 生命周期用例。
- cancellation 专项：3 passed / 1 ignored；被忽略项需要显式原生 OpenSSH fixture。本次多 MCP 会话测试实际运行了现有 loopback SSH 协议 fixture，不表示原生 SSH daemon 或生产目标认证矩阵已完成。
- mcp/transport 全 targets 严格 Clippy：通过。
- server 完整回归：tracer_bullet 9 passed；deploy_image_pull 26 passed / 5 ignored。忽略项需要显式原生 SSHD/真实 Docker fixture，未在此次运行；其余已执行用例全部通过。仍有既有 russh 0.54.5 future-incompatibility warning。

上述完整 HTTP、tracer_bullet、deploy_image_pull 合计 57 passed / 5 ignored，未把较早的 cancellation 筛选重复计数。全 workspace 检查由主任务在所有 worker 冻结后统一执行；此文不把这些局部结果称作全 workspace 通过。

最终冻结源码的统一验证已完成：全 workspace 299 passed、23 ignored，包含上述默认执行的用例；
格式、全 targets strict Clippy 与 credential 无 HTTP feature 构建通过。未额外运行的 opt-in 用例仍为 ignored。

独立只读复核已核对协议会话绑定、分配前错误处理、GET/POST 共用校验、版本投影及 Direct/Discovery
取消 UUID 传递与清理，在本切片范围内未发现可复现的新增缺陷；未重复运行或扩大局部测试证据。

## 范围限制

此处不完成 OIDC、OAuth audience/scope、Origin/Host allowlist、DNS rebinding 防护、progress/status resource、审批/幂等、真实 agent eval、完整协议 conformance 或 HA 会话恢复。2025-03-26 规范的 JSON-RPC batch 尚未实现，adapter 当前只接受单消息。SSE 是现有 Streamable HTTP GET 通知流，不是旧式 HTTP+SSE endpoint-event transport；未新增 stdio adapter。认证、重连、任务进度等不因通过此次 tools 字段和版本矩阵而成为已完成能力。
