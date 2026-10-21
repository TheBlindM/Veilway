# 应用插件生态与 MCP 工具治理调研

调研日期：2026-09-24。本文补充 [同类产品 MCP 工具治理调研](06-mcp-competitor-research.md)，聚焦两个问题：

1. 应用连接数量达到数千以后，集成实现、凭据、schema 和运行时如何按需加载，而不是跟随 Core 一起打包；
2. Agent 如何在工具数量很大时获得可用且受控的能力，而不是一次看到所有工具。

本文优先使用产品官方文档和官方仓库。每个小节把“事实”和“针对 Veilway 的推论”分开；推论不是产品事实，也不是对竞品实现的断言。

Anthropic、OpenAI 与 MCP 规范本身的 tool search、deferred loading、allowlist、approval、分页和 `listChanged` 机制另见 [官方工具规模与动态发现机制调研](08-official-tool-discovery-research.md)。

## 结论先行

调研到的产品大致形成三层结构，而不是“把所有应用 SDK 编译进一个服务”：

```text
应用/动作目录（可检索、可版本化）
        ↓ 按 app / toolset / workflow / profile 选择
MCP server 或 capability pack（只启动/暴露需要的工具）
        ↓ 独立认证、凭据、限流、审计和运行时
上游应用连接（OAuth/API key/用户身份）
```

几个稳定共识：

- **连接器目录可以很大，但每个 Agent 会话的可见面应小。** Zapier 使用 agentic 动态发现或 managed 固定工具集；Pipedream 以 app 为 MCP server 边界；Workato 以 MCP server、tool group 和 registry 组织企业目录；n8n 以实例/项目/工作流显式暴露能力。
- **发现不等于执行授权。** `search/list` 返回摘要或候选，真正调用时仍要按当前 session、用户、workspace、连接和资源重新授权。
- **插件不仅是一个二进制。** 一个可运营的应用插件至少包含 manifest、action/tool contract、schema、凭据声明、egress 约束、版本/升级信息、运行时和审计 provenance；应用连接与 Agent 侧的 onboarding/plugin 分发也可以独立。
- **“万能 execute”只能作为受控内部 seam。** OpenConnector、Composio（见 [06-mcp-competitor-research.md](06-mcp-competitor-research.md)）和 Zapier 的动态模式都把 action ID、连接和 schema 作为服务端目录约束；它们没有把任意 URL、任意 SQL 或任意命令直接交给模型。
- **按域拆 MCP server/pack 比无止境增加工具更稳。** Workato 官方建议每个 server 先做 3–5 个核心工具、通常保持 5–8 个，超过 15 个考虑拆分；这与 Veilway 的 Capability Pack/Direct + Discovery 设计一致。

## 1. Zapier MCP：动态发现与固定模式并存

### 事实

- Zapier MCP 的官方主页称其连接 9,000+ 应用、40,000+ actions；一个 MCP client 连接一个 endpoint，工具通过 Zapier 的应用连接执行，OAuth、凭据、限流和审计由 Zapier 处理。[Zapier MCP 主页](https://docs.zapier.com/mcp/home)
- Zapier 将服务器分成两种模式：
  - **Agentic mode（默认）**：Agent 只看到一组静态 meta-tools，通过 `discover_zapier_actions`、`enable_zapier_action`、`execute_zapier_read_action`/`execute_zapier_write_action` 等在对话中搜索、启用和执行动作；官方列出 16 个跨六类的静态 meta-tools。
  - **Managed mode**：管理员预先配置，每个动作作为专用 tool 暴露，Agent 不能自行启用新动作；适合固定、可预测、紧权限的工具面。
  [Zapier 如何工作](https://docs.zapier.com/mcp/overview/how-tools-work)
- Zapier 会根据用户已经连接的应用自动 provision 动作；没有连接时服务器可为空，Agent 先搜索动作，再提示用户完成连接。[Zapier Quickstart](https://docs.zapier.com/mcp/get-started/quickstart)
- Tool bundle 只分享工具列表，不分享连接、账户或数据；接收者得到自己的 server 并自行连接应用。[Zapier Tool bundles](https://docs.zapier.com/mcp/get-started/tool-bundles)
- Zapier 的官方 `zapier-mcp` 仓库把客户端侧 plugin distribution（onboarding、skills、安装入口）与托管 MCP server 分开；服务 URL 可以独立配置。仓库还说明工具由 Zapier 控制，不能把第三方工具直接导入，以减少 tool poisoning 风险。[Zapier MCP Plugin Distribution](https://github.com/zapier/zapier-mcp)
- 账户/工作区权限、应用和 action 限制、连接权限及历史审计会作用于 MCP；Zapier 文档明确记录 tool call history，并说明限制不能只针对 MCP 单独配置。[Zapier MCP security](https://docs.zapier.com/mcp/manage/security)

### 针对 Veilway 的推论

- Veilway 可以复制两档产品形态：默认给 Agent 暴露少量 `search/guide/execute` discovery tools；管理员还可以为固定场景发布 managed Direct pack，并禁止 session 自行扩大动作集合。
- 连接“工具列表”与“凭据”应拆开：pack/manifest 可被分享或导入，但 workspace 的 credential binding 必须单独审批，不能跟随工具包复制。
- 如果提供 Core 侧 onboarding skill，它只是 UX 层，不应授予绕过 policy 的权限；所有 `enable` 和 `execute` 仍走服务端 catalog、capability 和 call-time authorization。

## 2. Pipedream Connect/MCP：以应用为边界的托管组件目录

### 事实

- Pipedream MCP 官方文档称其覆盖 3,000+ 应用、10,000+ 预构建 tools；每个 app 有独立的 MCP server，工具来自 Pipedream 的 actions registry。[Pipedream MCP servers](https://pipedream.com/docs/connect/mcp)
- 开发者请求 MCP 时必须带 `project`、`environment`、`external_user_id` 和 `app_slug`（也可选 `account_id`、registry 等）；这使“哪一个应用、哪个租户用户、哪个环境”成为连接边界，而不是一个含全部应用的无界端点。[Pipedream Develop with MCP](https://pipedream.com/docs/connect/mcp/developers)
- Pipedream 的 Connect 为终端用户托管 OAuth 和凭据存储；官方承诺凭据静态加密、不会暴露给模型或客户端，用户可以撤销连接。[Pipedream MCP servers](https://pipedream.com/docs/connect/mcp)
- App Discovery API 允许按名称搜索应用；Components API 再按 app 列出 action/trigger，返回 action 的 `name`、`version` 和稳定 `key`。文档也支持把自定义 tools 发布到 workspace。[Pipedream App Discovery](https://pipedream.com/docs/connect/app-discovery)；[Pipedream Pre-built Tools](https://pipedream.com/docs/connect/components)
- Pipedream app metadata 可以声明 `proxy_enabled`、`allowed_domains` 和 `base_proxy_target_url`；文档示例中 app 的 proxy 目标域是显式配置的，而不是任意 URL。[Pipedream Pre-built Tools](https://pipedream.com/docs/connect/components)

### 针对 Veilway 的推论

- 应用插件的最小身份应包含 `app_id/slug`、环境、外部用户/租户绑定和 action version；MCP session 不应把所有应用 action 合并成一个不可审计的平面。
- 插件 manifest 可以借鉴 `allowed_domains` 这种可审计 egress 声明，但必须由 Core 校验和执行；插件不能通过输入参数自选任意 URL。
- action registry 的 `key + version + schema` 是适合 Veilway 的 contract identity；升级时保留旧 contract 的 provenance，避免同名 action 静默替换。

## 3. n8n：工作流/项目级显式暴露，另有按需 skills

### 事实

- n8n 的 instance-level MCP 先由实例管理员启用，再逐个启用工作流；也支持按 project/folder 批量管理。`search_workflows` 可以列出当前用户有权查看的工作流预览，但完整读取、执行或修改需要对该工作流显式开启 MCP。[n8n 连接 MCP server](https://docs.n8n.io/connect/connect-to-n8n-mcp-server.md)
- n8n 明确区分 instance-level MCP 和单个工作流内的 MCP Server Trigger：前者集中管理并暴露多个工作流，后者只暴露一个工作流的工具。[n8n 连接 MCP server](https://docs.n8n.io/connect/connect-to-n8n-mcp-server.md)
- instance-level MCP 并不按 client 分别配置：连接到同一实例的 client 看到同一批已启用工作流；这是 n8n 文档明确列出的限制。用户层面仍受其 n8n 权限约束。[n8n 连接 MCP server](https://docs.n8n.io/connect/connect-to-n8n-mcp-server.md)
- 工具 API 分为 workflow management、workflow builder、agent management、data table 等域。`execute_workflow` 异步返回 `executionId`，再通过 execution 工具查询状态；`get_workflow_details` 会剥离敏感 credential 数据，仅保留 credential 的 id/name 引用。[n8n MCP server tools reference](https://docs.n8n.io/connect/connect-to-n8n-mcp-server/mcp-server-tools-reference.md)
- n8n 维护独立的 `n8n-io/skills` 仓库，文档描述其包含按能力拆分的 skills、参考资料和自动路由机制，在 Agent 需要时加载，而不是将全部规则放入每次提示。[n8n Skills 说明](https://docs.n8n.io/connect/connect-to-n8n-mcp-server.md#n8n-skills-for-coding-agents)；[n8n-io/skills](https://github.com/n8n-io/skills)

### 针对 Veilway 的推论

- “安装/启用”要分两层：插件可以已安装但未启用；action 可以已发布但未绑定到 workspace/pack。n8n 的工作流显式暴露是这个生命周期的可理解参照。
- 预览搜索与执行权限要分开；`search_actions`/`search_workflows` 的返回应是最小摘要，不能因为出现在搜索结果就获得读完整对象或执行权限。
- 长任务应采用 `run_id`/resource 状态模型，不把轮询和大型结果一次塞回 tool response；插件 RPC、MCP action 和审计都要记录同一个 invocation/run ID。
- n8n 的“同一实例所有 client 共享暴露集合”是一个需要避免的默认值：Veilway 应按 session、agent、workspace 或 capability profile 过滤，而不是只在全局实例上开关。

## 4. Workato：企业级 Registry、Gateway、Runtime 和工具组

### 事实

- Workato 把 MCP 拆成 **Registry、Gateway、Runtime**：Registry 是组织内 MCP server 的目录，可搜索、添加和复用，并显示名称、描述、工具和 ownership；registry 是 environment-specific。[MCP Registry](https://docs.workato.com/en/mcp/mcp-registry.md)
- MCP Gateway 是所有 MCP 流量的中心 enforcement point，负责认证、授权、限流、审计和治理；其授权层次包括 server-level end-user groups、tool-level subgroup 以及 per-user backend 的 Verified User Access。[MCP Gateway](https://docs.workato.com/en/mcp/mcp-gateway.md)
- Workato prebuilt MCP server 不是不可变的 API wrapper：安装可能需要先安装 custom connector，随后选择用户连接或服务连接；管理员可以添加、修改、删除、启动/停止 tools，并配置业务逻辑、校验和 approval flow。[Workato prebuilt MCP servers](https://docs.workato.com/en/mcp/prebuilt-mcps.md)；[Manage MCP server tools](https://docs.workato.com/en/mcp/manage-tools.md)
- 只有已 `start` 的 tools 才能被模型访问；修改 tool name 会使 client 重新发现，旧 consent/preferences 被丢弃。[Manage MCP server tools](https://docs.workato.com/en/mcp/manage-tools.md)
- Workato 的设计指南建议先有 3–5 个核心 tools，通常每个 server 维持 5–8 个；超过 15 个考虑按域拆分。它还建议只返回工作流所需字段，明确分页、配额和语义错误。[MCP server design](https://docs.workato.com/en/mcp/mcp-server-design.md)；[MCP server tool design](https://docs.workato.com/en/mcp/mcp-server-tool-design.md)
- MCP server 日志包含调用用户、来源、tool、输入/输出、耗时和成功/失败；Gateway 还把调用身份传递到下游 recipe execution trace。[MCP Gateway](https://docs.workato.com/en/mcp/mcp-gateway.md)；[MCP server access and configuration](https://docs.workato.com/en/mcp/mcp-server-access-and-configuration.md)

### 针对 Veilway 的推论

- Veilway 的插件管理器应分出 `catalog → installed → verified → enabled → workspace bound → capability granted`，并把 Registry 元数据、artifact digest 和运行 provenance 放入审计。Workato 的 Registry/Gateway/Runtime 分层说明，目录、策略 enforcement 和执行运行时不应混成一个模块。
- 每个插件 pack 应有明确的 domain/权限边界；高频低风险 action 可以做 Direct，其他 action 留在 Discovery。不要用一个包含 HR、部署、CRM、数据库的超大 MCP server 代替插件分域。
- `tool started/stopped` 与 manifest revision 需要触发 catalog revision 和客户端重新发现；修改名字/参数/权限应视为新 contract 或显式 migration，而不是就地覆盖。

## 5. 综合比较

| 产品 | 应用/能力目录边界 | Agent 默认工具面 | 按需加载/发布方式 | 凭据与审计特点 | 对 Veilway 最有价值的模式 |
|---|---|---|---|---|---|
| Zapier MCP | 每个 client 一个 server，server 连接多个 app | Agentic：固定 meta-tools；Managed：固定 action tools | discover → enable → execute；tool bundle 只复制工具列表 | Zapier 管凭据、workspace/app restrictions、history | Direct/Discovery 双模式与 credential 独立绑定 |
| Pipedream Connect/MCP | 每个 app 独立 MCP server，带 app slug + external user | app-specific actions | app discovery → component/action registry → versioned key | OAuth/credential 托管，app 可声明 allowed domains | app-scoped plugin manifest、action key/version、egress allowlist |
| n8n | instance/project/folder/workflow | 集中 workflow/build/agent/data-table tools | admin enable + per-workflow expose；skills 按需加载 | workflow details 去除 credential 值；异步 execution ID | installed/exposed 分离、长任务 resource、按 session 过滤 |
| Workato | environment registry → gateway → runtime/server | 每个 server/tool group 的已启动 tools | registry publish + tool start/stop + custom connector | server/tool RBAC、verified user、Gateway audit/trace | Registry/Gateway/Runtime 分层，5–8 tools/server |
| Composio/OpenConnector | toolkit/connection/action catalog | meta-tools 或小型 direct preset | search → schema/guide → execute | session/toolkit filters、connection policy、audit | 见 [06-mcp-competitor-research.md](06-mcp-competitor-research.md) |

## 6. Veilway 插件化任务计划的增量要求

这些是基于本调研得出的设计要求，不是上述产品的直接承诺：

### P-A：插件包与目录

1. **Manifest**：`plugin_id`、版本、API compatibility、action/resource/prompt contracts、依赖、credential refs、egress allowlist、资源上限、风险/幂等/审批元数据。
2. **Immutable artifact**：签名、SHA-256 digest、SBOM、publisher identity；Core 只接受 digest pin 的包，不能接受 manifest 里的任意 executable/path。
3. **Catalog/Registry**：支持按 app/domain/operation/risk 搜索；保存 manifest revision；同一 ID/version 不允许静默换 artifact。
4. **生命周期**：`installed → verified → enabled → workspace bound → capability granted`；停用/解绑立即影响 Agent catalog 和 call-time authorization。

### P-B：工具面

1. 默认使用 **Direct + Discovery**：Direct 只放少量高频稳定业务 action；Discovery 暴露 `search_actions`、`get_action_guide`、`execute_action` 等固定认知工具。
2. `search` 只返回授权范围内的摘要；`guide` 返回当前 contract schema、前置条件、risk/approval 信息；`execute` 输入只能是 catalog action ID、受限 connection ref 和 schema-validated input。
3. 高风险 proxy（任意 URL、任意 SQL、任意 Redis command、shell）不进入默认 profile；如果未来支持，必须是独立 capability、独立 egress policy 和独立审计类型。
4. 每个 pack 默认控制在 5–8 个 Direct tools；更大目录按 domain/tenant/project 拆 pack 或切换 Discovery。工具 list 过滤只是 UX，不能替代调用时重授权。

### P-C：运行时与凭据

1. Core 不链接应用 SDK；插件在独立 PluginHost 中运行，按 artifact/version 启动并设 CPU/memory/pid/timeout/egress 限制。
2. PluginHost 通过 Credential Broker 获取一次性或短租约凭据，插件只能执行已授权 outbound operation，不能读取 Core DB 或返回 secret bytes。
3. connector/account 绑定以 opaque reference 进入 action execution；MCP/Agent 永远看不到 API key、refresh token、Authorization header。
4. 输出经过 Core schema projection、secret/PII scrub、大小限制和统一错误映射；插件和 Core 的 audit 事件共享 invocation/run ID，并保留 plugin id/version/artifact digest/signer。

### P-D：产品与运维

1. 管理后台要把“安装包”“启用插件”“绑定 workspace”“授权 capability”“连接账户”做成独立状态，支持 quarantine、撤销、drain、side-by-side upgrade 和 rollback。
2. catalog revision 变化时发出 MCP `list_changed`（或让 client 在下一次 list 时刷新），但任何 `call`、`resources/read`、`prompts/get` 都按最新 policy 重验。
3. 记录插件 provenance、contract version、connector ref、decision、latency、result status、egress target 和审计保留策略；不记录密钥和完整请求正文。
4. 插件 SDK 提供 conformance test：manifest/schema lint、超时/崩溃、secret leak、越权、版本兼容、结果 projection、审计字段和输出大小上限。

## 7. 本调研没有证明的事项

- 这些产品大多是托管平台或工作流平台；它们的“插件/connector”不等于 Veilway 的本地 Rust PluginHost。Veilway 仍需自行验证 OCI 拉取、签名信任根、sandbox、资源隔离和升级回滚。
- 产品文档说明“可按需发现/启用”，不代表每个产品都在 `tools/call` 时重新执行完整 capability policy；Veilway 不能把文档中的 UI 过滤直接当作安全证明。
- 工具数量阈值（例如 5–8）是 Workato 的设计建议，不是 MCP 协议硬限制；Veilway 应通过真实 Agent eval 和 context/token 指标校准阈值。

## 来源索引

- [Zapier MCP 主页](https://docs.zapier.com/mcp/home)
- [Zapier 如何工作：agentic/managed、meta-tools 和 auto-provision](https://docs.zapier.com/mcp/overview/how-tools-work)
- [Zapier Quickstart](https://docs.zapier.com/mcp/get-started/quickstart)
- [Zapier Tool bundles](https://docs.zapier.com/mcp/get-started/tool-bundles)
- [Zapier MCP security](https://docs.zapier.com/mcp/manage/security)
- [Zapier MCP Plugin Distribution（官方仓库）](https://github.com/zapier/zapier-mcp)
- [Pipedream MCP servers](https://pipedream.com/docs/connect/mcp)
- [Pipedream Develop with MCP](https://pipedream.com/docs/connect/mcp/developers)
- [Pipedream App Discovery](https://pipedream.com/docs/connect/app-discovery)
- [Pipedream Pre-built Tools/Components](https://pipedream.com/docs/connect/components)
- [n8n 连接 MCP server](https://docs.n8n.io/connect/connect-to-n8n-mcp-server.md)
- [n8n MCP server tools reference](https://docs.n8n.io/connect/connect-to-n8n-mcp-server/mcp-server-tools-reference.md)
- [n8n-io/skills（官方仓库）](https://github.com/n8n-io/skills)
- [Workato MCP](https://docs.workato.com/en/mcp.md)
- [Workato MCP Registry](https://docs.workato.com/en/mcp/mcp-registry.md)
- [Workato MCP Gateway](https://docs.workato.com/en/mcp/mcp-gateway.md)
- [Workato MCP Runtime](https://docs.workato.com/en/mcp/mcp-runtime.md)
- [Workato prebuilt MCP servers](https://docs.workato.com/en/mcp/prebuilt-mcps.md)
- [Workato manage tools](https://docs.workato.com/en/mcp/manage-tools.md)
- [Workato MCP server design](https://docs.workato.com/en/mcp/mcp-server-design.md)
- [Workato MCP server tool design](https://docs.workato.com/en/mcp/mcp-server-tool-design.md)
- [Workato MCP server access/configuration](https://docs.workato.com/en/mcp/mcp-server-access-and-configuration.md)
- [Veilway 已有 MCP 竞品调研](06-mcp-competitor-research.md)
