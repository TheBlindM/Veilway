# Agentgateway 定位调研与 Veilway 对比

调研日期：2026-10-14。外部事实以 Agentgateway 官方 1.6.x `latest` 文档、官方博客和开源仓库为依据；不是运行验证。文档的 `main` 分支与发布版本可能不同。Veilway 对比基于当前工作目录源码与已有验收记录，本次没有重新运行服务或测试。开发中的接入 V2 改造不作为已验收产品能力。

## 定位结论

**属于同一大赛道，在 MCP 工具治理和 HTTP/MCP secretless 访问上直接竞争，但当前产品重心不同。** Agentgateway 更偏统一 AI/API 通信与流量治理，Veilway 更偏开发者给 coding agent 授权使用具体开发/运维应用。后者是基于现有资源范围和产品方向作出的判断，不代表已经形成不可替代的护城河。依据见下文官方能力与本地源码对比。

用户于 2026-10-14 补充确认：**通用 LLM/MCP/A2A 是 Veilway 下一步计划；当前先把 SSH、MySQL、Redis 的接入和日常操作做好。** 因而本文的聚焦建议只适用于当前阶段，长期方向将与 agentgateway 进一步重合。见 [产品阶段与扩展计划](60-product-roadmap.md)。

## 外部项目定位

Agentgateway 是面向 agent-to-LLM、agent-to-tool、agent-to-agent 的统一连接、策略与可观测性网关；同时处理普通 HTTP/gRPC 流量。LLM 路由、MCP 聚合、A2A 和 Kubernetes Gateway API 都是明确产品范围，因此它的范围比仅处理基础设施访问的工具网关更广。[官方 README](https://github.com/agentgateway/agentgateway)、[1.6.x 介绍](https://agentgateway.dev/docs/standalone/latest/)

官方支持独立 binary/YAML 配置，以及 Kubernetes controller + Gateway API；不能把它描述成只能运行在 Kubernetes 上。README 声明 Apache-2.0、Linux Foundation 项目；本次不使用随时变化的 stars 数量推导竞争力。[官方 README](https://github.com/agentgateway/agentgateway)

## 已确认的开源能力

| 能力 | 官方证据与边界 |
| --- | --- |
| 多 MCP server 聚合 | Virtual MCP 把多个 target 暴露为统一 MCP endpoint，工具/提示词可加 target 前缀避免冲突；支持按条件选择 target。[Virtual MCP](https://agentgateway.dev/docs/standalone/latest/integrations/mcp/servers/virtual/) |
| MCP 工具级授权与发现过滤 | CEL `mcpAuthorization` 根据工具/资源/提示词以及 JWT claims 决定可见、可调用范围，也支持 target 区分。[MCP authorization](https://agentgateway.dev/docs/standalone/latest/documentation/configuration/security/mcp-authz/) |
| 参数级授权 | 精确边界：`mcpAuthorization` 规则里没有 `mcp.tool.arguments`，但路由层 `authorization` 可以读取参数并拒绝调用。不能据此说它没有参数授权。[同一官方政策说明](https://agentgateway.dev/docs/standalone/latest/documentation/configuration/security/mcp-authz/) |
| 上游凭据注入 | `backendAuth.key` 可以从配置或文件读 key，写入 header、query parameter 或 cookie；`credentials` 可放多个凭据。客户端无需拥有该上游 key。`passthrough` 则是另一种可选模式，并不代表所有模式都 secretless。[Static keys and passthrough](https://agentgateway.dev/docs/standalone/latest/documentation/configuration/security/backend-authn/key/) |
| OAuth token exchange | 内置 RFC 8693 与 RFC 7523 grant；把 caller token 换成 backend token，并由 gateway 附加到请求，agent 不获得兑换结果。支持 actor token 等配置。授权与入站 token 验证仍需适当路由政策/IdP 配置。[标准 token exchange](https://agentgateway.dev/docs/standalone/latest/documentation/configuration/security/backend-authn/token-exchange/standard/)、[Kubernetes token exchange 说明](https://agentgateway.dev/docs/kubernetes/latest/documentation/security/backend-authn/token-exchange/) |
| 跨授权域身份交换 | OSS `crossAppAccess` 支持 ID-JAG 两段交换。与第三方 SaaS 浏览器 consent + token vault 是不同机制，不能混称为全部企业专有。[Cross App Access](https://agentgateway.dev/docs/standalone/latest/documentation/configuration/security/backend-authn/token-exchange/cross-app-access/) |
| OpenAPI → MCP | 原生把 OpenAPI operation 转为 MCP tool，通常用 `operationId` 命名；调用时翻译为上游 REST 请求。并非只能代理已经存在的 MCP server。[OpenAPI](https://agentgateway.dev/docs/standalone/latest/integrations/mcp/servers/openapi/) |
| 安全、观测与流量策略 | README 明确 JWT/API key/OAuth、CEL RBAC、限流、TLS、OpenTelemetry。LLM gateway 还有预算、故障切换和 guardrails；不能用“它只转发、我们才做安全”作为差异。[官方 README](https://github.com/agentgateway/agentgateway) |

## Secretless 重合及 OSS / Enterprise 边界

“AI agent 不持有上游凭据，由网关在出站时注入”与 Agentgateway 有直接重合。官方 2026-07-27 博客把它称为 CB4A Proxy Gateway（Model A），并明确 OSS 已有 token exchange 可构成这条路径。所以 secretless 本身不能算 Veilway 独有。[Credential Injection Patterns](https://agentgateway.dev/blog/2026-07-27-credential-injection-ai-agent-egress-cb4a/)

同一文章把第三方 SaaS OAuth consent、按用户/资源保存 access/refresh token、STS token vault 和 eager auth/elicitation 流程放在 **Solo Enterprise for agentgateway** 的说明下。不能把完整商业凭据经纪服务全部归入 OSS；也不能把 OSS token exchange 全部说成付费能力。[同一官方文章](https://agentgateway.dev/blog/2026-07-27-credential-injection-ai-agent-egress-cb4a/)

2026-08-03 官方文章进一步在 **Solo.io Enterprise** 上描述 envelope encryption、AWS KMS 与独立 broker 授权 KMS grant。本文按“官方描述的企业能力”记录，未独立验证商业代码或部署；文章提到的 Vault/OpenBAO Part 3 属后续预告，不按已验证能力记录。[Securing the Vault](https://agentgateway.dev/blog/2026-08-03-protecting-token-vault-kms-credential-injection/)

## SSH / MySQL / Redis 的结论边界

本次在官方 1.6.x standalone 文档索引及公开仓库目录中，**未发现 gateway 本体直接执行 SSH 命令、原生 MySQL 读查询或 Redis GET 的一等应用执行器**。官方明确的工具接入路线为 MCP server、stdio MCP subprocess 与 OpenAPI 翻译。因此应写“未发现原生执行器；可以通过外部 MCP/API 接入”，不能写“无法访问数据库/SSH”或“永远不会支持”。[MCP Servers 接入](https://agentgateway.dev/docs/standalone/latest/integrations/mcp/servers/)、[官方源码目录](https://github.com/agentgateway/agentgateway/tree/main/crates/agentgateway/src/mcp/upstream)

核查记录：公开 Git tree API 返回 revision `e523afba89e667c20fedaf9d00ae2ab312d6f9fb`，`truncated=false`。按目录名检查 SSH/MySQL/Redis/MCP/OpenAPI/OAuth 后，MCP upstream 明确有 OpenAPI、stdio、SSE、Streamable HTTP 模块；Redis 出现在 semantic cache 示例。这是受限范围的静态检索，不是功能缺失的数学证明。[该 revision 的 upstream 源码](https://github.com/agentgateway/agentgateway/tree/e523afba89e667c20fedaf9d00ae2ab312d6f9fb/crates/agentgateway/src/mcp/upstream)、[Redis semantic cache 示例](https://github.com/agentgateway/agentgateway/blob/e523afba89e667c20fedaf9d00ae2ab312d6f9fb/examples/llm-semantic-routing/k8s/semantic-cache/redis.yaml)

## 对定位讨论的直接含义

以下是基于外部证据的判断，而非 Agentgateway 自称：如果 Veilway 继续只用“Agent gateway + MCP + secretless + 细粒度授权 + 审计”概括价值，用户会把两个项目放在同一比较表，且多数术语并不形成差异。更值得比较的是实际被保护的资源类型、应用动作执行在哪里、管理员如何给 coding agent 授权，以及是否需要额外部署持有资源凭据的 MCP server。

两者也可能组合：Agentgateway 聚合一个 Veilway MCP endpoint，Veilway 执行基础设施资源访问。但这个连接方式只是架构推论，本次没有验证互操作，更不能直接作为引入依赖的决策。

## Veilway 当前源码与产品方向

README 的定位是 **Secretless access gateway for AI agents**；已确认产品方向是开发者先创建应用、配置连接与权限，再让自己的 coding agent 使用，首批围绕 SSH、MySQL、Redis，团队治理按需展开。[README](../README.md)、[开发者优先设计](49-developer-first-access-design.md)

当前 `applications.list` 返回主体可访问的应用摘要，`applications.invoke` 用应用 ID、operation 与 input 发起调用；公开 operation 为 `ssh.exec`、`mysql.exec`、`redis.exec`，调用输入不能选择新的连接或凭据。[应用工具合同与执行器](../crates/veilway-mcp/src/applications.rs)

SSH 已有常规命令执行路径，由固定目标、远端账号、主机信任与执行时限约束；命令可能修改远端状态，不能把它称作固定动作白名单或只读 shell 沙箱。MySQL 仍按管理员定义的 action/read plan 和参数执行只读事务，Redis 仍是受命名空间限制的 GET；不能宣称通用 SQL、完整写入或任意 Redis 命令已完成。[应用执行器](../crates/veilway-mcp/src/applications.rs)、[MySQL 执行器](../crates/veilway-mysql/src/executor.rs)、[Redis 执行器](../crates/veilway-server/src/redis_protocol.rs)、[MySQL 权限目标](adr/0011-application-configured-mysql-access.md)

工作区已有 password/keypair/token/certificate 凭证实体、复用引用、轮换、引用删除检查以及管理员审计后 reveal；Agent 只有受授权的 `credentials.list/create`，不能读取已存秘密。Agent 自己生成并提交的新秘密在创建前仍可能已在其上下文中，“盲存”指不能取回已保存秘密，不意味着 Agent 从未知道自己生成的材料。[当前凭证验收与边界](56-workspace-credentials-verification.md)、[MCP 凭证工具](../crates/veilway-mcp/src/credentials.rs)

Core 协议执行器可通过特权 `resolve_secret` 使用明文，但它必须留在 Core，不能返回 MCP、插件 RPC 或审计。因此差异应描述为具体信任边界与资源执行闭环，不能声称网关内任何组件都看不到秘密。[Credential Broker 合同](../crates/veilway-credential/src/lib.rs)、[插件 broker](../crates/veilway-server/src/plugin_broker.rs)

旧设计文档 49/51 与 ADR-0010 中部分“SSH 尚未实现”的状态落后于当前源码，本次以源码判定实现存在；已有测试/验收不代表本次重新验证生产部署。文档 02 过去把 agentgateway 的 secretless 匹配度评为低到中，依据不足，已同步修正。[旧竞品调研及修订](02-open-source-competitors.md)

## 对比与定位建议

| 比较维度 | Agentgateway | Veilway |
| --- | --- | --- |
| 核心管理对象 | route、backend、MCP target、LLM provider 与策略 | workspace 内的应用、凭证与 Agent 资源访问授权 |
| 核心需求 | 统一连接、保护、观测 Agent 的模型/工具/其他 Agent 通信 | 让 coding agent 使用指定服务器、数据库和缓存，凭据由网关代用 |
| 已确认重合 | MCP 入口、身份/授权、凭据注入、限流、审计/观测 | 同类入口与治理能力，具体语义和实现不同 |
| 资源接入 | MCP server、OpenAPI，可外接资源执行服务 | 当前源码有 SSH 命令、MySQL read plan、Redis GET 的受信任执行路径 |
| 当前重点与后续方向 | LLM 路由、预算、guardrails、A2A、Kubernetes inference | 当前完善 SSH/MySQL/Redis 应用访问；后续计划扩展通用 LLM/MCP/A2A |

表中 Agentgateway 依据上文官方资料；Veilway 依据 README、开发者优先设计和当前源码。核心需求与管理对象的归纳是调研判断，不是双方已经验证的用户画像。

建议将 Veilway 的对外表述收敛为：**让 coding agent 安全使用你的服务器、数据库和应用，连接凭据留在网关。** 英文可用 **Secretless infrastructure access for coding agents**。这里的安全承诺须随具体操作和部署边界解释，尤其 SSH 不隔离远端账号原本能读取的全部数据。

优先用真实用户流程验证差异：创建 SSH/MySQL/Redis 应用、明确配置权限、完成 Agent 接入、执行实际任务、撤销访问、轮换上游凭证。原生资源执行、应用授权和接入体验是已有投入方向；是否更易用、是否满足用户需求尚需试用测量。MCP、secretless、RBAC、审计不宜各自当成独有卖点。

用户已确认后续扩展通用 LLM/MCP/A2A 网关，届时会与 Agentgateway 更正面竞争；Kubernetes 等额外范围尚未确认。当前先做好 coding agent 的 SSH/MySQL/Redis 接入和日常操作，再推进通用网关方向。基础设施访问是当前阶段重点，不能作为长期缩小产品范围的结论；本次不启动后续实现或引入 Agentgateway。
