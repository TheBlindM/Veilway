# ADR-0016：不实现统一审批/幂等状态机

> **状态：Superseded by [ADR-0029](0029-open-source-v0-1-native-gateway-boundary.md)** — 命令式 `Capability.approval_required` 与业务动作 MCP 表面已随 [ADR-0029](0029-open-source-v0-1-native-gateway-boundary.md) 退役；原生协议连接同样不设网关侧逐命令人工审批或请求级幂等状态机。下文仅作第一阶段历史记录保留。

日期：2026-10-19。原始状态：Accepted（用户范围决策，非技术验收）。取代 [原生连接运行说明](../84-native-connection-operations.md) 的早期“待实现”计划；设计参考保留在 [MCP 设计 §6.3](../05-mcp-design.md)。

用户确认 Agent 侧已有自己的操作确认流程，Veilway 不重复实现人工审批；幂等/去重同样不纳入当前产品范围。

## 决策

- P4-07、MCP-D-005/006、MCP-008、T-010c 整体不纳入当前范围：不新增 `approval_requests` / `idempotency_records` 表，不做审批页面、批准令牌、结果重放、并发去重或补偿状态机。
- 现有 `Capability.approval_required` 保留原行为：命中时在准入事务中返回 `APPROVAL_REQUIRED` 并拒绝，**不扩展为可批准的流程**。它只是静态拒绝门禁，不能对外表述为“已实现审批”。
- 不实现网关侧幂等键存储，也不根据工具名/参数哈希自动生成 key。重复调用是否安全由 Agent 客户端/框架与上游系统负责。
- `@veilway/agent` 继续明确不自动重试业务调用；第三方 Agent 若自行重试，需自行保证幂等或接受重复副作用风险。
- 上游 provider 自身支持幂等键时，可通过既有代理 header/参数规则显式传递，但 Veilway 不统一生成、不承诺去重。
- 审计仍记录每次 Invocation；本决策不降低既有鉴权、配额、撤销和审计要求。

## 后果

- Veilway 不承诺 at-most-once / exactly-once；超时后不把“未收到响应”解释为“未执行”。
- 高风险动作依赖 Capability 授权、`approval_required` 静态拒绝、上游账号权限与 Agent 侧策略，不再有统一的人工审批或补偿记录。
- 数据库直通路径现已允许任意 SQL/Redis 命令；网关仍不重试、不承诺去重，写操作的“结果未知”由规则和审计表达，调用方自行承担重复副作用风险。
- 减少数据库、并发锁、结果存储、保留期和错误去重带来的复杂度，也避免在 MCP 尚无标准幂等键时形成私有方言。

## 备选与依据

- 完整状态机与最小“禁止非幂等自动重试”切片均不做；当前 Agent 客户端不自动重试，即时收益低。
- MCP 目前只有 `idempotentHint` 注解，[SEP-3182](https://github.com/modelcontextprotocol/modelcontextprotocol/pull/3182) 的 `idempotencyKey` 提案已关闭，标准未落地。
- 主流 MCP/Agent 网关通常只做注解、重试策略和可观测性；请求级去重多为少数实现或依赖上游幂等键，例如 [DigitalOcean Action Gateway](https://docs.digitalocean.com/products/managed-agents/action-gateway/concepts/reliable-execution/)。
- Agent 框架更常在工作流层处理：Microsoft Agent Framework 对非幂等 MCP 调用直接报告结果未知（[PR #9243](https://github.com/microsoft/agent-framework/pull/9243)），LangGraph 建议在任务内使用幂等键或先查已有结果（[durable execution](https://docs.langchain.com/oss/python/langgraph/durable-execution)）。
