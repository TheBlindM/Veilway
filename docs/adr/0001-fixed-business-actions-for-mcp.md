# Use fixed business actions as the MCP surface

> **状态：Superseded by [ADR-0022](0022-native-connection-sessions.md), [ADR-0023](0023-sqlite-storage-and-proxy-boundary.md), [ADR-0029](0029-open-source-v0-1-native-gateway-boundary.md)** — 命令式业务 MCP 动作与 Discovery 元工具均已退役；网关数据面已统一为受控原生协议连接（MySQL、PostgreSQL、Redis、HTTP、SSH），MCP 仅承担应用目录发现与本地回环隧道生命周期管理。下文仅作第一阶段历史记录保留。

2026-10-09 修订：[ADR-0010](0010-authorized-ssh-command-execution.md) 将 SSH 的目标设计调整为在已授权主机上执行常规命令；[ADR-0011](0011-application-configured-mysql-access.md) 将 MySQL 的目标设计调整为按创建应用时配置的资源和操作权限执行 SQL。这两项能力尚未实现；它们分别替代下文对 SSH 通用命令和 MySQL 通用 SQL 的禁止。其他入口继续适用本决策，直到各自范围另行确认。下文保留原始决策背景。

原始状态：accepted。Veilway MCP 对 Agent 暴露固定、版本化且有界的业务能力，而不是任意 SQL、Redis command、URL、header 或 shell-like generic tool；“固定”不代表每个 endpoint 一个 tool，相关的低风险操作可以通过有限 enum 聚合到一个 Tool Contract，并按 Capability Pack 控制每个 session 的可见集合。小目录使用 Direct tools；大目录可以使用受控 Discovery surface（search/guide/execute），但 action ID、schema、connection、resource 和 result projection 都必须由服务端 catalog/policy 约束。这样可以把资源范围、输出字段、风险、幂等、审批和审计绑定到业务 contract，并让上游 Connector 与 Credential Broker 保持在 gateway 信任域内；代价是新增业务能力需要注册和发布 manifest，而不是立即获得任意上游自由度。
