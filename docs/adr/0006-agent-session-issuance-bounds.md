# ADR-0006：Agent Session 的 audience、入口 scope 与签发上限

> 修订说明：本记录中早期本地 opaque session 令牌、`Client key` 签发上限、`bootstrap` 管理身份与 `/session-policy` 接口已分别由 [ADR-0007](0007-agent-jwt-dpop.md)（RS256 JWT + ES256 DPoP）、[ADR-0021](0021-account-bound-agent-access.md)（账号级设备登记）及 [ADR-0029](0029-open-source-v0-1-native-gateway-boundary.md)（开源 `v0.1.0` 边界收束）替代；固定 `VEILWAY_AGENT_AUDIENCE` 逐字匹配与 `mcp:access` 入口边界继续有效。PostgreSQL 控制面存储相关段落已过时，见 [ADR-0023](0023-sqlite-storage-and-proxy-boundary.md)。

日期：2026-10-09。状态：Partially superseded by ADR-0007, ADR-0021, ADR-0029。对应 P2-02、P2-04；
这是 D-002 所需权限边界的一部分，不替代其 JWT/OIDC 与发送方 proof/replay 要求。

## 决策

每个部署显式配置固定 audience，签发与消费逐字比较，不根据 Host、Forwarded 或请求
URL 推导身份接收方。生产 audience 使用 HTTPS URL；HTTP 只允许显式开发模式下的
字面 loopback audience 和监听地址。URL 校验不归一化原始标识。

Session scope 是封闭入口枚举 `mcp:access`、`proxy:access`。它决定会话可以进入哪个
表面，进入后仍执行 Capability、资源约束和审批检查；不把 MCP scope 解释为只读，
也不使用任意 tool glob 来证明权限集合包含关系。

Client key 持久化 audience、允许 scope 集合和最长会话 TTL。创建时由管理员显式
选择 scope/期限，服务器设置 audience。服务器期限默认 30 分钟，允许 1–60 分钟；
key 不得超过该配置。每次交换只允许非空子集与更短期限，超限请求拒绝，不静默 clamp。
省略 TTL 时取默认 30、key 上限与服务器上限的最小值。

签发先取得来源 key 的数据库写锁，再复检身份、ceiling 与请求；撤销、轮换与签发
使用同一锁。仓库在锁后生成生命周期时间，session、来源关系与 key 的 last_used
同事务提交。轮换完整继承锁定记录，不接受扩大权限的字段。

MCP POST、GET/SSE 与 proxy 都通过携带明确 `SessionRequirement` 的仓库 API 消费
会话；返回 `ValidatedSession`，其中的 `Principal` 保持原有插件 RPC 序列化结构。
损坏或缺少策略的数据、未知状态和非法时间失败关闭。SSE 周期/事件重新验权，
并在已知到期时间关闭空闲流。撤销不追溯取消已获准开始的业务操作。

## 兼容与迁移

没有 ceiling 的旧 key 不能被安全推断为任意部署的 audience 或全部 scope。
新增 SQLite 0015 / PostgreSQL 0005 保留历史与来源关系，撤销旧活跃 key 和旧活动
session；新 key 与新 session 在重复迁移后不受影响。升级必须先停旧 gateway，
不支持新旧二进制滚动共存；管理员重建 key，Agent 按新合同重新交换。

管理身份保持 bootstrap/OIDC 原有独立边界。`--migrate` 不依赖运行时身份配置，
不要求 audience，不访问 IdP。管理页面从受管理员保护的策略端点取得固定 audience
和上限，只展示非秘密元数据；明文 key 的一次性显示和迟到响应隔离保留。

## 验证与未决项

公开 HTTP 红绿、持久化仓库、服务端启动、fixture 与真实 Rust
Chromium 闭环均已在对应检查点完成分层验收。

当前授权载体仍是可重放的 opaque bearer。JWT/OIDC、OAuth resource discovery、
DPoP/mTLS、proof/replay、逐工具 scope、业务幂等及在途撤销均保持开放；
不能因正确 audience 与更短期限而声称 bearer 被盗后的重放已经解决。

后续：[ADR-0007](0007-agent-jwt-dpop.md) 保留本签发边界并将Agent HTTP升级到JWT/DPoP；
本文件的opaque验证是检查点27历史证据，当前身份实现及验收以新ADR和检查点28为准。
