# ADR-0004：Client key 轮换与派生会话撤销

> **状态：Superseded by [ADR-0021](0021-account-bound-agent-access.md), [ADR-0029](0029-open-source-v0-1-native-gateway-boundary.md)** — 静态工作区 `client key` 签发、轮换与 `/client-keys*` 接口已被账号绑定的浏览器设备配对（[ADR-0017](0017-browser-device-enrollment.md)、[ADR-0021](0021-account-bound-agent-access.md)）替代，并随 [ADR-0029](0029-open-source-v0-1-native-gateway-boundary.md) 正式退役。下文仅作第一阶段历史记录保留。

日期：2026-10-09。原始状态：Accepted。对应 P2-04、P7-05；不替代生产 OIDC。

## 决定

Client key 是 workspace 范围内用于签发 Agent Session 的凭据，可选绑定一个同 workspace Agent。
公开列表只返回 ID、label、agent binding、创建/使用/撤销时间；不会返回 key hash 或明文。
创建与轮换返回的明文仅显示一次，存储只保留 hash。

轮换会创建一个新 ID 的 key，保留旧 key 的 workspace、label 和 Agent binding；
在一个数据库事务中撤销旧 key 及其签发的活动 Agent Session。旧 ID 不重定向到新 ID。
重复撤销旧 ID 不影响新 key；对同一旧 ID 的并发轮换只能有一次成功。
操作者丢失轮换响应时可以从列表找到新 ID，重新轮换，不能取回原明文。

签发 session、轮换和撤销都先获得来源 key 的数据库写锁，并在事务内重新验证 key 状态和作用域。
这保证撤销事务提交后，即使同时发生签发，旧 key 签发的 session 也不能通过后续鉴权。
`last_used_at` 与签发一同提交。撤销不会追溯取消已开始执行的业务操作；在途取消是独立待办。

Session 持久记录新增 `client_key_id` 外键及索引。升级前无法追溯来源的活动 session 在迁移时撤销，
Agent 必须重新交换 key；expired/revoked 历史保持原样。现有内部受信任 session 创建接口保留，
HTTP 交换只使用带来源 key 的接口。

## 部署与代价

此身份迁移要求 **停止旧 gateway → 备份 → migrate → 启动新 gateway**。
不要让旧二进制在迁移后继续处理请求；它不了解来源字段和新撤销事务，不能安全滚动共存。
迁移仅执行一次；重复 migrate 不会撤销迁移后创建的合法 session。

管理员 bootstrap token 仍是当前控制面鉴权方式。此决定不交付 OIDC、Groups、quota、
会话 audience/proof/replay 保护或完整在途连接撤销；这些继续在完成账本中开放。
