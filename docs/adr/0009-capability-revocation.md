# ADR-0009：Capability幂等撤销与目标审计

> **状态：Partially Superseded by [ADR-0029](0029-open-source-v0-1-native-gateway-boundary.md)** — `Capability` 撤销接口（`/capabilities/{id}/revoke` 与 `/capabilities/{id}/events`）已随 [ADR-0029](0029-open-source-v0-1-native-gateway-boundary.md) 退役；本文定义的通用管理变更审计上下文（`AdminMutationContext` 与 `admin_auth_events`）继续保留。PostgreSQL 控制面存储相关段落已由 [ADR-0023](0023-sqlite-storage-and-proxy-boundary.md) 替代。

日期：2026-10-09。原始状态：Accepted。承接 P2-05。

## 问题

现有授权创建即生效，管理员无法撤销单个grant，只能等待到期。
执行入口每次重新读取授权，但授权模型尚无撤销状态。
已有管理认证审计记录actor、route和request ID，无法单凭模板路由确定被撤销的grant。

## 决策

- 增加 `Capability.revoked_at: Option<OffsetDateTime>` 作为唯一撤销状态；
  `None`表示尚未撤销，但不保证授权未过期或满足当前请求。任意有效的撤销时间均排除该grant。
  API以RFC3339字符串或显式null返回；新建授权不接受调用方提供的撤销时间。
- 提供管理员 `POST /api/v1/workspaces/{slug}/capabilities/{id}/revoke`，成功与重复撤销均返回204。
  不存在及跨workspace目标均返回未找到，不暴露目标真实归属。操作单向，不提供恢复接口。
- 撤销不删除或重建grant，不改ID、created_at、expiry、约束或已有usage。
  重复操作保留第一次撤销时间；其他独立grant仍可能允许同一动作。
- 事务按workspace → capability锁序串行化。取得目标锁后以数据库时间观测水位、
  写入首次撤销时间和目标审计，再原子提交。失败关闭，不回退到本机时间。
  无需访问usage；未来需要访问时继续遵循workspace → capability → usage。
- 共享策略求值、核心及插件发现均排除已撤销grant。提交后通知本实例catalog；
  执行准入必须直接复核数据库状态，不依赖SSE及时传播或客户端重新发现。

## 管理身份与审计

guard在认证、CSRF和 `management.authorized` 成功后注入可信 `AdminMutationContext`：
issuer、subject、可选session ID、服务器生成的request ID、method和匹配的route template。
context不实现请求反序列化，不包含token或token hash。bootstrap沿用固定的管理员标识。
已有 `management.authorized/completed` 事件及完成审计失败后的响应语义保留。

`admin_auth_events` 新增可选workspace_id和capability_id；通用管理事件保留null。
首次撤销写 `capability.revoked`，重复操作写 `capability.revoke_noop`，两者都有明确的双目标ID。
撤销和该事件通过同一数据库连接、同一事务提交；事件写入失败不能留下已生效却无目标事件的撤销。
字段校验复用，时间校验区分来源：既有认证事件保持主机时间规则，撤销事件采用事务内取得的数据库时间。
不能在撤销事务里调用自行取得连接池连接的审计append，也不能用主机时间上限拒绝可信数据库时间。

提供按workspace及capability限定、limit为1–200的公开仓库查询，以及管理员
`GET /api/v1/workspaces/{slug}/capabilities/{id}/events`。
查询默认50条；未知和跨workspace目标均返回200及空数组，与该目标没有事件的结果一致。
只返回安全元数据；不保存请求正文、原始URL、凭据或密钥材料。全局管理审计的既有过滤语义保留。
未来版本发布可扩展前后revision标识，本切片不先实现它们。

## UI与并发边界

管理列表保留撤销历史，显示服务器返回的时间。确认操作明确展示grant ID和工具模式；
文案说明其他grant仍可能授权，已准入请求仍可能完成。
204后重新获取capability列表，不在浏览器生成撤销时间。
若状态刷新失败，明确显示撤销已成功而刷新失败；pending、workspace切换和迟到响应继续隔离。

撤销与准入按取得workspace锁的顺序决定先后。撤销提交后才开始的新准入不得使用该grant；
已经提交的准入可以继续执行，副作用可能晚于撤销响应。本切片不提供同步取消、退款或补偿。
提交结果不确定时允许幂等重试确认事实，不把错误响应解释为保证未提交。

## 升级与验收

SQLite0018 / PostgreSQL0008新增nullable字段和目标审计索引，保留历史授权、审计和usage。
旧网关不理解撤销状态，升级须停止旧实例后迁移，仅启动新版本；不支持新旧版本混跑。
损坏的撤销时间读取失败关闭，不能静默恢复为未撤销。

首条HTTP合同使用唯一、额度2的proxy grant：先成功调用一次，撤销并重复撤销，
同一旧session换fresh DPoP proof后应403，上游总调用数仍为1，列表保留撤销时间与原ID。
随后逐条覆盖MCP缓存动作、并发锁等待、审计和提交故障、回拨、跨workspace、旧库升级与真实浏览器闭环，
不以本设计决策代替验收结果。
