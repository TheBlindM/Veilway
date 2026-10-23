# 数据库直通访问契约

日期：2026-10-20。状态：**已实现；执行器已通过 Docker 真实实例验收（见 [验收](66-live-database-passthrough-verification.md)），HTTP/MCP 全链路待补**。
范围：MySQL、Redis 应用直通执行如何授权、限制、执行和审计。SSH 语义不变。

## 1. 决策

- **Veilway 是中转**：Agent 提交 SQL 或 Redis 命令，网关用应用绑定的凭据转发，记录日志，不判断语句该不该读写。
- **不做读写权限拦截**：没有 `access: read | read_write`，没有只读事务，没有语句/命令 allowlist，没有 DDL 拦截。
- 一个应用一个操作：`ssh.exec`、`mysql.exec`、`redis.exec`。应用授权只回答“这个主体能不能用这个应用”，不回答“能读还是能写”。
- 真正的权限边界是上游账号/ACL：应用配置里的数据库账号或 Redis 用户能做什么，Agent 就能做什么。网关不会用账号之外的规则去扩大或缩小它。
- 网关只保留传输层限制：大小、单条语句、超时、结果上限、凭据回显拦截。

## 2. 操作

| 类型 | 操作 | 输入 |
| --- | --- | --- |
| SSH | `ssh.exec` | `{ "command": string }` |
| MySQL | `mysql.exec` | `{ "sql": string }` |
| Redis | `redis.exec` | `{ "args": string[] }` |

输出统一包含 `application_id`、`config_version`：

- MySQL：`{ "rows": [], "row_count": n, "affected_rows": n }`
- Redis：`{ "command": "GET", "result": <string|number|null|array> }`

## 3. 传输边界（非权限）

| 项 | 限制 |
| --- | --- |
| MySQL SQL | 单条语句（去掉尾部分号后不得再有 `;`）、≤64 KiB、无 NUL |
| MySQL 结果 | ≤1000 行、≤256 KiB、≤64 列、单元格 ≤16 KiB；超出即失败 |
| MySQL 连接 | 自动提交；网关不开启只读或显式事务 |
| Redis 参数 | 1–8 个，每个非空且 ≤16 KiB，命令名仅字母数字和 `_-.` |
| Redis 回复 | 字符串 ≤16 KiB、数组 ≤1000 项、嵌套 ≤8 层 |
| 超时 | 30 秒；超时不重试，写结果未知 |
| 凭据回显 | 结果中出现完整凭据或密码即拒绝 |
| 上游错误 | 只返回稳定错误码，不回传原始错误文本 |

Redis 直通不重写 key：`key_prefix` 只用于插件固定动作 `redis.get`，不作用于 `redis.exec`。

## 4. 审计

记录应用、操作、SQL 或命令参数（截断到 8 KiB）、耗时、行数/影响行数、成功或失败。SQL/命令文本可能包含业务数据；保留期限沿用现有执行日志策略，不记录数据库密码或 Redis ACL 密码。

## 5. 授权

- 应用 `enabled=false` 时不返回任何操作。
- 成员/设备按操作授权；Owner 显式授予，调用时按当前成员角色、设备、应用策略、Capability 与配额取交集。
- Viewer 不能获得 `ssh.exec`（可执行任意命令）；`mysql.exec`/`redis.exec` 由 Owner 显式授予后可用——网关不再按读写区分。

## 6. 实现与验证

| 能力 | 位置 |
| --- | --- |
| MySQL/Redis 应用创建/列出/删除 API 与控制台入口 | [`applications.rs`](../crates/veilway-transport/src/applications.rs)、[`ApplicationsPage.vue`](../web/src/features/applications/ApplicationsPage.vue) |
| `mysql.exec` 直通 | [`executor.rs`](../crates/veilway-mysql/src/executor.rs) |
| `redis.exec` 直通 | [`redis_protocol.rs`](../crates/veilway-server/src/redis_protocol.rs) |
| MCP 操作与审计 | [`veilway-mcp/applications.rs`](../crates/veilway-mcp/src/applications.rs) |
| 操作授权 | [`workspace_authority.rs`](../crates/veilway-persistence/src/workspace_authority.rs) |

测试：MySQL 协议 fixture 的读/写直通用例、Redis AUTH/SELECT/命令转发用例、MCP 分派用例、持久化应用目录用例；另有 Docker 真实 MySQL 8.4.11 / Redis 7.0.15 的执行器验收，见 [验收](66-live-database-passthrough-verification.md)。

## 7. 已知限制

- 执行器已有真实实例验收；HTTP/MCP 全链路、TLS/代理/跳板矩阵仍未验收。
- 控制台已支持 MySQL/Redis 应用创建、列出、启停和删除；连接检测与编辑尚未实现。
- SQL 文本进入审计正文，保留期与脱敏策略沿用现有执行日志。
- 网关不解析 SQL；多语句在驱动层被拆开之前就被拒绝，但存储过程等单条多语句语义仍由上游决定。
- Redis 未实现 `redis.get` 之外固定动作的新增；插件路径保持原有固定 action。

## 8. 待定

1. 真实实例验收与隔离测试库。
2. 应用删除 API 与关联策略/授权清理。
3. 审计正文的保留期与脱敏是否单独配置。
4. 是否需要按命令名做可观测统计（不影响放行）。
