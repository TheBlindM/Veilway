# Agent Session audience / scope 仓储验收

> PostgreSQL 控制面存储相关段落已过时，见 [ADR-0023](adr/0023-sqlite-storage-and-proxy-boundary.md)。当前只维护 SQLite；旧 PostgreSQL 迁移、测试和部署记录不是当前支持承诺或待办。上游 PostgreSQL 应用代理不受影响。

日期：2026-10-09。范围：领域合同、SQLite/PostgreSQL 持久化、公开仓储行为。
HTTP、SSE、server 配置和浏览器证据由各自验收记录补充；本文不据此宣称 JWT、
OIDC Agent Session、DPoP/mTLS、proof/replay 或逐工具 scope 已完成。

## 合同与边界

- `SessionScope` 是封闭枚举：`mcp:access` 与 `proxy:access`，scope 集合必须非空、
  不重复。入口 scope 仍不替代 Capability 的业务授权。
- 领域 audience 是 1–2048 个可见 ASCII 字节，逐字比较；领域不解析 URL。
  HTTPS、字面 loopback 和监听约束由 server 配置入口负责。
- `SessionIssuerPolicy` 用构造函数校验 audience、1–60 分钟 TTL 上限，字段私有。
  Key 的显式 ceiling 保存 audience、scope 集合和最大 TTL；新 key 不允许空 ceiling。
  管理入口对 key ceiling 不超过服务器配置的检查属于 HTTP 合同。
- 公开 `create_session_from_client_key` 在来源 key 的数据库写锁内复检撤销状态、
  workspace、Agent binding、audience、scope 子集与 TTL，并在复检后使用当前时间
  签发 Active session。来源关系、session 与 last_used 在同一事务提交。
- 显式 TTL 必须大于零且不超过 key/server 两者的上限；省略时取
  `min(30, key ceiling, server ceiling)`。轮换完整继承锁定的 ceiling。
- 消费接口必须提供 `SessionRequirement`，结果为含原 Principal 的
  `ValidatedSession`；`Principal` 的序列化结构保持原样。
- 内部受信任 `create_session` 也验证 audience、scope、最长 60 分钟有效期、
  创建/过期/撤销时间与状态一致性，不能用缺策略或非法时间绕过鉴权。

## 公开 seam 红绿

首先新增 MCP-only key 的公开仓储行为测试，缺少领域接口/新仓储签名时编译失败：

```sh
cargo test -p veilway-persistence --test session_scope_contract --locked -- --nocapture
```

日志 `/tmp/veilway-session-scope-red.log`。接口和最小实现完成后同一场景通过，
MCP-only key 可签发 MCP session，追加 proxy scope 被拒绝且没有可消费的 session。
初次绿例：1 passed，0.02 秒；日志 `/tmp/veilway-session-scope-green.log`。

随后通过公开 trusted 创建接口取得行为红灯：未来 created_at 的 session 被接受。

```sh
cargo test -p veilway-persistence --test session_scope_contract --locked \
  sqlite_trusted_session_creation_rejects_invalid_lifetime -- --exact --nocapture
```

日志 `/tmp/veilway-session-lifetime-red.log`，失败文本为
`trusted creation accepted future creation`。加入时间/状态检查后，未来创建、
倒置有效期、61 分钟、Active 已过期、Expired 未过期以及 Active 带撤销时间均被拒绝。

第一轮兼容性绿例为 scope/lifetime 2 项、client-key 生命周期/并发/迁移 4 项、
repository 2 项 SQLite 测试全部通过；日志 `/tmp/veilway-session-repository-green.log`。
之后新增外部数据库损坏 fixture，仍只通过公开仓储鉴权断言，取得第二组行为红灯：
`future creation` 的持久会话通过鉴权，以及非法 key 创建时间被旧 epoch fallback
接受。`/tmp/veilway-session-parse-red.log` 记录 **4 passed / 2 failed**。
SQL 只用于准备外部数据库故障，不用 SQL 查询业务结果作为断言。

修复后，key 的 UUID、RFC3339 时间、策略 JSON 均严格解析；消费会话在数据库
查询返回后取得当前时间，再检查 created_at、expires_at 和最长 60 分钟边界。
Active 以外的状态、缺 audience/scope、未知/重复/空 scope、非法时间或带撤销
时间的 Active 记录均拒绝。显式合法的 60 分钟 session 仍在成功路径中验证，
没有用缩短该边界 fixture 掩盖问题。

最终 SQLite 聚焦命令：

```sh
cargo test -p veilway-persistence --lib \
  --test session_scope_contract --test client_key_contract --test repository_contract \
  --locked -- --nocapture
```

结果：**19 passed、0 failed**（lib 7、scope 6、client key 4、repository 2）。
日志 `/tmp/veilway-session-sqlite-green.log`。旧可选时间解析 helper 因严格解析
替代后成为 dead code，随后删除；没有保留临时调试日志或诊断分支。

Scope 契约同时覆盖错误 audience 的精确比较、拒绝越过 key ceiling、非空/不重复
scope、显式 TTL 非法值及 key/server 上限、默认 `min(30,key,server)`、服务器
降级不重算旧 expiry、轮换完整继承两种 scope 和 60 分钟 ceiling、失败签发不更新
last_used、不留下可鉴权 session。既有双池并发交换/撤销/轮换契约继续运行。

真实 PostgreSQL 命令：

```sh
cargo test -p veilway-persistence --test session_scope_contract --test client_key_contract \
  --locked -- --ignored --nocapture --test-threads=1
cargo test -p veilway-persistence --test repository_contract --locked \
  postgres_repository_preserves_nullable_values_constraints_and_workspace_scope \
  -- --ignored --exact --nocapture --test-threads=1
```

结果：**11 passed、0 failed**，其中 client-key 4 项为 5.89 秒、scope 6 项为
8.18 秒、repository 1 项为 1.51 秒。日志分别为
`/tmp/veilway-session-postgres-green.log` 与
`/tmp/veilway-session-postgres-repository-green.log`，两条命令最终 exit 0。
所有 fixture 均经真实 PostgreSQL 17 执行，结束后
`docker ps -a --filter label=com.veilway.test=postgres-persistence` 返回空。
这不代表生产 TLS、备份恢复、HA 或真实部署配置已验收。

独立只读审查已确认数据库锁内复检、双 audience 比较、scope 子集、TTL 上限、
轮换继承、旧策略拒绝和迁移幂等，没有阻断项。过期状态更新的 ID 读取也改成
可失败的 `try_get`，避免异常持久类型触发 panic。包含该最终修复的全工作区回归
**377 passed、0 failed、44 ignored**，exit 0；格式、全 targets 严格 Clippy 和
credential 无默认 feature 构建均通过。统一证据和首轮预检超时限制见
[传输层验收](33-agent-session-transport-verification.md)及任务计划检查点 27。

## 迁移

新增 SQLite `0015_agent_session_scope.sql` 和 PostgreSQL
`0005_agent_session_scope.sql`，没有改写旧 migration 或 checksum。
旧 key 缺 ceiling 时撤销；迁移前所有 Active session 撤销。旧 key 的 ID、hash、
Agent binding、创建/使用时间以及已撤销时间不覆盖；session 原来源列不变，
Expired/Revoked 状态历史不改变。空策略只作为历史记录返回。

升级 fixture 使用 0014 / PostgreSQL 0004 以前的真实迁移和明确旧 schema SQL
种子；升级后仅通过公开仓储断言行为。旧 key 不能查找为有效凭据、不能交换或轮换，
旧 session 不能鉴权；新显式 key 的 session 在重开数据库、再次 migrate 后仍有效，
随后撤销该 key 可以撤销其派生 session。

部署要求停止旧 gateway 后迁移，不支持旧二进制滚动共存。验收使用可丢弃数据库，
不修改用户数据库；真实 PostgreSQL fixture 使用本地已有固定摘要镜像，不拉取或构建镜像。
