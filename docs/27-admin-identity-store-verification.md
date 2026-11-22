# 管理身份持久化验证

> PostgreSQL 控制面存储相关段落已过时，见 [ADR-0023](adr/0023-sqlite-storage-and-proxy-boundary.md)。当前只维护 SQLite，旧 PostgreSQL 迁移与实库验收记录仅作历史参考。上游 PostgreSQL 应用代理不受影响。

本记录覆盖 `veilway-persistence` 的管理登录事务、管理会话和身份审计公共 API；OIDC 签名验证、浏览器 cookie 与 CSRF 策略由各自上层实现并独立验证。

## 仓储行为

- SQLite `0014_admin_auth.sql` 与 PostgreSQL `0004_admin_auth.sql` 新增独立表，不修改已有 agent session/client key 表或历史迁移。
- `AdminLogin` 仅保存 SHA-256 state 摘要、浏览器绑定摘要、本地跳转路径、创建/到期秒。无 code、nonce、PKCE verifier、raw state 或 raw cookie 列。入库摘要必须为 64 位小写十六进制；登录期限最多 300 秒。
- `consume_admin_login` 使用带 state、binding 和到期条件的原子 `DELETE ... RETURNING`；错误浏览器不会消耗 pending，同一回调最多成功一次。数据库重连或多个进程不会重置消费状态。
- 每个浏览器绑定仅一个 pending。创建时清过期、替换相同绑定，再执行 4096 个全局上限。若插入失败，整个事务回滚。
- `AdminSession` 仅保存随机会话 ID、token 摘要、issuer/subject、可选显示名和生命周期时间。期限最多 8 小时。身份以 issuer 与 subject 二元组标识。
- 创建/替换在同一事务中清理过期及已撤销状态、移除指定旧 token 摘要、执行每主体 128 和全局 10000 上限，再插入新会话。新会话插入失败会恢复旧会话。旧会话可属于另一身份，以支持经过重新认证的账号切换；调用方必须只传入该浏览器经过验证的旧 cookie 摘要。
- 单个或同主体全部会话撤销均幂等。验证仅返回尚未到期且未撤销的会话；定期重启不会恢复已撤销状态。
- 有界创建与撤销在事务第一步更新持久的 singleton guard 行，在 PostgreSQL 取得行锁、SQLite 先取得写锁；不依靠进程内计数或互斥。过期与撤销记录在下次创建时回收，不保留无限增长的鉴权状态。

## 审计边界

`AdminAuthEvent` 仅含事件 ID、可选 issuer/subject/session ID、action/outcome、可选 method/route、request ID 和发生秒。action 为受限的小写 ASCII 标识，outcome 为 success/denied/failure，method 为标准管理 HTTP 方法；route 必须为无 query/fragment/百分号/反斜杠的本地路由模板。调用方必须传入匹配后的路由模板，不能传原始请求地址、令牌、code 或请求正文。

`list_admin_auth_events` 最多返回 200 条，按发生秒及事件 ID 倒序；subject 筛选必须同时指定 issuer。会话 ID 不使用外键，因此鉴权记录回收后审计仍存在。审计保留/归档/长期容量策略属于项目尚待完成的运维范围，本次没有把审计日志错误地计入 10000 个活动鉴权状态的限制。

数据库驱动错误不回显、不记录原始 SQLx 错误，避免驱动错误中的绑定值进入日志。该契约不替代 HTTP 层的会话所有权、管理身份许可名单、OIDC 验证和失败审计。

## 验证

测试经 `DatabaseStore` 公共方法准备与观察行为，无内部数据库查询断言。

已确认红→绿：

1. 绑定登录重连后最初返回 None；实现持久登录消费后，错误绑定不消费、重连成功、第二次消费拒绝。
2. 新管理会话最初无法验证；实现后覆盖原子替换失败回滚、重连保持、隔离和幂等撤销。
3. 审计列表最初为空；实现后覆盖重连、身份筛选、结果上限和拒绝包含 query/fragment 的路由。

最终扩展验证：17 passed / 0 failed / 0 ignored，包含 8 项真实 PostgreSQL 契约、8 项 SQLite 契约和 1 个子进程入口检查；完整矩阵耗时 71.47 秒。命令：

```sh
cargo test -p veilway-persistence --test admin_auth_contract -- --include-ignored --test-threads=1
```

连接池争用还暴露并修复了真实到期窗口：先让验证请求进入饱和连接池排队，再越过登录/会话到期时间后释放连接，旧实现在 SQL 中使用排队前的时间返回已过期登录。红灯复现后，consume/validate 增加数据库返回时的到期复检；两种后端均已通过回归。

扩展测试包括：过期拒绝与原文凭据拒绝；两个真正的子进程同时消费同一登录只能一个成功；两个独立连接池竞争剩余 2 个主体会话名额；通过公共 API 写入真实 4096/10000 个状态并竞争全局名额；限额已满时仍允许原子替换、消费/撤销后回收名额。全局配额 soak 默认忽略，以上显式命令会执行。

PostgreSQL 测试使用自有临时 Docker PostgreSQL 17 容器，固定镜像 `postgres@sha256:b0f9560a2de083e2cc7382e75f808c7381a32852a7ec49117deedb300e552b24`，只映射 loopback 随机端口，结束时清理；不会使用用户已有数据库。它证明真实 PostgreSQL 行为，不代表已完成生产 HA/备份/根权限隔离矩阵。

所属模块、测试及 lib.rs 的格式检查已通过。focused Clippy 发现的 1 个 collapsible_if 风格告警已改为 let-chain。全部实现冻结后，根任务运行的 `cargo fmt --all -- --check` 与 `cargo clippy --workspace --all-targets --locked -- -D warnings` 均退出 0；严格 Clippy 日志为 `/tmp/veilway-checkpoint26-clippy-final.log`。仓库矩阵日志位于本地 `/tmp/veilway-admin-auth-final.log`；无测试 PostgreSQL 容器残留。
