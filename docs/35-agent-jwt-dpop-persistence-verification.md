# Agent JWT / DPoP 持久化验证

> PostgreSQL 控制面存储相关段落已过时，见 [ADR-0023](adr/0023-sqlite-storage-and-proxy-boundary.md)。当前只维护 SQLite；旧 PostgreSQL 迁移、测试和部署记录不是当前支持承诺或待办。上游 PostgreSQL 应用代理不受影响。

日期：2026-10-09。范围：`docs/34-agent-jwt-dpop-plan.md` 的 domain、SQLite / PostgreSQL 仓库与迁移。
本层实现和下述验证已完成。密码学、HTTP、SSE 和真实客户端证据由对应层另行记录。

## 接口与事务

公开仓库接口是 `issue_dpop_session`、`authorize_dpop_session`、`revalidate_existing_session` 和 `purge_dpop_state`。
签发返回不可变的 `JwtSessionGrant`；签名在数据库事务之外进行。`DpopProofReceipt` 不可反序列化，原始 proof 不进入仓库。
`ValidatedSession.observed_at` 返回该次授权采用的数据库时间，供 SSE 派生剩余期限，`Principal` 序列化不变。

准入统一按 replay guard → 来源 key → session 的顺序取得锁，再读取数据库整秒时间。
SQLite 在读取前通过 guard 更新取得写锁；PostgreSQL 的时间视图使用 `clock_timestamp()`。
来源绑定、完整 claims、状态、scope、nonce、proof 新鲜度及容量在同一事务内检查。
签发原子提交 grant、proof 消费和 key last-used；资源准入原子提交 proof 和 last-used。
可控拒绝只提交时间水位，数据库错误或 commit 失败回滚全部写入。

共享 proof 主键为 `(jkt, SHA256(proof_jti))`，不按 session、key ID、URI 或 workspace 分区。
nonce 只存摘要，区分 bootstrap/resource，并绑定 workspace/JKT；有效 nonce 可搭配不同 fresh proof 重复使用。
nonce 为两次 UUIDv4 的 64 个十六进制字符，随机位共 244 bits。
默认 proof 配额为全局 100000 / workspace 25000 / JKT 10000；nonce 为 10000 / 2000 / 64。
这些是可配置初始边界，不构成吞吐测量。proof 年龄为 120 秒、未来偏差 5 秒，保留 130 秒；nonce TTL 为 120 秒。

容量拒绝不驱逐记录；可独立提交有界 GC，然后重试一次准入。
GC 先可靠提交覆盖删除截止时间的水位，再开事务取得 guard 并复核当前时间，删除阶段不能扩大到新的未提交时间。
时间小于已提交水位时，签发、准入、SSE 复检和 GC 都失败关闭。测试仅替换自有数据库的 `agent_auth_clock` 视图，不改主机时钟。

## 迁移

SQLite `0016_agent_jwt_dpop.sql` 和 PostgreSQL `0006_agent_jwt_dpop.sql` 增加可信 JKT、credential kind、issuer、JWT grant、guard、proof 与 nonce 存储。
历史未绑定 client key 撤销；历史 active opaque session 撤销，expired/revoked 历史保留。
不猜测历史 sender 绑定，不存储 raw JWT 或 JWT hash。JWT 行的 token_hash 必须为空，opaque 行保留旧 hash。
SQLite 重建 sessions 表并恢复 workspace、expiry、source-key 索引；PostgreSQL 原位放宽 token_hash 的 NOT NULL。
proof/nonce 表不对主体设置级联删除，因此撤销或主体删除不能提前释放去重状态。

## 已运行证据

- RED：`/tmp/veilway-jwt-dpop-repository-red.log`，新增可信绑定后，旧生产 initializer 缺少 JKT，退出 101。
- RED：`/tmp/veilway-jwt-dpop-interface-red.log`，公开合同调用新方法而实现尚未链接，9 处方法缺失，退出 101。
- 初始 GREEN：`cargo test -p veilway-persistence --test jwt_dpop_contract --offline -- --nocapture`，1 passed / 1 ignored，退出 0；日志 `/tmp/veilway-jwt-dpop-first-green.log`。覆盖 nonce 挑战、JWT grant、proof 单次消费、SSE 复检不重消费和来源撤销。

- SQLite 完整首轮：`/tmp/veilway-jwt-dpop-sqlite-contract.log`，11 passed / 12 ignored，退出 0。
- PostgreSQL 首轮：`/tmp/veilway-jwt-dpop-postgres-contract.log`，10 passed / 1 failed，失败点为下面说明的 fixture 元数据类型解码。
- PostgreSQL 升级 fixture 修复复跑：`/tmp/veilway-jwt-dpop-postgres-upgrade-green.log`，1 passed，退出 0。
- 最后容量并发补项：`/tmp/veilway-jwt-dpop-concurrent-capacity.log`，SQLite / PostgreSQL 各 1 passed，退出 0。两独立 pool 同时争抢最后一个 proof 配额与 nonce 配额，分别恰好一个准入/挑战、三个 RateLimited。
- `cargo test -p veilway-persistence --offline`：`/tmp/veilway-jwt-dpop-persistence-regression.log`，51 passed / 35 ignored，退出 0。该默认回归运行在最后容量并发补项之前；其后只增加测试和无语义差异的 Default derive/注释。原有 PostgreSQL 与 soak ignore 项未在此重复执行。

## 合同矩阵

`crates/veilway-persistence/tests/jwt_dpop_contract.rs` 为每项提供 SQLite 与真实 PostgreSQL 合同。SQLite 与真实 PostgreSQL 各 12 项均有通过证据（分批执行，详见日志）。PostgreSQL 首跑的升级测试只在最后索引断言遇到 SQLx Any 不支持 PostgreSQL NAME 类型；测试查询显式 CAST AS TEXT 后单项复跑通过。这是 fixture 元数据解码修复，产品迁移 SQL 未因此改动。

- 全部 claims 逐字段不一致、JKT 绑定、run/TTL/scope 拒绝与 proof 不被消耗。
- nonce 复用/上下文、跨 session / rotation / bootstrap-resource 去重、不同 JKT 的独立命名空间。
- proof 年龄/未来偏差边界、nonce 到期、水位回拨、可控拒绝提交水位、有界 GC 后原 proof 仍过期。
- 全局、workspace、JKT proof/nonce 配额，拒绝不驱逐，独立 GC 恢复，失败 proof 可重试。
- 撤销先提交时 fresh proof 被拒绝，已成功准入的 proof 不会被退还；PostgreSQL 还验证 guard 等待期间先完成撤销。
- grant 插入失败回滚 proof、last-used 和未提交时间观测。
- 真实 deferred-FK commit 故障：观察失败不回收；删除失败仍保留 proof，已独立提交的水位保留。
- 两个独立 OS 进程竞争同一 proof，第二 pool 等锁跨 proof/session 截止，以及等待锁阶段取消。该取消测试不声称注入了每一个中间写入位置的取消。
- 实际旧 SQLite0015 / PG0005 schema 升级、历史/source/hash/index 保留，新 JWT reopen 后仍可验证。

PostgreSQL 使用自有临时容器和固定本地镜像 `postgres@sha256:b0f9560a2de083e2cc7382e75f808c7381a32852a7ec49117deedb300e552b24`，`--pull=never`，只删除本测试容器。

## 独立审查

Transport 负责人只读审查 `agent_identity.rs`、SQLite0016 与 PG0006，未发现阻断安全项；检查包括锁序、GC 的已提交截止时间、130 秒保留窗口、nonce 绑定、完整 grant 比对及迁移权限收缩。

## 适用边界

仓库合同把密码学已验证的 receipt 作为公开测试 seam；这不替代真实签名或端到端 HTTP 验收。
共享 PostgreSQL 是多实例生产合同；SQLite 的跨进程证据仅限同主机文件，不宣称网络共享 SQLite 高可用。
proof 单次准入不提供业务 exactly-once；外部调用、响应丢失或签名失败不会退还已提交的 proof。
时间保护只覆盖已可靠提交的观测，不能发现从未观察或未提交的任意时钟跳变。全局 guard 的吞吐仍需目标 QPS 测量。
