# Capability幂等撤销：持久化验收

> PostgreSQL 控制面存储相关段落已过时，见 [ADR-0023](adr/0023-sqlite-storage-and-proxy-boundary.md)。旧 PostgreSQL schema、双库契约、Docker fixture 和显式启用命令仅为历史记录，不作为当前运行指引或验收门禁。当前只维护 SQLite，上游 PostgreSQL 原生代理不受影响。

日期：2026-10-09。状态：检查点30持久化合同及聚合回归已通过；
HTTP、MCP、浏览器及统一出口由主任务单独记录。
合同依据：[生命周期计划](43-capability-lifecycle-plan.md)及[ADR-0009](adr/0009-capability-revocation.md)。

## 持久状态与事务

`Capability.revoked_at`是唯一撤销状态；`None`表示未撤销，任意有效时间（包括未来时间）均排除授权。
新建授权拒绝调用方给定的撤销时间；损坏持久时间读取失败关闭，不静默转回未撤销。
共享策略求值及执行准入读取该字段，管理列表仍保留原grant和全部配置。

`DatabaseStore::revoke_capability`按workspace → capability顺序锁定，随后读取数据库时间、
观测与执行准入共享的workspace时间水位、写入撤销状态和目标审计，再在同一事务提交。
操作不改原grant的ID、created_at、expiry、约束或usage；耗尽授权仍可撤销。
首次记录`capability.revoked`，重复记录`capability.revoke_noop`并保留首次时间。
已知workspace内不存在的目标仍提交时间观测，然后返回未找到；未知及跨workspace目标也返回未找到。

可信`AdminMutationContext`不实现请求反序列化，不含凭据或token hash。
生命周期事件与撤销共用事务连接，保留issuer、subject、可选session、服务器request ID、
method、route template及workspace/capability双目标。
既有通用审计append继续使用主机时间上限；生命周期事件采用锁后的数据库时间，
查询不重新套用主机时间上限。按目标查询limit为1–200，未知或跨workspace目标返回空数组。

SQLite0018 / PostgreSQL0008只新增nullable撤销字段、nullable审计目标及目标查询索引。
目标capability非空时要求workspace非空；审计目标不设置级联删除外键。
真实升级合同保留原授权、已用预算和旧通用审计；历史审计新增目标字段为null。

## 公开合同证据

首个公开HTTP红灯为撤销路由返回404，预期204，
见`/tmp/veilway-checkpoint30-revoke-http-red.log`。
它不是“撤销成功后仍然放行”。最小实现后该合同转绿，
见`/tmp/veilway-checkpoint30-revoke-http-green.log`：1 passed、15 filtered out、exit0。
之后下列持久化合同逐项追加并通过，未发现需要追加修复的生产实现问题。

合同入口：`crates/veilway-persistence/tests/capability_revocation_contract.rs`。
SQLite使用真实临时文件；PostgreSQL使用自有真实容器。两库共用7个合同函数，
PG另有2个细粒度锁合同。fixture通过数据库view固定及推进时间，
不以调用方或进程内时钟决定撤销时间。

| 合同 | SQLite | 真实PostgreSQL | 公开可观察结果 |
| --- | --- | --- | --- |
| 幂等、完整grant及数据库时间 | 通过 | 通过 | 原授权字段完整保留；首次与noop事件可归属actor、目标、request及DB时间；主机时间上限之外的DB事件可读；重开后仍撤销 |
| 审计INSERT及COMMIT故障 | 通过 | 通过 | 撤销与事件一起回滚；解除故障后可使用原剩余预算；未提交时间不成为水位；失败noop不改变首次时间或事件 |
| workspace范围、损坏及未来撤销时间 | 通过 | 通过 | 错误目标均未找到；创建拒绝预置撤销；损坏时间失败关闭；有效未来时间仍排除；其他独立grant可继续授权 |
| 撤销与执行共享时间水位 | 通过 | 通过 | 两个方向及不同grant的已提交观测均拒绝回拨；不存在目标仍观测时间；workspace独立；DB时钟故障失败关闭 |
| 独立连接池并发撤销 | 通过 | 通过 | 恰好一次首次撤销、一次noop，共两条目标事件；首次时间相同；原usage未被清空 |
| workspace锁等待及取消 | 通过 | 通过 | 等待后采用新的DB时间；取消留下未撤销授权、无目标事件及完整预算 |
| capability锁排序及锁后时间 | SQLite先在workspace写锁串行化 | 通过 | `pg_stat_activity`确认实际锁等待；撤销先行使排队准入拒绝，准入先行允许该次提交而拒绝后续；取消cap等待不留下撤销或事件 |
| 审计INSERT等待期间取消 | 未单独注入该等待点 | 通过 | 状态和时间已暂存后阻塞于审计触发器；取消回滚状态、目标事件及未提交水位，原剩余额度仍可用 |
| 真实旧schema升级 | 通过 | 通过 | 从SQLite0017/PG0007及此前真实迁移建库；旧N=2/used=1迁移后恰好再允许1次、随后429；旧审计保留；耗尽后撤销，重开保留撤销和事件 |

主要断言通过公开`admit_execution`、`list_capabilities`、`revoke_capability`、
`list_capability_events`及`list_admin_auth_events`观察行为。
SQL只用于数据库时钟、锁、故障、历史/损坏记录及升级夹具；不查询内部计数或水位作为余额oracle。
并发撤销合同为观察成功撤销后的预算保留，明确使用fixture SQL仅清除`revoked_at`，
再经公开准入验证原N=2的剩余额度恰好为1；这不是产品恢复接口。
提交故障通过deferred外键使实际COMMIT失败，区别于只在语句阶段注入错误。

## 命令及记录

最终聚合命令：

```sh
cargo test -p veilway-persistence -- --nocapture
cargo test -p veilway-persistence --test capability_revocation_contract postgres_ -- --ignored --nocapture --test-threads=1
rustfmt --edition 2024 --check crates/veilway-domain/src/capability.rs crates/veilway-policy/src/lib.rs crates/veilway-persistence/src/lib.rs crates/veilway-persistence/src/admin_auth.rs crates/veilway-persistence/src/store.rs crates/veilway-persistence/src/capability_quota.rs crates/veilway-persistence/tests/capability_revocation_contract.rs
```

- 默认持久化回归：**67 passed、0 failed、56 ignored**，exit0；
  日志`/tmp/veilway-checkpoint30-persistence-regression.log`。
  其中新增撤销target为**SQLite 7 passed、PG 9 ignored**。
- 新撤销PG聚合：**9 passed、0 failed、0 ignored、7 filtered out**，exit0；
  日志`/tmp/veilway-checkpoint30-revoke-postgres-final.log`。
- 自有源文件格式检查：exit0。工作区fmt/clippy/test/build由主任务统一执行，此处不作通过声明。

逐项执行的定向日志（每项先执行并通过，再加入后续合同）：

| 日志 | 结果 |
| --- | --- |
| `/tmp/veilway-checkpoint30-revoke-store-basic.log` | SQLite/PG各1项 |
| `/tmp/veilway-checkpoint30-revoke-store-faults.log` | SQLite/PG各1项 |
| `/tmp/veilway-checkpoint30-revoke-store-scope.log` | SQLite/PG各1项 |
| `/tmp/veilway-checkpoint30-revoke-store-clock.log` | SQLite/PG各1项 |
| `/tmp/veilway-checkpoint30-revoke-store-concurrency.log` | SQLite/PG各1项 |
| `/tmp/veilway-checkpoint30-revoke-store-workspace-wait.log` | SQLite/PG各1项 |
| `/tmp/veilway-checkpoint30-revoke-store-cap-wait.log` | PG1项 |
| `/tmp/veilway-checkpoint30-revoke-store-audit-cancel.log` | PG1项 |
| `/tmp/veilway-checkpoint30-revoke-store-upgrade.log` | SQLite/PG各1项 |

PG fixture固定为`postgres@sha256:b0f9560a2de083e2cc7382e75f808c7381a32852a7ec49117deedb300e552b24`，
所有启动均`--pull=never`，只清理fixture自己的容器，不拉取镜像或全局清理。
收尾只读查询`docker ps -a --filter label=com.veilway.test=postgres-persistence --format '{{.ID}} {{.Names}}'`
返回空列表、exit0。

## 验收边界

本切片证明两个独立连接池的并发撤销，未单独增加撤销的独立OS进程合同。
SQLite的写入在workspace阶段串行化；PG细粒度锁及审计等待证据不泛化成SQLite同行锁行为。
取消合同在COMMIT发送前中止，不承诺取消与已发出COMMIT竞争时一定退款或未生效。

撤销提交后的新准入排除该grant；之前已提交准入的请求仍可能随后完成。
没有同步中断、外部副作用回滚、退款或同grant恢复。其他独立grant仍可能授予相同动作。
目标审计与撤销原子，通用管理完成事件的传输层语义由主任务验证。
单实例catalog通知不代表跨实例实时SSE传播；执行强制读取数据库状态。

升级前须停止旧网关，迁移后只运行新版本；旧版本不识别撤销，不能混跑并声称统一强制执行。
版本发布及完整审批仍属后续切片，本次合同不将P2-03/P2-05整体标为完成。
