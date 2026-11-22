# Capability固定分钟配额：持久化验收

> PostgreSQL 控制面存储相关段落已过时，见 [ADR-0023](adr/0023-sqlite-storage-and-proxy-boundary.md)。当前只维护 SQLite；旧 PostgreSQL 迁移、测试和部署记录不是当前支持承诺或待办。上游 PostgreSQL 应用代理不受影响。

日期：2026-10-09。状态：检查点29持久化合同已验证；整体HTTP、MCP、UI和统一出口由主任务记录。
合同依据：[实施计划](39-capability-quota-plan.md) 和 [ADR-0008](adr/0008-capability-minute-quota.md)。

## 数据库事务边界

`DatabaseStore::admit_execution` 使用独立的 `capability_quota_clock` 数据库时间视图。
事务依次锁定workspace、选中的capability和当前用量行；创建授权也锁定workspace。
候选严格解码后按 `created_at,id` 排序，完整匹配交给共享的纯策略求值。
全部锁等待之后再次观测数据库时间，对选中授权重新求值，不在耗尽、审批或晚到期后切换授权。

有限授权的当前窗口与用量存在 `capability_quota_state` 的一行中；无限授权不创建用量行。
有效的无匹配、到期、审批拒绝和配额拒绝会提交workspace时间水位。
数据库回拨或事务失败拒绝执行；只有扣额与水位成功提交后才返回允许Decision。
Principal里的session期限是身份认证提供的可信快照，不在配额事务内重新开启身份事务。

SQLite迁移0017、PostgreSQL迁移0007保留历史授权，新增workspace时间水位和有界用量表。
零、负数、溢出及损坏JSON/ID/时间记录读取失败关闭；新建零额度直接拒绝。

## 公开合同证据

首个公开proxy红灯由主任务记录于 `/tmp/veilway-checkpoint29-proxy-quota-red.log`：
配置额度1的两个请求原来均返回200，预期为一个200、一个429。

持久化合同入口为 `crates/veilway-persistence/tests/capability_quota_contract.rs`。
两种数据库执行同一组函数；SQLite使用真实临时文件，PostgreSQL使用固定摘要且禁止拉取的自有容器。
所有时间推进通过独立数据库fixture视图完成，不用进程内时钟驱动窗口。

最小实现接好后，公开proxy合同转绿，见 `/tmp/veilway-checkpoint29-proxy-quota-green.log`。
之后各项持久化合同是逐条追加的行为验证，未发现需要另修生产实现的问题。

| 合同 | SQLite | 真实PostgreSQL | 公开可观察结果 |
| --- | --- | --- | --- |
| 两个独立连接池竞争同一授权 | 通过 | 通过 | 额度1恰好一次成功、一次RateLimited；均归属首个授权；后续无限grant不回退，重开仍限流 |
| 动作、agent、session共享；授权和workspace隔离 | 通过 | 通过 | 共用预算耗尽；独立授权和workspace仍可准入；数据库分钟边界恢复完整额度 |
| 可控拒绝和无限额度提交时间观测 | 通过 | 通过 | 无匹配、cap/session到期、approval、quota及无限准入后回拨均UpstreamUnavailable；新增grant不清除workspace水位 |
| 严格历史解码与稳定同时间排序 | 通过 | 通过 | 新零值拒绝；历史零、负数、溢出、坏ID/时间/JSON失败关闭；同created_at按ID选择；审批不回退、不扣额；u32最大值可往返和准入 |
| 插入、提交、时钟查询故障 | 通过 | 通过 | 失败关闭；解除故障后，低于未提交观测的时间仍能用完原始N=2预算，然后限流 |
| workspace锁等待、取消和创建序列化 | 通过 | 通过 | 等待后按新分钟或session期限判定；取消后保留完整预算；创建grant等待同一workspace锁 |
| 选中capability、usage行等待 | SQLite先在workspace写锁序列化 | 通过 | `pg_stat_activity`确认已阻塞于目标行；二次DB时间检查拒绝晚到期grant且保留原ID；下一请求才重新选择；覆盖分钟、session、取消与回拨 |
| 锁等待后重载完整持久策略 | SQLite先在workspace写锁序列化 | 通过 | workspace、agent、pattern、resource、approval和limit在等待中改变后均按新配置拒绝；恢复fixture配置后预算未被错误消费 |
| 独立OS进程竞争 | 通过 | 通过 | 两个已就绪进程同时开始，共8次调用，N=3恰好3次准入、5次限流；每次使用新session ID；重开仍限流，下分钟恢复3次 |
| 真实旧schema升级 | 通过 | 通过 | 从SQLite0016/PG0006及此前真实迁移建库，保留授权和历史审计；旧零值保留并失败关闭；新计数跨重开持久 |

测试主断言经过公开 `admit_execution`、`list_capabilities` 和 `list_audit_events`。
SQL仅用于数据库时钟、历史/损坏配置、锁、故障及旧schema夹具；余额和水位通过后续允许/拒绝证明，
不以查询内部计数或水位列作为主要oracle。提交故障使用deferred外键，能够在语句完成后实际拒绝COMMIT。

最终命令与汇总：

```sh
cargo test -p veilway-persistence -- --nocapture
cargo test -p veilway-persistence --test capability_quota_contract postgres_ -- --ignored --nocapture --test-threads=1
rustfmt --edition 2024 --check crates/veilway-persistence/src/capability_quota.rs crates/veilway-persistence/src/store.rs crates/veilway-persistence/tests/capability_quota_contract.rs
```

- 默认持久化回归：11个suite合计 **60 passed、0 failed、47 ignored**，exit0；日志 `/tmp/veilway-checkpoint29-persistence-regression.log`。
  其中本配额target为 **SQLite 8 passed**；10个PG合同和1个受控子进程helper默认忽略。
- 显式真实PG聚合：**10 passed、0 failed、0 ignored、9 filtered out**，exit0；日志 `/tmp/veilway-checkpoint29-quota-postgres-final.log`。
- 自有文件格式检查：exit0。全工作区fmt/clippy/test/build由主任务统一执行，不在此重复声称通过。

关键定向日志：

- `/tmp/veilway-checkpoint29-quota-sqlite-basic.log` 与 `/tmp/veilway-checkpoint29-quota-pg-basic.log`：首批每库3项。
- `/tmp/veilway-checkpoint29-quota-strict.log`、`/tmp/veilway-checkpoint29-quota-faults.log`、`/tmp/veilway-checkpoint29-quota-workspace-wait.log`：每份两库各1项。
- `/tmp/veilway-checkpoint29-quota-selected-wait.log`、`/tmp/veilway-checkpoint29-quota-fresh-policy.log`：各1项真实PG细粒度锁合同。
- `/tmp/veilway-checkpoint29-quota-processes.log`：两库各1项进程竞争合同，总计4个受控OS子进程，均wait/reap。
- `/tmp/veilway-checkpoint29-quota-upgrade.log`：两库各1项真实升级合同。

PG fixture固定为 `postgres@sha256:b0f9560a2de083e2cc7382e75f808c7381a32852a7ec49117deedb300e552b24`，
所有启动均 `--pull=never`，仅删除fixture自己创建的容器；没有全局清理或镜像拉取。
收尾 `docker ps -a --filter label=com.veilway.test=postgres-persistence` 返回空列表。
SQLite及迁移夹具使用自有临时目录，子进程由owner包装确保退出和回收。

## 升级及边界

旧版本从未执行已保存的有限额度；升级前须停止所有旧网关，迁移后仅运行新版本。
新旧网关混跑会绕过新配额。新grant拥有独立预算并可能改变排序，不提供跨grant总预算。

固定UTC分钟允许边界附近短时间约两倍额度；它不是滚动窗口。
同一workspace的准入串行化，当前不声明生产吞吐或长锁等待验收。
已经提交的准入不因后续业务失败退款；只读发现和目录不消费，入口验证由主任务记录。
时间水位只能保留成功提交的观测，不声明在提交失败后记住回拨前的未提交时间。
