# Capability分钟配额：实施合同

> PostgreSQL 控制面存储相关段落已过时，见 [ADR-0023](adr/0023-sqlite-storage-and-proxy-boundary.md)。当前只维护 SQLite；旧 PostgreSQL 迁移、双库契约和实库验收要求不再适用，上游 PostgreSQL 原生代理继续保留。

日期：2026-10-09。状态：检查点29固定分钟配额已完成本地统一验收；完整审批和policy版本仍未完成。
本计划承接P2-03，不把DPoP防重放误作业务频率限制，也不一并实现approval/policy version。

## 实施前确认的缺口

实施前，`rate_limit_per_minute` 已存在于domain、管理创建请求和SQLite/PG列中，但policy及两条执行入口均不读取它。
管理员可以写入一个看似有限的额度，但实际调用不受限制。管理响应和Vue创建页面也没有显示该字段。
当时存储读取使用整数 `as u32`，负值或溢出损坏数据可能被截断；API不拒绝零值。

具体入口：`veilway-policy/src/lib.rs` 的MCP/proxy授权；
`veilway-mcp/src/gateway.rs` 的共用 `call_inner`；
`veilway-transport/src/proxy_route.rs` 在approval检查后直接forward。
Catalog/list/SSE是只读可见面查询，不应扣调用额度。

## 第一项公开合同

先用真实HTTP proxy与公开repository seam证明跨进程原子分钟配额，再接MCP的同一消费接口。
只有两个入口均接好并验证，才可声称该字段已执行。

- 额度属于选中的capability，其匹配动作、agent/session共同分享；`None`无限，新建零值拒绝。
- 使用数据库UTC固定分钟窗口。这允许窗口边界附近短时间出现约两倍额度，不称滚动窗口。
- 每个有限capability保留一行当前窗口和已用次数；每个workspace保存可靠提交的时间水位，避免无限增长的历史计数表。
  即使没有匹配grant、所有grant已过期或额度无限，也必须提交有效的workspace时间观测；不让回拨恢复旧授权。
- 事务按workspace → 选中的capability → 用量状态顺序锁定；capability创建也先锁workspace。
  在数据库时间下重新选择首个匹配授权，全部锁等待结束后再取数据库时间，复核完整持久配置、主体、session期限及授权期限，并原子扣减。
  执行入口不以本机时间的只读初选作前置条件，避免网关时钟不同导致选中不同grant。
  若选中grant在后续锁等待中到期，本次保守拒绝且不扣额；下一次新请求重新选择。
  session期限取已认证Principal的可信快照；quota事务不嵌套调用独立的DPoP/session事务。
  身份准入后发生的撤销仍按既有在途调用语义处理，本切片不新增同步取消保证。
  DB失败或可靠提交时间水位回拨应失败关闭；不能使用进程内计数作降级。
- 仅在静态输入/规则及现有approval门禁通过后、broker/executor开始前消费。
  超额为429且上游零调用；已经准入的调用即使上游失败，也不退还额度。
- DPoP proof仍独立一次性消费；换fresh proof重试业务是新调用，必须再次扣额度。
  tools/list、Discovery查询与SSE目录事件不消耗业务调用额度。

## 已冻结的选择与接口

1. 多个capability匹配时，现有 `ORDER BY created_at` 的相同时刻顺序不稳定。
   明确 `created_at,id` 的稳定首个匹配，不因耗尽或approval而自动跳到另一个grant。
   每个新grant是独立的管理员授权，可能改变排序和选择；不宣称所有grant共享总额度，
   不保证新grant永远排在旧grant后面，也不重置旧grant已有的计数。
2. 历史零值/负值/超范围值不能自动变成无限额度。读取需严格检查，异常值失败关闭；
   保留历史便于管理员修正，不用迁移“猜测”原授权意图。原有有限配置此前未生效，升级说明须明确行为变化。
   ID、时间、工具模式、资源约束和审批JSON也须严格解码，不能把损坏的约束或审批默认为空。

policy的 `Authorize` / `CapabilityStore` 增加 `admit_execution(principal, intent, context)`，
context明确区分 `Tool(&ToolContract)` 与 `Proxy`。成功返回已提交的允许Decision；
拒绝返回 `ExecutionDenied { error, capability_id }`，使超额审计保留授权归属。
调用方不传limit、窗口、计数或当前时间。共享纯策略求值接收显式数据库时间；
只读发现继续使用原只读接口，调用执行只信任admission返回的Decision。
资源语义沿用现有规则：Tool检查其contract声明的resource_binding对应约束；Proxy依赖rule的方法/路径规则，
本切片不新增Proxy的capability resource_constraints语言。所有持久JSON仍严格解码，损坏记录不作空值处理。
数据库时钟使用独立view，不与DPoP测试时钟耦合；秒级时间将期限向下取整，宁可提前不足一秒拒绝，不延后准入。
同一workspace的准入会串行化，这是首版正确性边界，尚无生产吞吐验收。

## 竖切顺序与验收

1. 一个公开proxy测试先复现有限额度不生效，再实现该路径的最小事务消费。
2. SQLite和真实PG的独立池/进程并发：额度N最多N次准入，超额不得开始broker或上游请求。
3. 证明窗口切换、共享范围、不同capability隔离、锁等待跨期限/窗口、DB故障和回拨语义。
4. 接入MCP共用执行入口，验证Direct/Discovery执行同计数，而发现/列表不扣；approval拒绝不扣。
5. API返回和UI显式输入/展示有限或无限额度，非法值在持久化前拒绝；真实浏览器与HTTP闭环。
6. 冻结后执行统一检查，按实际证据更新P2-03。Approval状态机和policy version仍是独立缺口。

未来capability更新/撤销/版本发布必须复用同一锁边界，明确是否延续窗口用量，不能靠切版本规避额度。
此计划不代表整个quota/approval/policy治理已经完成，也不替代全局DoS、并发上限和生产负载验收。

## 检查点29统一出口

冻结Rust源码后，`cargo test --workspace --locked --offline --quiet` exit0：
79个suite合计 **432 passed、0 failed、69 ignored**。
格式、全targets严格Clippy、credential无默认feature构建和server正常依赖检查均通过。
正常依赖无Plugin SDK、应用插件或opensrv-mysql。日志前缀为 `/tmp/veilway-checkpoint29-`，
完整汇总见 [原生连接运行说明](84-native-connection-operations.md)。

另有SQLite8项和真实PG10项仓库合同、包含真实PG取消的MCP6项、proxy15项、管理API2项，
以及Web51单测、17项fixture Chromium和最终二进制的3项真实Chromium通过。
SQLite和PG各自的两个Rust进程TLS闭环均证明额度3下8次fresh-proof并发请求仅执行3次、其余5次限流。
分层统计与工作区统计重叠，不相加；默认ignored不当作实跑。

实际首轮失败及修复、命令和边界分别见 [仓库](40-capability-quota-persistence-verification.md)、
[Web](41-capability-quota-web-verification.md)和[执行入口](42-capability-quota-transport-verification.md)。
本轮未重建产品镜像或运行远程CI；历史runtime预检波动与russh future-incompatibility仍未关闭。
后续按 [生命周期计划](43-capability-lifecycle-plan.md) 先实现同一grant的幂等撤销。
