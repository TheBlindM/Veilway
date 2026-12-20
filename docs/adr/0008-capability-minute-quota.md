# ADR-0008：Capability固定分钟调用配额

> **状态：Superseded by [ADR-0029](0029-open-source-v0-1-native-gateway-boundary.md)** — 命令式业务 `Capability` 分钟调用配额与 `/capabilities*` 接口已随 [ADR-0029](0029-open-source-v0-1-native-gateway-boundary.md) 退役；当前原生协议连接由网关并发连接限额与会话时长预算约束（见 [ADR-0022](0022-native-connection-sessions.md)）。下文仅作第一阶段历史记录保留。

日期：2026-10-09。原始状态：Accepted。承接 P2-03。

## 问题

Capability已持久化 `rate_limit_per_minute`，但调用执行忽略它。
多网关和多session下，进程内计数不能兑现同一授权的共享额度；
在本机时间下选择grant再扣额，会因时钟偏差选中不同授权。

## 决策

额度属于capability，不属于session、Agent或单个action。`None`表示无限，新建零值拒绝；
历史零、负数、溢出和损坏授权记录失败关闭，不自动转为无限。
每次业务执行在数据库事务内重新选择授权、检查审批和期限，再消费一次额度。
仅返回成功并完成提交后，调用方才能开始broker/executor。

数据库按UTC整分钟计数；每个有限capability最多一行当前窗口和已用次数。
锁顺序为workspace → 选中的capability → 用量状态，授权创建遵循相同workspace锁。
全部等待结束后读取数据库时间，并将capability/session期限向下取整到秒比较。
选中grant在后续锁等待中到期时，本次保守拒绝且不扣额，下次新请求重新选择。
session期限取已认证Principal快照，不在quota事务中嵌套DPoP/session事务；
身份准入后撤销仍保留既有在途执行语义，不新增同步取消保证。
每个workspace持久化已提交的时间水位；有效的可控拒绝也推进水位。
回拨、数据库故障和提交失败均拒绝执行，不降级到本地计数。

候选按 `created_at,id` 确定性排序，取首个符合主体、动作、资源及期限的grant。
该grant需要审批或额度耗尽时拒绝，不尝试后续grant。
新grant是独立的管理员授权，可能改变排序；不承诺跨grant总额度，既有计数不会被重置。

Proxy在无网络的规则校验后准入；MCP Direct与Discovery执行共用同一准入路径。
发现、列表、指南及SSE不扣额度。准入后的业务失败、取消、投影拒绝均不退款。
DPoP proof消费与业务额度独立，fresh proof重试是新执行，不能把配额当作业务幂等。
Proxy超额返回429 / `RATE_LIMITED`；MCP沿用工具执行错误，返回 `isError=true`。
拒绝审计保留选中的capability ID。

## 升级和限制

以前保存的有限额度会开始执行，这是可见的行为变化。
升级须先停止全部旧网关，迁移后仅启动新版本；旧版本不扣额，禁止新旧混跑。
本次不迁移或删除历史授权，不猜测无效历史配置的授权意图。

固定窗口允许边界附近短时间约两倍额度，不称滚动窗口。
同一workspace准入串行化，生产吞吐和长锁等待需单独测量。
水位只能约束成功提交的观测，不声称在DB提交失败后记住未提交时间。
未来更新、撤销和policy版本发布须复用锁边界，并明确窗口用量延续。
Approval状态机、跨grant总预算、全局DoS、并发上限及业务幂等仍为独立任务。
