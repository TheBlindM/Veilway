# Capability生命周期：后续切片计划

> PostgreSQL 控制面存储相关段落已过时，见 [ADR-0023](adr/0023-sqlite-storage-and-proxy-boundary.md)。当前只维护 SQLite；旧 PostgreSQL 迁移、双库契约和实库验收要求不再适用，上游 PostgreSQL 原生代理继续保留。

日期：2026-10-09。状态：**检查点30幂等撤销实施中；版本发布及审批仍仅为计划**。

本计划承接 P2-05 的 policy versioning/publish/revoke，以及 P2-03 尚缺的完整审批。
检查点29的分钟配额已完成统一出口；撤销以 [ADR-0009](adr/0009-capability-revocation.md) 为冻结合同，
首条HTTP缺失路由已红→绿，MCP发现与缓存调用2项也已通过；见
[传输层记录](45-capability-revocation-transport-verification.md)。两库矩阵和统一出口仍在进行，尚无撤销完成声明。
实施顺序为：**幂等撤销 → 不可变版本及原子发布 → 绑定输入和版本的审批**，分别取得公开合同证据。
不把三项合并成一次完整治理重构。

依据：[原生连接运行说明](84-native-connection-operations.md)、[架构](03-architecture-design.md)、
[MCP设计](05-mcp-design.md)、[领域词汇](../CONTEXT.md)、
[分钟配额合同](39-capability-quota-plan.md)及[ADR-0008](adr/0008-capability-minute-quota.md)。

## 当前缺口

- Capability仅有创建和列表API。创建立即生效，授权记录没有撤销状态、版本、草稿或发布指针。
  domain、数据库及求值器当前依赖主体、动作、资源和到期时间判断授权。
- 创建已复用workspace锁；执行准入遵循workspace → 选中capability → usage，
  全部锁等待后使用数据库时间复核并提交。新生命周期操作必须沿用该边界。
- `approval_required`只会让请求返回 `APPROVAL_REQUIRED`；不存在Approval实体、批准记录、
  输入绑定、批准期限或一次性消费。它是执行前拒绝门禁，不是完整审批状态机。
- 执行审计已有Capability ID、contract version、输入hash及结果，但没有policy revision或approval ID。
  管理员认证审计已有actor、route、method、request ID和结果；缺少目标grant及前后版本，
  不能单凭路由审计重建一次策略变更。
- catalog revision表达可见Tool Contract及插件provenance，不是执行授权或policy version。
  JWT/MCP session也不应固化旧Capability快照来绕过调用时重新准入。

## 第一条切片：同一grant的幂等撤销

建议公开接口：

```text
POST /api/v1/workspaces/{slug}/capabilities/{capability_id}/revoke
  → 204；重复撤销仍成功
```

仅使用已有管理员认证、CSRF及管理准入机制，不新增Agent撤销权限或角色体系。
所有查找及更新同时绑定workspace和capability ID；不存在及跨workspace目标均不泄露其真实归属。
管理列表显示撤销状态与撤销时间，仍能查看历史授权。

撤销为单向持久状态，不通过改写expiry模拟，不硬删除grant。
保留原ID、created_at、约束和usage行；重复请求不改变首次撤销时间。
迁移保留既有授权和计数，新增状态与时间组合须严格解码，损坏记录失败关闭。
记录可归属到管理员、workspace、grant及request ID的撤销证据，不能只留下通用路由日志。

审计拟复用 `admin_auth_events`，新增可选workspace/capability目标字段；保留已有
`management.authorized/completed`。guard在认证、CSRF和前置审计成功后传递安全的
`AdminMutationContext`（issuer、subject、可选session ID、服务器生成的request ID、method和route template），
不传递token hash，不接受客户端构造actor。存储层共用连接级事件插入函数，撤销与
`capability.revoked`在同一事务提交；事件写入失败一起回滚，不能在事务内嵌套调用连接池写入。
重复撤销记录明确的noop事件并保留首次撤销时间。后置管理完成审计失败仍保持已经提交的成功响应。
事件时间来自数据库，须与既有登录事件的主机时间校验分离，避免误用“主机现在+30秒”的上限。
后续版本发布可在同一模型补充前后revision标识；本段的撤销审计正在实施，版本审计仍待后续切片。

事务先锁workspace，再锁该workspace内的capability；若需访问usage，仍按原顺序加锁。
撤销时间来自锁等待结束后的数据库时间。撤销状态成功提交之后，后续执行准入排除该grant；
只读发现也排除已撤销授权，提交后通知本实例的catalog变更。
数据面必须直接复核数据库状态，不能依赖缓存或SSE通知及时到达。

这只撤销指定grant。其他独立grant仍可能授予相同动作，不能宣称一次撤销关闭所有重叠授权。
同一grant不提供重新启用；管理员需要重新授权时创建新grant，其预算与原grant独立。

### 首个公开红灯

1. 通过管理API创建唯一proxy grant，固定数据库分钟，额度2。
2. 真实JWT/DPoP调用成功一次，loopback上游收到一次请求。
3. 管理员调用撤销接口，再重复撤销；管理列表显示已撤销。
4. 同一旧session使用fresh proof再次调用，预期403，上游总计仍为1。

当前首次失败预计是撤销接口不存在，而不是“撤销成功后仍放行”；证据必须如实区分。
首条绿色之后，再逐条补SQLite/真实PG并发、跨workspace、DB故障和旧schema升级合同。
MCP缓存过的Direct/Discovery动作在撤销后也必须通过调用时准入拒绝，不能只验证列表隐藏。

## 第二条切片：不可变版本及原子发布

先定义两个不同概念：稳定Capability ID表示一个grant及其共享预算；不可变revision表示该grant的一份授权配置。
不把每次发布实现为创建新grant。本文建议先做grant级revision，不宣称已实现整个workspace策略集合的原子快照发布。

建议接口形状：

```text
create_revision(workspace, capability_id, configuration) → draft_revision
publish_revision(workspace, capability_id, revision, expected_current_revision)
  → current_revision
```

草稿不授予能力。发布验证完整持久配置，并在同一workspace锁事务内检查预期当前版本、切换有效版本、
保存目标和前后版本的生命周期证据；过期的并发编辑请求返回冲突。
发布后的revision不可原位修改。回滚通过新的明确发布操作完成，不修改历史或降低版本序列。
已撤销grant不能被发布或回滚恢复。

执行候选、选中grant的锁后复核和只读发现都使用当前有效且未撤销的版本。
`Decision`、`ExecutionDenied`及审计携带锁内取得的精确revision；不能执行完后再查询当前版本，
否则可能把旧授权执行归到新策略。管理API应能返回供审阅的完整安全配置及版本，不能只显示工具模式和quota。

### 额度延续

- usage继续以稳定Capability ID为键。发布、回滚、撤销不删除或清空usage，也不改变created_at来调整选择次序。
- 同一分钟已耗尽额度的grant，发布一个新revision后仍须返回429，直到数据库分钟切换。
  这是本切片的首个公开额度连续性合同；同时验证草稿未发布前不改变有效授权。
- 最小发布切片保持该grant的quota值不变。当前无限额度期间不记录业务用量，
  因而有限与无限切换不能未经定义就宣称完整延续该分钟的总调用数。
- 未来若开放有限额度修改，必须另立公开合同：保留已用次数，降低到已用次数以下即拒绝本窗口剩余调用，
  提高额度只增加相对于已用次数的剩余量；有限与无限切换的生效和核算范围须单独明确。
- 新建grant是独立管理员授权，可能改变稳定首个匹配选择并带有独立预算；
  它不重置旧grant计数，也不构成所有grant共享的总预算。

## 第三条切片：绑定输入和版本的审批

> **2026-10-19 范围决策**：该切片整体不纳入当前范围，见 [ADR-0016](adr/0016-no-unified-approval-idempotency.md)。以下内容保留为未来设计参考，不代表已排期或已实现。

Approval是对已授权Invocation的显式放行，不创建Capability、不扩大资源范围，也不绕过quota或撤销。
MCP设计中的approval ticket未把完整policy管理产品列为硬依赖；
理论上可绑定不可变grant或精确配置digest。但在允许策略更新后，先确立revision可避免
“批准旧输入/旧授权，却按新策略执行”的混淆，并提供稳定审计归属。
因此先完成所需版本身份与准入边界，无需等待全部治理UI、批量发布或历史比较功能。

最小审批绑定至少包括workspace、明确的主体/session或run范围、Capability ID、revision、动作、
Tool Contract版本、规范化输入hash和数据库过期时间。插件实现变化若会改变动作语义，也须纳入绑定。
先冻结主体绑定范围；不能默认为同workspace任意Agent均可消费。

公开流程从一个固定动作开始：返回带安全摘要的 `APPROVAL_REQUIRED`，管理员批准，
Agent以稳定invocation/idempotency标识和fresh proof重试。摘要不含secret或未脱敏原始payload。
执行时重新检查当前授权、撤销、期限、输入及版本；版本变化使旧Approval失效，不能自动迁移批准。

审批消费、执行占位和quota扣减应在同一准入事务内提交。新增approval/idempotency行锁须有固定顺序，
保持workspace → capability → usage这一既有顺序，并在所有后续锁等待后复核数据库时间。
未批准、过期、拒绝或绑定不符不扣业务额度；已提交准入后的失败或取消不退款。
重复请求不能再次消费同一批准或重复扣额；外部副作用结果不确定时不能宣称普遍exactly-once。

## 共同并发和交付边界

撤销、发布与执行准入以workspace锁串行化，按实际事务顺序决定哪份授权生效。
已提交准入的执行可能在撤销响应之后完成；这与“撤销提交后的新准入拒绝”不同，
本阶段不同时实现connector lease撤销、同步中断或补偿。
锁等待中取消可回滚尚未提交的准入；取消与已发出的commit仍有竞态，不能承诺始终退款。

保留数据库时间水位、锁后复核、严格解码和DB错误失败关闭。
身份准入与业务准入仍为独立事务，不在quota事务里嵌套DPoP/session事务。
发布/撤销通知在提交后发出，失联或遗漏通知不能使旧策略继续授权；
跨实例SSE即时通知属于独立传播合同，不靠单实例事件验证作承诺。

旧网关不认识新增撤销/版本语义，不能与新版本混跑后宣称统一强制执行。
具体迁移与部署顺序须在对应切片中验证；默认沿用先停旧网关、迁移、只启动新版本的边界。
每条切片分别保留公开红绿、仓库并发/故障、管理面和统一出口证据。
各切片的完成状态以独立验收记录为准，P2-03/P2-05的未完成项继续开放。
