# Capability分钟配额：公开执行入口验证

> PostgreSQL 控制面存储相关段落已过时，见 [ADR-0023](adr/0023-sqlite-storage-and-proxy-boundary.md)。旧 PostgreSQL schema、双库契约、Docker fixture 和显式启用命令仅为历史记录，不作为当前运行指引或验收门禁。当前只维护 SQLite，上游 PostgreSQL 原生代理不受影响。

日期：2026-10-09。检查点29已完成本地统一验收；汇总见任务计划检查点29。
合同见 [39](39-capability-quota-plan.md) 与 [ADR-0008](adr/0008-capability-minute-quota.md)。

## 首个公开HTTP红灯

`proxy_enforces_the_administrator_granted_minute_quota` 通过管理API创建唯一的
`proxy.gh` capability并设置 `rate_limit_per_minute=1`，使用真实JWT/DPoP准入，
两次请求各带新proof。临时SQLite独立quota clock固定在同一DB分钟，不改DPoP时钟。
测试要求第一次200、第二次429 / RATE_LIMITED，真实loopback上游仅收到一次请求。

原产品代码实际返回 `[200,200]`，测试失败退出101：

```sh
cargo test -p veilway-transport --test proxy_flow proxy_enforces_the_administrator_granted_minute_quota --locked --offline -- --exact
```

日志：`/tmp/veilway-checkpoint29-proxy-quota-red.log`。
没有在原有无限grant后追加有限grant；fixture通过公开管理API创建该唯一授权，避免测错选择来源。

完成proxy准入接线后，同一首条用例实际通过（1 passed，exit0）：
`/tmp/veilway-checkpoint29-proxy-quota-green.log`。

## Proxy拒绝与执行失败

后续添加两条回归覆盖，首次执行即为绿色，不作为新的红灯证据：

- `proxy_rule_rejections_do_not_spend_the_capability_quota`：有限额度1下，
  先拒绝非法method/path，随后仍可执行一次；下一次429，上游实际仅收到一次请求。
- `proxy_upstream_and_projection_failures_do_not_refund_quota`：分别令上游返回503，
  或返回实际注入凭据触发响应投影拒绝502；随后带fresh DPoP proof重试业务均429，
  上游仍仅收到首次已准入请求，证明失败不退额。

首条配额用例同时核对审计：超额为 `Denied`、`decision_allow=false`，保留选中capability ID。
完整proxy集实际通过（15 passed，exit0），日志：
`/tmp/veilway-checkpoint29-proxy-contract.log`。

```sh
cargo test -p veilway-transport --test proxy_flow --locked --offline
```

## MCP共用执行入口

`mcp_quota::direct_and_discovery_share_quota_while_readonly_discovery_is_free`
通过公开管理API创建唯一的有限grant（每分钟2次），通过真实JWT/DPoP helper访问 `/mcp`。
独立quota clock固定在同一分钟，DPoP时钟不改。先执行 `tools/list`、
`search_actions` 与 `get_action_guide`，随后Direct `tools/call` 与Discovery
`tools/call execute_action`各成功一次，最后以兼容的 `execute_action` 方法请求第三次执行。

修改gateway前，第三次仍返回正常customer结果和 `isError=false`，实际红灯退出101：
`/tmp/veilway-checkpoint29-mcp-quota-red.log`。

`call_inner`现在于contract/static schema校验后调用一次数据库 `admit_execution`，
共用入口不再依赖本机时间的只读authorization/approval门禁。
同一用例修改后实际通过（1 passed，exit0），日志：
`/tmp/veilway-checkpoint29-mcp-quota-green.log`。

```sh
cargo test -p veilway-transport --test http_api mcp_quota::direct_and_discovery_share_quota_while_readonly_discovery_is_free --locked --offline -- --exact
```

此用例证明：发现/列表/指南不扣业务额度，两种执行面各扣一次且共享同一grant，
第三次HTTP仍为200、工具结果为 `isError=true` / `RATE_LIMITED`。
公开审计仅出现两条成功业务调用和一条拒绝，拒绝保留选中的 `capability_id`，
`status=denied`、`decision_allow=false`。`decision_allow`表示已提交的执行准入是否成功返回给gateway；
选中过grant的事实单独由 `capability_id`表达。准入的内部故障记Error，配额或审批拒绝记Denied。

本小节记录共用执行入口合同；补充的拒绝、失败、数据库故障和取消证据见下文。
这些定向合同不替代整个配额检查点的统一出口。

## MCP拒绝、执行失败与数据库故障

新增四条公开HTTP回归首次执行即绿色，不作为新的缺陷红灯证据：

- `static_contract_and_schema_rejections_do_not_spend_quota`：同一额度1的grant下，
  未知contract、retired contract和含未知字段的输入分别拒绝，executor计数保持0；
  随后合法调用成功一次，下一次 `RATE_LIMITED`，executor总计1。拒绝审计为Denied，
  `decision_allow=false`，静态拒绝发生于选中Capability之前。
- `approval_rejection_leaves_the_same_grants_quota_for_an_allowed_action`：同一grant同时覆盖
  需要审批的fixture contract与普通customer action。前者返回 `APPROVAL_REQUIRED`，
  executor为0；未新增或修改grant，后者仍可消费唯一额度，下一次超额。
  审批拒绝保留Capability ID、Denied及 `decision_allow=false`。
- `executor_failure_does_not_refund_the_admitted_quota`：合法的 `cust_missing` 输入进入
  原有FixedActionExecutor与mock provider，返回 `RESOURCE_NOT_FOUND`；审计为Error，
  `decision_allow=true`且保留Capability ID。fresh proof随后请求有效customer仍 `RATE_LIMITED`，
  executor总计保持1，证明执行失败不退已准入额度。
- `quota_database_failures_block_execution_and_preserve_the_budget`：分别删除独立quota clock view、
  用SQLite trigger拒绝usage更新，公开调用均返回 `INTERNAL` 工具错误，executor为0，
  审计为Error且 `decision_allow=false`。usage写失败保留已选中的Capability ID。
  移除故障后，同一grant可成功执行一次，下一次超额；没有读取内部计数表代替行为断言。

这些测试通过真实JWT/DPoP、Axum HTTP路由、策略和数据库准入执行。
计数器位于executor seam，仅包裹并委托原有PluginAware/FixedActionExecutor；
credential provider仍为mock，不称为真实业务上游端到端验证。
SQL仅用于固定quota clock、注入/恢复数据库故障；额外contract通过公开repository seam设置。

最终合跑包含上述四条、Direct/Discovery共享合同和显式启用的真实PG取消合同，
实际结果为 **6 passed、0 failed、0 ignored，exit0，1.72秒**：
`/tmp/veilway-checkpoint29-mcp-quota-final.log`。
该数量包含前文已记录的用例，不能相加当作独立测试总数。

```sh
cargo test -p veilway-transport --test http_api mcp_quota:: --locked --offline -- --include-ignored
```

## MCP等待数据库准入时取消

`mcp_quota::postgres_cancellation_while_waiting_for_quota_preserves_the_budget`
复用测试自有、镜像digest固定的临时PostgreSQL（`--pull=never`），默认ignored，需显式启用。
业务通过公开管理/MCP HTTP和真实JWT/DPoP执行；SQL仅用于持有workspace锁和
`pg_stat_activity` / `pg_blocking_pids`等待屏障，确认调用已进入quota锁等待后才发送同session取消通知。
结果通过HTTP响应、下一次业务调用和公开审计验证，不靠读取内部计数表代替业务断言。

修改前，取消通知和原调用都返回202且无JSON-RPC响应，但释放锁后，下一次fresh-proof调用
返回 `RATE_LIMITED`，证明等待中的已取消调用仍占用了唯一额度。
真实红灯退出101，日志：`/tmp/veilway-checkpoint29-mcp-cancel-quota-red.log`。

`call_inner`现以biased `tokio::select!`同时等待取消与admission结果；
取消优先，drop仍等待锁的admission future，使未提交事务回滚。
取消沿用 `Error` / `INVOCATION_CANCELLED`审计且不返回JSON-RPC结果，
此等待场景 `decision_allow=false`，下一次正常调用仍可用额度1执行。

该PG合同与原Direct/Discovery合同合跑实际通过（2 passed，exit0）：
`/tmp/veilway-checkpoint29-mcp-cancel-quota-green.log`。

```sh
cargo test -p veilway-transport --test http_api mcp_quota::postgres_cancellation_while_waiting_for_quota_preserves_the_budget --locked --offline -- --exact --ignored
cargo test -p veilway-transport --test http_api mcp_quota:: --locked --offline -- --include-ignored
```

此合同证明锁等待、尚未到commit时的取消不扣额度。取消与已经发出的commit存在竞态，
数据库可能已经消费，而gateway尚未收到成功结果；本实现不声称取消始终退款，
已提交准入后的取消仍沿用不退款规则。

## 两个真实Rust进程与校验TLS的配额闭环

`tools/agent-dpop-client/test/gateway-live.mjs` 保留原有JWT签名、公钥绑定、CLI nonce、
MCP POST/GET、duplicate-proof、client-key撤销和SSE断流合同，另建独立proxy规则与
quota=3的capability。通过校验证书的本地TLS代理，将8个并行fresh-proof业务请求
均分给两个Rust进程；公开HTTP响应和真实上游调用数是结果依据，不读取内部配额表。
仅固定本次自有数据库的独立quota clock，认证和DPoP时钟保持真实时间。

旧检查点28 binary（mtime UTC `2026-10-08T22:24:22.759Z`）的SQLite实际红灯为exit1：
8×200、上游增量8、进程分布[4,4]，未执行quota。
日志 `/tmp/veilway-checkpoint29-quota-tls-sqlite-red.log`。
没有将该旧binary用于PostgreSQL红灯，也不宣称PG有同轮red证据。

新检查点29 binary（mtime UTC `2026-10-08T23:39:05.762Z`）分别通过以下两次独立运行，均exit0：

```sh
VEILWAY_SERVER_BIN=/Volumes/NewSSD/IdeaProjects/Veilway/target/debug/veilway-server node tools/agent-dpop-client/test/gateway-live.mjs
VEILWAY_LIVE_POSTGRES=1 VEILWAY_SERVER_BIN=/Volumes/NewSSD/IdeaProjects/Veilway/target/debug/veilway-server node tools/agent-dpop-client/test/gateway-live.mjs
```

| 共享存储 | 实际并发响应 | 上游增量 | 两进程收到请求 | 证据 |
| --- | --- | --- | --- | --- |
| 自有临时SQLite | 3×200、5×429 / RATE_LIMITED | 3 | [4,4] | `/tmp/veilway-checkpoint29-quota-tls-sqlite-green.log` |
| 自有临时PostgreSQL | 3×200、5×429 / RATE_LIMITED | 3 | [4,4] | `/tmp/veilway-checkpoint29-quota-tls-postgres-green.log` |

两次同时保留原有identity/replay/revocation/SSE合同通过，最终上游总调用数5
（原业务1、相同proof竞争成功1、配额准入3）；上游只收到注入凭据，不收到Agent认证信息。
PostgreSQL使用预先缓存的固定digest镜像，`--pull=never`、loopback绑定和本次独占owner标签，
在持久化PG矩阵结束后串行运行。两次脚本均完成自有进程、监听和目录清理；
最终 `docker ps -a --filter label=dev.veilway.agent-live-owner` 为空。
此证据覆盖同机两个真实网关共享存储及校验TLS，不代表生产多主机时钟、吞吐或可用性验收。
