# Capability幂等撤销：公开执行入口与管理审计

日期：2026-10-09。状态：检查点30实施中，尚未验收。
合同见 [生命周期计划](43-capability-lifecycle-plan.md) 和 [ADR-0009](adr/0009-capability-revocation.md)。

## 首个真实HTTP红灯

`administrator_revocation_stops_new_proxy_admission_and_keeps_target_history`
通过管理API建立唯一额度2的proxy grant、真实JWT/DPoP session及loopback上游。
先成功执行一次，然后请求管理员撤销；同一DB分钟内应还能剩下一次预算，
因此撤销后旧session的fresh-proof请求必须由撤销状态拒绝，上游总次数保持1。
合同还要求重复撤销204、原grant及首次撤销时间保留、目标事件可归属管理员和服务器request ID。

```sh
cargo test -p veilway-transport --test proxy_flow administrator_revocation_stops_new_proxy_admission_and_keeps_target_history --locked --offline -- --exact
```

实际退出101：首次撤销请求得到404，预期204；日志
`/tmp/veilway-checkpoint30-revoke-http-red.log`。
这证明当前撤销路由缺失，不声称已经复现“撤销成功后继续放行”。
首轮只证明缺失路由；随后执行结果如下。

## 首条绿色与管理接线

最小实现后，同一命令实际exit0，1 passed、0 failed，0.14秒：
`/tmp/veilway-checkpoint30-revoke-http-green.log`。
撤销路由及事件查询均进入既有管理员guard；认证、CSRF和前置管理审计成功后，
guard仅传递可信actor及服务器request ID，未传递token/hash或采用客户端身份字段。
create/list响应明确返回RFC3339 `revoked_at` 或null；撤销提交后通知本实例catalog。
POST未知/跨workspace目标返回404；事件GET对未知/跨workspace目标统一返回空数组，
查询默认50条，存储限制1–200，不通过查询结果暴露目标归属。

## MCP发现与缓存调用

核心catalog和插件catalog各自的可见面过滤均排除已撤销grant。
`mcp_revocation::` 两项合同实际exit0，2 passed、0 failed、0 ignored，0.50秒：
`/tmp/veilway-checkpoint30-mcp-revocation.log`。

```sh
cargo test -p veilway-transport --test http_api mcp_revocation:: --locked --offline
```

唯一授权撤销后，同一旧session的核心/插件Direct列表、Discovery搜索和指南均不再暴露动作；
缓存的Direct调用及nested execute_action仍在执行准入得到CAPABILITY_DENIED，插件保持healthy。
另一条独立重叠授权仍可执行，成功审计归属剩余grant；不宣称撤销一个grant会关闭所有授权。
这两项为最小实现后的首次绿色回归，不另称红灯。

认证/CSRF/隔离、目标审计故障、两库矩阵、最新二进制的真实浏览器和TLS双进程合同尚待执行。
本地TLS脚本已扩展为：额度2先调用一次、管理员撤销、两个网关分别拒绝fresh proof，
上游增量仅1，并验证重复撤销和目标事件。当前只通过Node语法检查，不能视作运行通过。
