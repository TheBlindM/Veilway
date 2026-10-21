# Capability 分钟配额：Web 验证

日期：2026-10-09。检查点29的 Web 子项。合同见 [39](39-capability-quota-plan.md) 和 [ADR-0008](adr/0008-capability-minute-quota.md)。

## 用户可见行为

Workspace 的 Capabilities 表单增加 `Calls per minute`。空白明确提交
`rate_limit_per_minute: null`（无限）；其他输入必须为十进制整数1至4294967295。
零、负数、小数、越界、NaN、Infinity、指数与带符号表示均在请求前拒绝；
不把非法值或浏览器数字输入的归一化结果当成无限额度。
列表从API响应显示 `Quota: Unlimited` 或具体每分钟调用数。
文案明确这是UTC固定分钟，同一grant的动作、Agent和session共享额度；发现与列表不消费。

切换workspace清空配额及校验错误。沿用现有请求版本边界，旧workspace的延迟创建响应
不进入新workspace列表；创建进行中重复提交只发出一次请求。

## 实际 red → green

1. `tests/unit/capability-quota.test.ts` 第一条公开DOM→HTTP测试在旧页面失败：
   不存在 `Calls per minute` 输入。增加输入、范围校验与nullable请求字段后通过。
   `/tmp/veilway-checkpoint29-web-quota-red.log` → `/tmp/veilway-checkpoint29-web-quota-green.log`。
   首次green尝试暴露jsdom未提供dialog.close；按已有Web测试补原生dialog shim后通过，
   没有修改产品dialog或放宽断言。
2. 下一条有限/无限创建与展示测试失败：旧列表只有工具模式与期限，没有quota。
   增加显式quota展示和固定分钟共享范围文案后通过。
   `/tmp/veilway-checkpoint29-web-quota-display-red.log` →
   `/tmp/veilway-checkpoint29-web-quota-display-green.log`。

后续扩充输入边界与workspace切换合同，配额单测共11个通过。
`/tmp/veilway-checkpoint29-web-quota-all.log`。

## 已完成出口

所有命令从仓库根目录执行，均exit0：

| 命令 | 证据 |
| --- | --- |
| `pnpm --dir web format:check` | `/tmp/veilway-checkpoint29-web-format-final.log` |
| `pnpm --dir web lint` | `/tmp/veilway-checkpoint29-web-lint-final.log` |
| `pnpm --dir web typecheck` | `/tmp/veilway-checkpoint29-web-types.log` |
| `pnpm --dir web build`（包含vue-tsc） | `/tmp/veilway-checkpoint29-web-build.log` |
| `pnpm --dir web test` | 5 files / 51 tests passed；`/tmp/veilway-checkpoint29-web-unit.log` |
| `pnpm --dir web test:e2e` | fixture Chromium 17 passed；`/tmp/veilway-checkpoint29-web-browser.log` |

新增fixture浏览器合同覆盖非法输入零HTTP请求、有限/无限grant提交、重载后配额显示。
这些fixture不会证明真实服务端已执行配额。

## 管理 API 公开 HTTP 合同

增加 `CapabilityResponse.rate_limit_per_minute: Option<u32>`，创建与列表响应均
序列化具体数值或明确的 `null`。省略输入字段仍兼容原请求，并返回明确无限值。
没有修改MCP审计字段或其他管理端行为。

`cargo test -p veilway-transport --test http_api capability_quota_roundtrips_finite_and_explicit_unlimited_in_admin_responses --locked --offline`
先在旧响应失败：`get("rate_limit_per_minute")` 得到 `None`，期望 `Some(1)`。
补响应字段及两处映射后，同条测试1 passed、exit0。
日志：`/tmp/veilway-checkpoint29-api-quota-red.log` →
`/tmp/veilway-checkpoint29-api-quota-green.log`。

随后 `cargo test -p veilway-transport --test http_api capability_quota_api --locked --offline`
共2 passed、exit0，日志 `/tmp/veilway-checkpoint29-api-quota-contract.log`。
包含1、4294967295、显式null、省略字段的创建/列表roundtrip；零值返回
400 / `VALIDATION_FAILED`，负数、小数、4294967296由JSON类型边界返回422，
所有非法输入后公开列表仍为空。零值拒绝此前已由存储层实现，此项属于回归验证，
不宣称另一次red。

## 真实服务闭环

最终 `cargo build -p veilway-server --locked --offline` 产出的标准binary
（mtime UTC `2026-10-08T23:39:05.762Z`）实际通过全部3项真实Chromium：
管理员OIDC授权、cookie恢复、CSRF变更及退出；client-key轮换/撤销与MCP session失效；
新增的浏览器配额授予和执行。结果3 passed、3.3秒、exit0，日志：
`/tmp/veilway-checkpoint29-web-live-rerun.log`。

```sh
VEILWAY_SERVER_BIN=/Volumes/NewSSD/IdeaProjects/Veilway/target/debug/veilway-server pnpm --dir web test:e2e:live
```

首轮真实执行为2 passed、1 failed（exit1），保留于
`/tmp/veilway-checkpoint29-web-live-final.log`，不能由文件名误判为绿色。
新增fixture用 `getByLabel('Tool patterns', { exact: true })` 忽略了label中的必填星号，
导致等待120秒超时。实际可访问名称为 `textbox "Tool patterns"`（星号为aria-hidden）；
仅将fixture定位器改为严格的role/name匹配，产品没有改动，随后上述3项全通过。
修正后单文件Prettier、ESLint与完整typecheck均exit0，日志分别为
`/tmp/veilway-checkpoint29-web-live-format.log`、
`/tmp/veilway-checkpoint29-web-live-lint.log`、
`/tmp/veilway-checkpoint29-web-live-types.log`。

`web/tests/live/capability-quota.spec.ts` 启动自有临时SQLite、Rust网关和Node loopback上游，
由真实浏览器创建quota=1与空白无限grant；重载验证列表；两个Agent/session共享有限grant，
第二次执行429且上游调用不增加，无限grant两次执行均成功。DPoP每次HTTP使用新proof。
只将自有数据库的独立 `capability_quota_clock` view固定为当前秒，避免真实分钟边界不确定性；
Agent认证时钟不变，SQLite busy等待最多1秒。已验证上游只收到代理凭据，结束清理进程、监听和目录。

此闭环采用显式DEV_MODE和loopback HTTP；不代表生产TLS、双网关或负载验收。
