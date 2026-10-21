# Capability幂等撤销：Web验证

日期：2026-10-09。检查点30的Web子项；已完成DOM和fixture Chromium出口，真实服务闭环待新binary。
合同见 [43](43-capability-lifecycle-plan.md) 和 [ADR-0009](adr/0009-capability-revocation.md)。

## 用户可见行为

管理列表保留全部capability历史，显示具体grant ID、工具模式、原quota和期限。
`revoked_at`非null的行显示 `Revoked` 和服务器返回的撤销时间，撤销按钮消失；
null只表示未撤销，不标为Active，也不据此声称当前请求仍获授权。
新建请求没有新增撤销字段；create/list响应DTO增加必填nullable `revoked_at`，
创建响应和既有fixture明确返回null。

管理员通过 `Revoke` 打开复用的原生BaseModal，确认中显示具体ID和工具模式，
明确其他grant仍可能允许执行、已准入请求仍可能完成，且没有恢复接口。
取消不发送请求；确认发送 `POST /api/v1/workspaces/{slug}/capabilities/{id}/revoke`。
既有认证/CSRF和204处理继续由共享API client提供。

204后只刷新capabilities，不重载整页或清空Agent/授予表单；时间从服务器列表取得，
不在浏览器生成。POST和随后的GET期间，capability创建与撤销互斥，重复点击只产生一次POST。
workspace切换同步关闭确认、重置pending；迟到的POST或GET结果均不能进入新workspace。
响应不确定时提示可安全重试同一撤销，不把网络错误解释为保证未提交。

若204成功但历史GET失败，明确显示“Grant revoked, but its history could not be refreshed”，
隐藏旧列表状态，暂时禁用新的grant操作并提供 `Refresh history`；该操作只重试GET，
不再次撤销、不伪造撤销时间。成功刷新后恢复历史与操作。

## 实际 red → green

1. `tests/unit/capability-revoke.test.ts` 首条DOM→公开HTTP seam测试要求找到具体grant的
   `Revoke` 按钮，旧页面实际失败为undefined（1 failed、exit1）：
   `/tmp/veilway-checkpoint30-web-revoke-red.log`。
   最小接线后同条1 passed、exit0：`/tmp/veilway-checkpoint30-web-revoke-green.log`。
   合同通过确认→204→列表刷新验证相同ID/模式/quota保留、服务器时间显示、撤销按钮消失。
2. 网络响应不确定时，初版文案为“Could not revoke the grant”，未明确事实可能已经提交。
   独立测试实际失败后改为“Could not confirm revocation. Retrying is safe.”，
   同一确认可重试并取得服务端历史。日志：
   `/tmp/veilway-checkpoint30-web-retry-red.log` → `/tmp/veilway-checkpoint30-web-retry-green.log`。
   这是错误表达合同的红灯，不宣称发现服务端撤销缺陷。
3. 204后GET503初版只显示通用503，不能区分已完成撤销与刷新失败。
   实际红灯后分别处理这两个结果；隐藏旧状态，提供只重试GET的恢复操作。
   日志：`/tmp/veilway-checkpoint30-web-refresh-red.log` →
   `/tmp/veilway-checkpoint30-web-refresh-green.log`。

其余合同逐条加入时首次即绿色，作为回归覆盖而不声称额外red：取消零POST，
pending防重复且保留其他表单输入，迟到POST跨workspace，迟到历史GET跨workspace，
撤销历史与未撤销但已过期记录均保留且不误标Active。新增撤销DOM测试共8项。

## 已完成Web出口

所有命令在仓库根执行，均exit0：

| 命令 | 实际结果 | 日志 |
| --- | --- | --- |
| `pnpm --dir web format:check` | Prettier通过 | `/tmp/veilway-checkpoint30-web-format.log` |
| `pnpm --dir web lint` | ESLint通过 | `/tmp/veilway-checkpoint30-web-lint.log` |
| `pnpm --dir web typecheck` | vue-tsc通过 | `/tmp/veilway-checkpoint30-web-types.log` |
| `pnpm --dir web test` | 6 files / 59 passed，新增撤销8 | `/tmp/veilway-checkpoint30-web-unit.log` |
| `pnpm --dir web test:e2e` | 18 fixture Chromium passed，4.9秒，新增撤销1 | `/tmp/veilway-checkpoint30-web-browser.log` |
| `pnpm --dir web build` | vue-tsc和Vite成功 | `/tmp/veilway-checkpoint30-web-build.log` |

新增fixture浏览器合同通过取消、明确ID/模式确认、pending状态、204后刷新、重载历史，
并保留另一个相同工具模式grant的撤销操作。独立首跑1 passed、2.3秒、exit0：
`/tmp/veilway-checkpoint30-web-browser-revoke.log`。
上述fixture使用受控HTTP响应，不证明实际Rust服务端撤销已经执行。

## 真实服务闭环：待最终binary

已准备 `web/tests/live/capability-revoke.spec.ts`，尚未运行，不声明通过。
它使用自有临时SQLite、真实Rust网关、真实Chromium及独立Node上游：
浏览器创建唯一quota=2 grant并检查create响应为null；已有Agent session先执行一次200；
浏览器确认撤销204，公开管理API重复撤销仍204且列表首次时间不变；
同一session使用fresh DPoP proof重试业务应403，上游总调用数仍1；
重载浏览器后保留相同ID、quota、期限和服务器撤销时间。
未操纵配额或认证数据库时间，没有读取内部表作为结果。

闭环使用显式DEV_MODE和loopback HTTP，结束清理自有进程、监听和目录。
生产TLS/双网关证据由独立gateway-live脚本取得；不可变版本、发布和完整Approval状态机仍未由本子项完成。
