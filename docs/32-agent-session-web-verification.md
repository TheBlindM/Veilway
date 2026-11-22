# Agent Session 入口权限与 key 页面验收

日期：2026-10-09。范围：client key 页面、公开管理 API 客户端、浏览器 fixture，
以及真实 Rust 网关的两项 Chromium 闭环。本记录不代替工作区全量检查或生产部署验收。
原任务状态仍以[原生连接运行说明](84-native-connection-operations.md)为准。

## 页面与 API 合同

- 页面通过受管理员保护的 `GET /api/v1/session-policy` 读取固定 audience、
  可用入口 scopes 和服务端最长期限。未知/重复/空 scope、空 audience、非法
  TTL 或非法响应结构均显示可重试错误并禁止签发，不回退为全部权限。
- 创建表单显式提交 `scopes` 与 `max_session_ttl_minutes`，保留 `label` 和
  可选 `agent_id`。默认勾选 `mcp:access`、不勾选 `proxy:access`，默认
  15 分钟。期限必须为 1 至服务端上限之间的整数，服务端上限至多 60 分钟。
  用户未选任何入口时不能提交。
- `mcp:access` 表示 MCP 请求和事件流入口，`proxy:access` 表示配置的代理入口。
  页面明确提示 Capability 继续控制具体工具与资源，MCP 入口权限不等于只读权限。
- 服务端拒绝后保留所选 scope 与期限并显示错误，便于用户修正；不自动增加权限
  或静默调整用户输入的期限。实际签发与权限判断仍由服务端执行。
- 列表展示 key 的 `session_policy.audience`、`scopes` 与
  `max_session_ttl_minutes`。历史 `session_policy: null` 明确显示需要重新创建，
  不提供轮换为新权限 key 的入口；仍保留撤销状态与历史信息。
- 轮换确认提示保留 Agent binding、audience、scopes 与期限。创建/轮换的明文仍
  只在当前页面展示一次，不写 storage 或 URL；离开/切换 workspace 清除明文，
  迟到响应不能把旧 workspace 的数据或凭据带入新页面。
- 复选框使用既有 BaseCheckbox。其可访问名称与辅助说明分别关联，键盘 Space
  可以切换选项。保留已有浅色/深色、响应式布局、403 保留登录和 401 过期处理。

## 红绿与 fixture 验证

测试通过公开 DOM 与 HTTP 边界观察结果，不 mock 页面内部方法。

1. 新签发回归最初因页面没有 audience/入口权限表单失败；实现后验证默认值、
   服务端上限和用户选择的 proxy-only 请求正文。
2. 列表回归最初因缺少持久 policy 与 legacy 重建提示失败；实现后同时验证
   audience/scopes/期限展示和 legacy key 无轮换操作。
3. 六类非法服务端 policy 最初未被拒绝，错误结构还触发渲染异常；加入响应校验
   后均阻止签发，刷新为有效 policy 后可恢复。
4. Chromium 发现复选框把辅助说明混入可访问名称；分离名称/描述关联后，精确
   名称选择与键盘切换通过。浏览器还验证空 scope、零/小数/超限/空期限不能提交，
   服务端拒绝后表单选择保留，再按用户修正值重试。

本次全部 Web 单测 **39 passed**；完整 fixture Chromium **16 passed**（4.3 秒）。
包含原有 OIDC 登录恢复/退出、权限与过期、主题、键盘导航，以及 key 一次性明文、
迟到响应、工作区切换、轮换/撤销回归。新增截图后，key Chromium suite
**4 passed**（3.7 秒）。ESLint、Prettier、Vue/TypeScript 和生产 Vite build 均通过。

一次中间浏览器运行在组件文件被格式化写入期间出现页面重置，两项场景失败；
冻结文件后完整 16 项原断言通过。未增加重试、延长断言期限或弱化明文隔离要求。

## 真实 Rust 网关联调

沿用不保存 trace、截图、视频的 live 配置；测试生成临时凭据、数据库和 loopback
监听，并在结束时关闭/等待自己启动的服务及清理临时目录。

本次 `pnpm --dir web test:e2e:live` **2 passed**（2.3 秒）：

- OIDC：独立本地身份服务执行 discovery/JWKS/code exchange/PKCE/RS256，浏览器
  完成管理 cookie 恢复、CSRF 写入与服务端退出。Agent audience 配置不会替代
  管理员的 issuer/subject、origin 和 cookie 边界。
- Client key：真实页面按默认 MCP-only、15 分钟上限创建 key，交换出的 Agent
  Session 可以调用 MCP。固定 `VEILWAY_AGENT_AUDIENCE=https://gateway.test` 与实际 loopback
  origin 不同。创建和轮换响应的 policy 精确一致；两把 key 都拒绝错误 audience
  和扩张为 proxy scope（403），拒绝超过 key 上限的 16 分钟请求（400）。轮换
  使旧 key/派生 session 失效，撤销使替换 key/派生 session 失效；刷新后明文消失。

该 live suite 使用真实 Rust/SQLite 网关，不拦截网关业务 API。OIDC 上游仍是
本地协议 fixture；没有把它作为企业 IdP 或生产 TLS 的证据。

最终仓储解析修复冻结后，使用全工作区编译出的最新服务二进制再次执行 live suite，
**2 passed**（6.1 秒），exit 0；日志 `/tmp/veilway-checkpoint27-browser-live.log`。

## 命令与证据

```sh
pnpm --dir web test
pnpm --dir web lint
pnpm --dir web format:check
pnpm --dir web build
CI=1 pnpm --dir web exec playwright test --retries=0
pnpm --dir web test:e2e:live
```

本地日志位于 `/tmp/veilway-session-scope-web-` 前缀下：
`red1.log` / `green1.log`、`red2.log` / `green2.log`、`red3.log` / `green3.log`、
`unit.log`、`browser.log`、`browser-final.log`、`live.log`、`lint.log`、`fmt.log`
与 `build.log`。`browser-hmr.log` 保留上述中间失败。

已目检 `web/test-results/client-key-policy-light.png`、`client-key-policy-dark.png`
与 `client-key-policy-mobile.png`：新表单在浅色、深色和 375px 宽度下完整可读，
无横向溢出。整卡片截图也保留，表单独立截图避免主滚动容器裁剪较长卡片的下部。
截图只含公开 fixture 值，不含 live 凭据。

本验收不覆盖完整 RBAC、逐工具 scope、JWT/OIDC Agent 身份、sender proof/replay、
生产 HTTPS/反代、跨浏览器与完整辅助技术矩阵。本次没有执行远程 CI 或重建产品镜像；
Rust 全量 gate 由主任务独立记录。
