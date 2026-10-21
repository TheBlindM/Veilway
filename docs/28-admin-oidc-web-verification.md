# 管理员 OIDC 前端验证

日期：2026-10-09。范围：管理后台认证发现、bootstrap 兼容、OIDC 浏览器会话与退出。对应管理身份工作，不等同于 Accounts / Groups / 多角色 RBAC 已完成。

## 对外合同与行为

- 页面先读取 `GET /api/v1/auth/config`，再读取 `GET /api/v1/auth/session`。发现响应必须符合显式合同；未知模式、非法会话响应结构、网络失败及超时均显示可重试错误，不把异常当作 bootstrap 模式。正常匿名或过期会话的 `authenticated=false` 响应进入登录页面。
- Bootstrap 登录通过 session 端点验证 bearer；有效令牌仅保存在当前 tab 的 sessionStorage 和内存。OIDC 模式发现后移除遗留 bootstrap 令牌，不显示令牌输入框、不向后台附加 bearer。
- OIDC 以 HttpOnly cookie 恢复管理会话，显示 IdP 返回的管理员显示名（缺失时显示 subject）。登录按钮进入服务端授权码流程；回调由服务端处理，浏览器回到经过校验的应用内相对路径。
- 所有后台 fetch 显式使用 `credentials: 'same-origin'`，JSON API 禁止跟随重定向。CSRF 值仅驻留内存，在写请求和退出请求中加入 `X-CSRF-Token`；不写入 URL、localStorage 或 sessionStorage。浏览器自动发送 Origin，由服务端校验。
- 401 清除当前认证并提示重新登录；403 保留当前身份并由业务页展示权限错误。每次发现、登录和清除会话都会推进内存 generation，旧请求返回的 401 不得清除新登录，即使两次身份相同。
- OIDC 退出调用服务端撤销端点，成功后才离开后台。退出网络/403/5xx 失败保留身份、显示明确错误并允许重试。已失效的 401 视为退出完成。Bootstrap 退出清除当前 tab 的令牌。
- 初始认证加载显示状态文字，导航只在首个受保护路由完成后出现；保留浅色、深色、系统主题和移动端导航。

## 已执行的验证

- 原有 19 项前端单测和 10 项 Chromium 场景继续保留。原有业务 API fixtures 新增显式 auth/config 与 auth/session 响应，未使用空数组等非法认证响应做默认兼容。
- `pnpm --dir web test`：31 项单测通过。新增 OIDC 恢复、同源凭证、CSRF 写请求、旧 bearer 清除、403 与 401 分离、并发 401 单次失效、迟到 401 不影响新会话、非法配置/会话拒绝，以及服务端退出失败和恢复。另含 storage 仍可读但写入/删除失败的三项降级回归：新 token 使用内存，退出后的旧 token 不在当前页面复活。
- `pnpm --dir web test:e2e`：15 项 Chromium fixture 场景通过。新增 fail-closed 与重试、真实身份显示、写请求 CSRF、页面刷新恢复、退出撤销交互、过期/权限区分、安全返回路径、泛化回调错误以及失败退出重试。
- `make web-check`：格式、ESLint、Vue/TypeScript、上述单测及生产构建通过。
- 已检查 `web/test-results/oidc-login-light.png`、`oidc-login-dark.png`、`oidc-login-mobile.png` 布局；375px 页面无横向溢出。截图使用协议 fixtures，不含真实凭证。

## 真实网关联调

新增 `web/tests/live/admin-oidc.spec.ts`，与现有 `client-keys.spec.ts` 共用无 trace/screenshot/video 的 live 配置。新测试启动临时 Rust 网关、临时 SQLite 和独立 loopback HTTP 身份服务，实际经过 discovery、JWKS、授权页、一次性 code、S256 PKCE、RS256 ID token、callback，再由浏览器执行登录恢复、工作区创建和退出。没有拦截或 mock 网关认证 API。

测试还验证缺少 CSRF 和错误 Origin 的写入被拒绝、HttpOnly/SameSite cookie、凭证不落入 web storage，以及已退出 cookie 不能重新读取后台。临时身份服务与网关、数据库目录由测试关闭和清理。

执行结果：`pnpm --dir web test:e2e:live` 的 **2 项真实浏览器测试通过**：新 OIDC 闭环和既有 client key 轮换/撤销使对应 MCP 会话失效。OIDC 场景从浏览器点击身份服务授权页，实际使用独立 Node crypto 生成的 RSA 密钥签发 token；与 15 项 API fixture 浏览器场景分别计数。证据日志 `/tmp/veilway-oidc-live-green.log`。未运行企业真实 IdP 或生产 TLS 环境。

运行方式：

```sh
cargo build -p veilway-server --locked
pnpm --dir web build
pnpm --dir web test:e2e:live
```

真实测试使用显式开发模式和 loopback HTTP 开关，仅证明本机协议闭环。生产 HTTPS、外部企业身份服务、代理部署、浏览器兼容矩阵和运维高可用仍需各自证据。


## 服务端配置接线与独立复核

`ServerConfig.admin_auth` 保存已验证的管理认证模式，`main` 将其传入 transport；默认 `bootstrap`，选择 `VEILWAY_ADMIN_AUTH_MODE=oidc` 时不要求也不接受 `VEILWAY_ADMIN_TOKEN`。OidcProvider 与 AdminAuth 构造只做本地校验。

公开回调 origin 的正式变量是 **`VEILWAY_PUBLIC_ORIGIN`**。其余变量为 `VEILWAY_OIDC_ISSUER`、`VEILWAY_OIDC_CLIENT_ID`、可选 `VEILWAY_OIDC_CLIENT_SECRET`、`VEILWAY_OIDC_ADMIN_SUBJECTS_JSON`、可选 `VEILWAY_OIDC_SESSION_TTL_SECONDS`（默认 3600，300–28800）和 `VEILWAY_OIDC_ALLOW_INSECURE_LOOPBACK`。Bootstrap 中出现任何 OIDC 字段或单独 PUBLIC_ORIGIN 均拒绝；旧名称 `VEILWAY_OIDC_PUBLIC_ORIGIN` 不作为别名接受。

HTTP 开关必须同时满足显式 `VEILWAY_DEV_MODE` 和 literal loopback 监听。缺字段、非法 JSON/TTL/URL/布尔、混用模式和不安全开发配置均在数据库创建前报错，错误不包含配置值或 secret。`--migrate` 继续跳过全部管理认证配置。

已执行 `cargo test -p veilway-server --test oidc_startup --test admin_startup --test migration_command --locked --quiet`：新 4 项 OIDC 启动行为（包含多值反例矩阵）、旧 3 项 bootstrap 启动行为和旧 1 项迁移行为全部通过。正例同时证明 IdP listener 没有收到任何启动连接。首次构建后的 4 个新测试曾在 macOS 首次启动新 binary 时超时；独立 probe 随后 0.06 秒返回，原样复跑全部通过，未更改超时或断言。日志 `/tmp/veilway-oidc-startup-green.log`。

独立审查发现 storage 写失败时内存令牌未被优先使用的问题；三条公开回归先失败后通过，并经独立复核关闭。身份状态、路由守卫、登录/退出界面、真实 fixture 以及配置/main 启动接线的复核未发现其他阻塞项。
