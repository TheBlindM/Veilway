# ADR-0005：管理员 OIDC 与服务端管理会话

> PostgreSQL 控制面存储相关段落已过时，见 [ADR-0023](0023-sqlite-storage-and-proxy-boundary.md)。当前只维护 SQLite；旧 PostgreSQL 迁移、双库契约和实库验收要求不再适用，上游 PostgreSQL 原生代理继续保留。

日期：2026-10-09。状态：Accepted（本地协议与浏览器闭环已验收）。对应 D-005、P2-01。

## 身份与权限

控制面使用独立管理身份，不伪装为 Agent Principal。部署者选择 `bootstrap` 或 `oidc` 模式；
OIDC 模式配置固定 issuer、client、公开 HTTPS origin 和非空 subject allowlist，只有相应
`(issuer, sub)` 可获得 platform-admin 权限。不会按 email 域名或登录成功自动提权。
每次管理鉴权重新检查进程启动配置中的 issuer/subject，加载移除后的新配置即拒绝旧会话；修改需重启/重部署所有实例，不提供热加载或跨实例配置广播。
此版本的 platform admin 仍拥有全平台权限，workspace 管理角色/Groups 是后续独立交付。

配置 OIDC 时不接受 bootstrap token，也不会在 provider 不可用或验签失败时回退。
未配置 OIDC 的原有显式强 bootstrap credential 模式继续可用；已知开发默认值仍仅允许显式
loopback 开发模式。这保留既有部署兼容，不将静态 bootstrap 当作管理员目录。

## 登录与会话

使用 Authorization Code + S256 PKCE，固定 `openid profile` scope、注册回调路径
`/api/v1/auth/callback`。OIDC provider 验证固定 discovery issuer、签名、算法/kid、nonce、
audience/azp 和 token 时间；上游 ID/access/refresh token 不进入浏览器、Agent 或业务响应。
当前固定 RS256；其他算法及不声明 S256 的 IdP 需要独立兼容性评估，不降低验证要求。

随机 state 在 URL 中作为相关标识，另生成随机 HttpOnly browser cookie；一次性登录记录
只存两者的 SHA-256 hash、相对返回路径和最多 5 分钟期限。nonce 与 PKCE verifier 使用
不同域标签，从 cookie + state 导出；数据库不保存原始 state、cookie 或 verifier。
callback 必须同时匹配 state 和 browser binding，并在联系 token endpoint 前原子消费记录。
重放、跨浏览器、过期或取消的回调不能建立会话。换取 code 失败时重新开始登录，不重用事务。

成功后生成独立随机管理 session cookie，数据库只保留 token hash、身份和期限。
默认 TTL 1 小时，部署可选 5 分钟–8 小时；没有静默 refresh 延長会话。
管理会话跨进程/重启保留，logout 持久撤销；成功重新登录会原子替换浏览器已有管理会话。
logout 只结束 Veilway 管理会话，不声称同时结束 IdP 的 SSO 会话。

## 浏览器与请求边界

生产 cookie 使用 `__Host-` 前缀、Secure、HttpOnly、SameSite=Lax、Path=/，不设置 Domain。
临时明文管理 session 不写 JS storage、URL 或 JSON；前端通过安全 session endpoint 恢复身份。
该端点提供绑定当前 session 的 CSRF token，前端只在内存保存。所有 cookie 管理写操作包括
logout 同时要求配置 origin 与 `X-CSRF-Token`；bootstrap bearer 不转换成 cookie 权限。
OIDC 入口与管理请求要求 Host 与公开 origin 一致，不信任任意 Forwarded/X-Forwarded-*。
反向代理负责 TLS 并保留正确 Host；HTTP 仅允许显式开发开关和 literal loopback。

控制面路由集中执行管理员 guard；Agent key 交换、MCP、proxy 使用各自原有鉴权，不能误挂管理 guard。
登录/回调和管理响应禁止缓存；请求 trace 不记录 query、cookie、授权头或回调 code。
管理审计在业务执行前持久化授权事件，失败不执行 handler；完成审计失败保留已提交结果并记录安全错误日志。每次 INSERT 含池/锁等待最多两秒。匿名未绑定请求不无界分配审计行。
管理审计单独存储 issuer、subject、管理 session、动作、结果、方法、路由模板和服务端生成的 request id，
不混入强制 Agent/Workspace 结构的业务 AuditEvent，不保存 body/query 或上游令牌。

## 验收与限制

本地标准 OIDC fixture 验证真实 discovery/JWKS/code exchange/PKCE/nonce、签名攻击与轮换、
单次回调/浏览器绑定、未映射用户、cookie/CSRF、持久撤销及真实 Rust + Chromium 登录闭环。
SQLite 与 PostgreSQL 分别验证并发消费和撤销，不把单进程内存测试当作多实例证明。
真实 IdP 注册、公开 HTTPS/TLS、反代、多节点、外部密钥轮换和运维演练仍需单独部署证据。
Agent audience/scope/proof/replay 是 P2-02，不因管理员 OIDC 完成而关闭。

实现及故障验收见 [HTTP 验证](../29-admin-oidc-transport-verification.md)、[提供器](../26-oidc-provider-verification.md)、[持久化](../27-admin-identity-store-verification.md)和[浏览器](../28-admin-oidc-web-verification.md)。
