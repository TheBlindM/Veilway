# Infisical 凭据后端与 Agent 边界验收（2026-10-09）

## 接入契约

Core 新增 `InfisicalCredentialProvider`，沿用现有公开
`CredentialProvider::execute_with_credential` seam。管理员配置机器身份、项目、环境和目录，
Agent 不能指定这些值；插件仍只提交已授权的 opaque alias。Core 内部 `resolve_secret`
用于 Redis/MySQL/SSH 等协议，不开放到 Plugin RPC、MCP 或审计。

本实现按以下官方资料核对，并对照发布版 v0.166.2（2026-10-07）与源码提交
`562abd991470f3d433bb37e3787386379013e193` 的关键契约：

- [Universal Auth 登录](https://infisical.com/docs/api-reference/endpoints/universal-auth/login.md)：
  `POST /api/v1/auth/universal-auth/login`，JSON `clientId`、`clientSecret`；响应包含
  `accessToken`、`expiresIn`、`accessTokenMaxTTL`、`tokenType: Bearer`。
- [读取单条 secret](https://infisical.com/docs/api-reference/endpoints/secrets/read.md)：
  `GET /api/v4/secrets/{secretName}`，固定 `projectId`、`environment`、`secretPath`，
  显式 `type=shared`、`viewSecretValue=true`、`includeImports=false`、
  `expandSecretReferences=false`。
- [响应字段映射](https://github.com/Infisical/infisical/blob/562abd991470f3d433bb37e3787386379013e193/backend/src/services/secret-v2-bridge/secret-v2-bridge-fns.ts#L705)：
  校验 `workspace == projectId`、environment、secretPath、secretKey 和 shared 类型；
  拒绝 `secretValueHidden: true`、缺失/错误类型、空值及超长值。
- [token TTL 实现](https://github.com/Infisical/infisical/blob/562abd991470f3d433bb37e3787386379013e193/backend/src/services/identity-access-token/identity-access-token-fns.ts#L38)：
  `accessTokenMaxTTL=0` 不代表过期；本次有效期以 `expiresIn` 为准。

基础地址必须显式配置，支持云区域或自建服务的 HTTPS origin，不接受 URL 用户信息、
路径、查询或 fragment。secret 名称及固定目录均限制路径语法；配置不完整、非法 Unicode、
HTTP 开关拼写错误或同时配置 Vault/Infisical 时拒绝启动，无静默降级。

## 缓存、失败与输出边界

- 不缓存业务 secret，每次操作读取后端，所以同名值轮换或删除在下一调用生效。
  access token 的缓存上限 300 秒，尊重后端 expiresIn 并提前少量失效；从登录发起时计时，
  网络耗时不延长租约。并发刷新只有一次登录，每个操作仍独立读取 secret。
- 401 只清除该请求使用的旧 token，不误清并发新 token。当前操作失败，下一调用重新登录，
  不重放业务 HTTP、不回退环境变量、不返回后端正文。403/404 同样失败关闭。
- 认证、等待登录锁、secret 查询及其响应体共同受 10 秒总 deadline 限制；连接期限 5 秒。
  后续已授权的目标 HTTP 请求沿用共享 helper 的独立请求期限，不能把整条业务调用称为 10 秒。
  取消会释放登录锁，半成品 token 不会发布。
- auth/secret 响应最多 256 KiB、token 最多 16 KiB、secret 最多 64 KiB。
  HTTPS 默认，无重定向；错误和 Debug 不含 backend URL、client secret、token 或 secret。

此次公共接口测试还复现了共享 HTTP provider 的已有输出缺口：上游明文回显、JSON Unicode
转义回显和 Content-Type 回显可经响应 envelope 到达调用方，base64 编码没有起到脱敏作用。
现在在编码前拒绝原始 body、解码后的 JSON 键/字符串和转发 Content-Type 中的已知凭据。
复核还复现重复对象键覆盖早期转义值的问题；检查现逐个扫描原始字符串，不构造会丢弃重复字段的对象。
正常响应保留。该防护覆盖明确已测的回显形式，不宣称能识别任意变换或恶意隐蔽编码；
现有业务输出 schema、投影与 broker 权限边界仍必需。

该边界会改变实际凭据回显的代理结果：凭据层先拒绝，代理返回 502 并记录 error 审计，
不会等到后续通用文本脱敏再返回 200。首次 workspace 回归中的旧测试暴露了这个预期差异；
现在分别验证已知凭据拒绝和普通敏感文本脱敏 200，保留两类行为。
拒绝上游响应不表示上游操作回滚，也不增加自动重试。

## 验证方式

```sh
cargo test -p veilway-credential --features http
cargo test -p veilway-server --test credential_startup
cargo test -p veilway-plugin-redis --test agent -- --test-threads=1
cargo test -p veilway-plugin --test process_host reserved_secret_operation_is_rejected_even_when_a_manifest_declares_it -- --exact
```

- 13 项公共 provider HTTP fixture 覆盖固定 scope、secret 轮换/删除、严格 schema/size、
  redirect、流式超限、body 停滞、401、并发旧 401、刷新单飞、有效期、取消及 deadline。
- Redis Agent 共 15 项；新增用例经管理 API 绑定、真实签名验证、独立插件进程、MCP 和
  Core broker 使用真实 Infisical provider，后端 Infisical/Redis 均为 loopback 协议 fixture。
  验证同引用轮换、403/404 后不连接 Redis、连续失败后恢复、跨 workspace 拒绝，
  tools/list、MCP 和公开审计无身份 secret/token/Redis 密码。
- 保留插件原生 `resolve_secret` 禁止回归；这不是新增给 Agent 的 secret 读取工具。
- 4 项真实 server 启动回归覆盖部分配置、后端互斥、完整配置及非法 HTTP 开关。
  5 项共享 HTTP 回归覆盖明文、JSON 转义、重复键、响应头泄露负例及正常响应。

最终 `cargo test --workspace --quiet`：252 passed、0 failed、14 ignored；
显式忽略的真实环境测试没有计为通过。代理回归扩为 8 项，两种返回语义均已验证。
出口检查已通过 `cargo clippy --workspace --all-targets -- -D warnings`、
`cargo fmt --all -- --check` 和 `cargo check -p veilway-credential --no-default-features`。
代理新增测试后还单独通过 `cargo clippy -p veilway-transport --test proxy_flow -- -D warnings`。
server 正常依赖树不包含应用插件、Plugin SDK、rcgen 或 opensrv-mysql；后两者仍仅用于测试。
本轮未修改前端，也未启用真实容器/外部上游实测；不新增这些范围的验收声明。

## 未完成范围

本轮未连接实际 Infisical 部署；官方 API/源码核对和 HTTP fixture 不等于真实服务兼容性验收。
仍需在指定云区域或自建版本上验证机器身份权限、TLS、撤销、可用性和运维配置。

当前使用可重复登录的 Universal Auth client secret；未实现 periodic token 续期、
一次性 bootstrap identity、OIDC/Kubernetes/AWS/GCP/Azure workload identity 或动态数据库账号
签发/续租/撤销。secret 每次读取和 access token 缓存不等于这些能力已经完成。
现有 russh future-incompatibility、插件启动波动及原计划的 rootless、生产身份/存储/审批/
长任务和前端 E2E 仍需独立推进。
