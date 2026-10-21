# 管理员 OIDC provider 验证

日期：2026-10-09。范围：`crates/veilway-identity` 的固定 provider 网络交互及 ID Token 验证。浏览器事务、一次性 state、管理员授权、数据库会话及 UI 由调用方负责，不在此模块内复制。

## 接口与信任边界

`OidcProvider::new(OidcConfig)` 只做本地配置校验；`issuer()` 返回固定 issuer。`authorization_url(state, nonce, pkce_challenge)` 返回 Authorization Code + S256 PKCE 授权 URL；`exchange_code(code, verifier, nonce)` 只返回 `{ issuer, subject, display_name }`。配置与 provider 的 `Debug` 不打印任何字段；外部错误统一转换为静态安全 `DomainError`，不反射上游 body、URL、authorization code、verifier、ID/access token 或 client secret。

- 固定 `response_type=code`、`response_mode=query`、`scope=openid profile`、配置中的 `client_id` 和 `redirect_uri`。Caller 生成随机 transaction-specific state、nonce、PKCE verifier，并绑定浏览器、限制有效期、在交换前原子消费 state。
- 配置、discovery、authorization/token/JWKS endpoint 默认 HTTPS；开发例外必须显式开启，而且 HTTP host 必须是规范的 literal loopback IPv4/IPv6。`localhost`、缩写/整数/十六进制 IPv4、userinfo、fragment 不接受。Issuer 还禁止 query。不使用环境代理，不跟随任何 HTTP redirect。
- Discovery issuer 与配置逐字相同。必须声明 `code`、受支持的 public/pairwise subject、`RS256`、`S256`；如果存在 grant/response-mode/scope 列表，必须支持 authorization_code/query/openid+profile。客户端认证仅 `client_secret_basic` 或 public-client `none`。未提供 auth-method 列表时使用规范缺省 basic，不能当作 public-client 支持。
- 合规 endpoint 与注册 redirect URI 可以保留静态 query；与当前授权/token/callback 协议参数冲突的 query 拒绝，防止重复 state、code、client_id 或 response_mode 覆盖本模块固定行为。
- Client secret 仅发给 discovery 中经验证的固定 token endpoint，按 RFC 6749 先分别 form-url-encode client ID / secret，再 HTTP Basic 编码。无 secret 时使用 public client + PKCE。上游 access token 只在本模块短暂解析且从不返回；无 UserInfo、refresh-token 或动态 provider 功能。

## ID Token 与缓存约束

密码学使用 `jsonwebtoken 11.1` 的 RustCrypto RS256 验签，非自行实现 JWT/RSA。仅接受有 `kid` 的 RS256 ID Token，拒绝 HMAC/其他算法、未理解的 critical headers、内嵌或 URL 指定 key、嵌套/压缩/加密 token。公钥只能来自固定 discovery JWKS；`kid` 唯一，最多 32 个 JWK，只采用用于 RS256 verification 的 RSA key，模数 2048–8192 bit。

签名后再严格检查 `iss`、`sub`、`aud`、`exp`、`iat`、`nonce`；若 `azp` 存在必须等于 client ID，若 `nbf` 存在也验证。Audience 只信任当前 client ID，额外 audience（含重复项）拒绝。`exp` 必须严格晚于当前时间，且晚于 `iat`；`iat` 至多未来 60 秒、过去 10 分钟。Nonce 用常量时间比较。Display name 仅为显示字段，过长或含控制字符时丢弃，不参与管理员授权。

每个公开异步操作的 30 秒 deadline 包含 cache-lock 等待与全部网络阶段；连接 timeout 5 秒。网络响应按 chunk 读取：discovery ≤64 KiB、JWKS ≤128 KiB、token response ≤128 KiB；ID Token ≤32 KiB。响应未结束也不能无限累计内存。

Clones 共享一个 metadata cache 和一个 JWKS cache，成功 TTL 300 秒、安全失败 TTL 5 秒；并发请求共享上游读取。未知 `kid` 每次交换至多一次刷新，整体未知-key刷新最多每 30 秒一次；没有随任意 kid 增长的缓存。失败或取消刷新不恢复旧数据。Future 取消自动释放锁。

缓存并不提供即时 IdP key 撤销：已缓存合法 signing key 最长可保留 300 秒。使用新 kid 轮换会触发提前刷新并替换 key set。相同 kid 下更换 key 不会因签名失败主动刷新；部署应使用新 kid 轮换。管理员本地 session 撤销是 caller 的独立职责。

## 规范来源

实施前读取以下一手规范，并在实现中使用其约束：

- [OIDC Core 1.0 §3.1.3.7](https://openid.net/specs/openid-connect-core-1_0.html#IDTokenValidation)：issuer、audience、签名、RS256、过期、nonce 与授权方验证。
- [OIDC Discovery 1.0 §3](https://openid.net/specs/openid-connect-discovery-1_0.html#ProviderMetadata)：固定 provider metadata、JWKS、supported lists 与 client_secret_basic 缺省值。
- [RFC 7636 §4.2 与附录 B](https://www.rfc-editor.org/rfc/rfc7636.html#section-4.2)：S256 和已知 PKCE 测试向量。
- [RFC 9700 §2.1.1](https://www.rfc-editor.org/rfc/rfc9700.html#section-2.1.1)：code injection 防护、transaction-specific PKCE/nonce、S256 与服务器 PKCE 支持检测。
- [RFC 6749 §2.3.1](https://www.rfc-editor.org/rfc/rfc6749.html#section-2.3.1)：client password 的 form encoding 和 HTTP Basic。

这是明确限定的 OIDC client profile：不支持 ES256、JWE、private_key_jwt、客户端动态注册、没有 S256 metadata 的 provider、额外受信 audience 或 provider logout。没有为了兼容未知 IdP 静默降低算法、PKCE 或 nonce 验证。

## 可重复验证

```sh
cargo test -p veilway-identity --locked
cargo clippy -p veilway-identity --all-targets --locked -- -D warnings
cargo fmt -p veilway-identity -- --check
```

测试均走 public provider seam，通过真实 loopback HTTP listener 提供 discovery/token/JWKS，并使用独立生成的 RSA 签名 fixture。测试私钥公开保存在 `tests/fixtures`，仅供测试，不能用于部署。

已记录的红绿证据：

1. 授权 URL tracer：stub 返回 Internal 时失败，实现固定 code/S256 请求后通过。
2. ID Token exchange tracer：stub 返回 Internal 时失败，真实 HTTP token 请求和 RSA 验签后通过。
3. 失败 discovery 并发：16 个登录最初发出 16 次串行上游请求，加入有界失败缓存后只发 1 次。
4. 合规固定 query：最初拒绝有静态 query 的 endpoint/redirect，保留静态 query 并限制协议参数冲突后通过。
5. 独立审查发现 authorization endpoint 继承 `response_mode=fragment` 会违反 query callback 契约；公开回归先失败，显式 query + 冲突拒绝后通过。

完整验证覆盖 metadata 不兼容时不发送 code、confidential/public 两类认证、签名篡改与必需 claims、错误 issuer/audience/azp/nonce/时间、HMAC 混淆与不可信 JOSE header、kid 轮换与移除、并发成功/失败单飞、所有 HTTP 边界 redirect/chunked 超限、错误及 Debug 无凭据反射、模糊/不合格/超限 JWKS、取消释放锁、整体 deadline 与过期 key 刷新失败。

最终本地结果：**24 passed / 0 failed / 0 ignored**；严格 Clippy（全部 target，`-D warnings`）和 crate fmt 检查通过。日志分别为 `/tmp/veilway-oidc-final-reviewed.log` 与 `/tmp/veilway-oidc-clippy-final.log`。提供方独立审查发现的 response-mode 契约问题已加入回归并修复；可选 display_name 到数据库的 256 字节限制由控制面 callback 再收窄，避免可选 profile 字段阻断登录。

此证据证明本地协议链路；没有用户配置的真实 IdP，因此不能作为真实 IdP、生产 TLS、浏览器 SSO 或生产部署验收。
