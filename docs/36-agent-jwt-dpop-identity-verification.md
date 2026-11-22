# Agent JWT / DPoP identity 与参考客户端验收

> PostgreSQL 控制面存储相关段落已过时，见 [ADR-0023](adr/0023-sqlite-storage-and-proxy-boundary.md)。当前只维护 SQLite；旧 PostgreSQL 迁移、测试和部署记录不是当前支持承诺或待办。上游 PostgreSQL 应用代理不受影响。

日期：2026-10-09。本文件记录已运行的密码学、参考客户端与真实网关闭环验证。
实现合同见 [34](34-agent-jwt-dpop-plan.md)；不能把本页的 identity/CLI 结果解释为整个
P2-02、通用 MCP OAuth 兼容、Agent OIDC 或生产部署已完成。

## 已实现的密码学边界

`veilway-identity::agent` 增加离线 RS256 signer / verifier、ES256 / P-256 DPoP 校验、
RFC 7638 thumbprint 和有界严格 JSON 解析。它不访问网络，不读取 token 指定的
`jku` / `x5u` 信任来源，也不读取机器时钟替代数据库时间。

运维提供 RSA PKCS#8 私钥与 SPKI 验证公钥；支持最多 16 个 active / verify-only key，
2048–4096 bit、e=65537，启动检查当前 signer 与同 kid 公钥相符。JWT 签名使用仓库
提交后的不可变 claims；资源验证由单一 `verify_resource` 把 JWT、原始 token 的 `ath`
及 proof 公钥 `jkt` 绑定起来。当前时间、nonce、proof 消费、完整 grant 比较与撤销仍是
仓库职责，密码学成功不能单独作为准入结果。

严格边界包括：有界 compact JWT/JOSE/JWK/claim，递归重复 JSON 成员拒绝，固定 alg
与 typ，拒绝 HMAC / none、外部信任地址、未知 header/crit、私钥 JWK、错误曲线及不在
曲线上的点。JWK 必要字段规范化后计算 thumbprint，可选合法 metadata 不改变 jkt。
issuer/audience、claims 内部时间与 scope 格式统一核验；实际 DPoP URI 按固定规则规范化，
禁止 query/fragment、歧义 path 和 parser 会无声改写的 dot traversal。

## 实际密码学红绿

公开测试 `crates/veilway-identity/tests/agent_crypto.rs` 使用独立 Node/OpenSSL 签出的
28 个非法 access JWT 和 30 个非法 DPoP 向量，并覆盖合法互操作、可选公钥 metadata、
JWT signer 轮换、`ath` 配对、bootstrap nonce 缺省事实及 URI 规范化。
向量生成器位于 `tools/agent-dpop-client/test/make-identity-vectors.mjs`；只读取明确标注的
公共测试 fixture 密钥，不使用生产密钥。

首个实际运行结果为 **3 passed / 2 failed**，暴露：

- `canonical_dpop_htu` 接受 `[invalid]` 这样的非 URI path 字符。
- proof JWK 的 `alg: null` 被 `Option` 当作缺省字段接受。

修复后严格限制 URI pchar，并区分“字段省略”和“字段显式 null”；JOSE 可选字段显式
null 不再当作省略。相同公开 target **5 passed / 0 failed**。随后完整 identity 回归为
**29 passed / 0 failed / 0 ignored**，包含原有管理员 OIDC 的 24 项测试；没有修改管理员
OIDC 的行为。

```sh
cargo test -p veilway-identity --test agent_crypto --offline
cargo test -p veilway-identity --offline
```

日志：`/tmp/veilway-agent-crypto-red.log`、`/tmp/veilway-agent-crypto-green.log`、
`/tmp/veilway-agent-identity-all-green.log`。

## 可运行参考客户端与实际红绿

[Node 参考客户端](../tools/agent-dpop-client/README.md) 使用标准 crypto / HTTPS，
不依赖第三方 npm 包。它能生成并以 `0600` 保存发送方密钥、输出 public JWK / jkt、
处理 nonce challenge、交换并保存 JWT，以及逐请求签名访问 MCP / proxy / SSE。
凭据从受限文件读取，拒绝符号链接、不在参数或普通日志中传递；TLS 校验始终开启，
不跟随携带凭据的跳转。完整 MCP SDK adapter 和 OAuth discovery 不包含在此客户端中。

已运行 **4 passed / 0 failed** 的公开客户端测试，其中包含独立 CLI 进程对本地 HTTPS
协议 fixture 的请求。服务端用独立 Node/OpenSSL 验证实际 ES256 proof；测试不是生产
网关，也不计作数据库防重放已通过。明确的行为红绿包括：

- 新公开 URI 测试先发现空 userinfo 的 `https://@example.test/mcp` 被接受，修复后拒绝；
  同时验证非法 path 不被 URL parser 隐藏，query 中合法编码 slash 不被误当作路径攻击。
- 独立第二 CLI 请求先仍产生两次 HTTP（重复 nonce challenge），期望为一次。修复后
  resource nonce 最多缓存 110 秒在 `0600` companion 文件中，并绑定 origin、jkt、
  resource context 与 token hash。JWT 与缓存分开保存，防止旧进程覆盖刚刷新的 JWT。
  bootstrap 使用独立进程内 context；缓存过期或错用 bootstrap context 重新挑战。
- nonce 复用时每次 proof jti 仍不同；明确 nonce challenge 最多重试一次，403 业务失败
  不触发重试，redirect 目标收到零请求。资源缓存降低 nonce 配额消耗，不放松网关验证。

```sh
node --test tools/agent-dpop-client/test/client.test.mjs
```

日志：`/tmp/veilway-agent-dpop-client-{red,green}.log`、
`/tmp/veilway-agent-dpop-client-uri-{red,green}.log`、
`/tmp/veilway-agent-dpop-client-nonce-{red,green}.log`。

## 真实网关 TLS / SQLite / PostgreSQL：两种模式均通过

`tools/agent-dpop-client/test/gateway-live.mjs` 对新版服务二进制的首次实际运行中，
SQLite 与 PostgreSQL 两种模式均通过，退出码均为 0。最后一次鉴权改动补充了
bootstrap Bearer 的显式 4096 字节上限与空白拒绝；使用重新编译的最终二进制
`target/debug/veilway-server`（mtime：2026-10-09 06:24:22）重跑，两种模式再次均以
退出码 0 通过。它为两种数据库模式分别启动两个真实 Rust 网关，经固定 Host、
Origin/path 合同的 loopback TLS 反代驱动独立 CLI；使用显式测试 CA，不关闭证书校验。

已验证路径包括管理员预绑定 → nonce bootstrap → 独立 RS256 验签 → 被盗 client key
缺少绑定私钥时拒绝 → MCP POST / GET → 实际 upstream proxy → 两进程同 proof 竞争
恰好一次成功、一次 401 且仅一次上游调用 → 来源 key 撤销后的 fresh-proof 拒绝 →
SSE 周期复检关闭。重复使用已消费 proof 也返回 401；撤销后的请求没有触发上游调用。
SQLite 使用临时本地文件；PostgreSQL 模式只启动带随机 owner label 的临时、digest 固定
容器，不接受外部数据库 URL，退出时核对 label 后清理。

```sh
VEILWAY_SERVER_BIN=/absolute/path/to/veilway-server \
  node tools/agent-dpop-client/test/gateway-live.mjs
VEILWAY_LIVE_POSTGRES=1 VEILWAY_SERVER_BIN=/absolute/path/to/veilway-server \
  node tools/agent-dpop-client/test/gateway-live.mjs
```

原始运行日志：`/tmp/veilway-agent-live-sqlite-first.log`、
`/tmp/veilway-agent-live-postgres-first.log`。最终二进制的运行日志：
`/tmp/veilway-agent-live-sqlite-final.log`、`/tmp/veilway-agent-live-postgres-final.log`。
这四次运行均无真实网关闭环失败，也没有放宽断言或超时。最终运行结束后执行
`docker ps -a --filter label=dev.veilway.agent-live-owner`，确认没有测试容器残留。

这两项测试在同一主机上运行双进程，不能证明生产多主机的时钟漂移、可用性或部署
行为。也没有新产品镜像或远程 CI 的完成声明；新增 CI / Compose / smoke 配置不能
替代实际执行证据。
