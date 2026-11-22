# Agent 短期 JWT、DPoP 与共享数据库防重放实施合同

> PostgreSQL 控制面存储相关段落已过时，见 [ADR-0023](adr/0023-sqlite-storage-and-proxy-boundary.md)。当前只维护 SQLite；旧 PostgreSQL 迁移、测试和部署记录不是当前支持承诺或待办。上游 PostgreSQL 应用代理不受影响。

日期：2026-10-09。状态：**检查点28已完成受控短期JWT/DPoP切片的本地统一验收**。
按 [ADR-0007](adr/0007-agent-jwt-dpop.md) 关闭P2-02的受控客户端范围；Phase 2与整体目标仍未完成。
冻结源码工作区回归为414 passed、0 failed、57 ignored；完整出口与首次失败记录见
[原生连接运行说明](84-native-connection-operations.md)。

本计划承接 [原生连接运行说明](84-native-connection-operations.md)，选择 D-002 允许的 audience-bound
短 JWT 路线。在现有 [audience、scope 与 TTL 合同](30-agent-session-scope-plan.md)
之上，交付受控 Agent 客户端使用的 DPoP profile。此前 opaque bearer 的验证结果见
[31](31-agent-session-persistence-verification.md)、[32](32-agent-session-web-verification.md)
和 [33](33-agent-session-transport-verification.md)，不能作为本计划已通过的证据。

首个可验收版本必须贯通：管理员绑定 Agent 公钥 → 使用私钥证明交换真实签名 JWT →
使用 DPoP 进入 MCP / proxy → 共享数据库原子拒绝重复 proof → 撤销立即阻止后续准入。
不能用另一个 opaque token、只验签不查撤销、进程内 replay cache 或测试旁路替代。
下列工作可分阶段开发，但这条完整路径完成前，P2-02 的身份与 proof 防重放仍未完成。

## 1. 标准边界与本地 profile

| 约束 | 来源或选择 |
| --- | --- |
| DPoP JWT、`htm` / `htu` / `iat` / `jti`、资源请求 `ath`、`cnf.jkt` | RFC 9449 |
| `Authorization: DPoP <access-token>`；响应 `token_type: DPoP` | RFC 9449 |
| 公钥 thumbprint 使用规范化的必要 JWK 成员 | RFC 7638 |
| JWT `typ=at+jwt`、标准身份/时间 claims、受信任签名密钥 | 借用 RFC 9068 的 token 格式和验证规则 |
| access JWT 签名 RS256；proof 签名 ES256 / P-256 | 首版固定算法选择；不开放任意算法协商 |
| key 预绑定 `jkt`，每次 exchange 和资源访问都要求 nonce | Veilway 受控 Agent profile |
| 安全保留窗口内，同一数据库的 `(jkt, SHA256(proof_jti))` 全局唯一 | 比按 URI 分区更严格的本地 profile；不承诺永久保存全部历史 jti |
| proof 最大年龄 120 秒、未来偏差最多 5 秒、nonce 最长 120 秒 | 首版建议固定值，不是 RFC 规定；实现前以统一策略常量定稿 |

这是当前私有 client-key bootstrap 的替换，不声称实现 OAuth token endpoint 或
`client_credentials` grant。MCP 2025-06-18 基线要求资源发现、授权服务器元数据、
resource 参数和 PKCE，并规定客户端每次请求使用 Bearer。强制 DPoP 因此需要明确的
客户端能力约定；MCP 2025-11-25 文档也不能作为通用客户端已支持 DPoP 的证据。
Agent OIDC device / PKCE、完整 OAuth discovery / exchange、真实通用 MCP 客户端
兼容矩阵继续保留在账本中，不能因选择短 JWT 而改成“已完成”。

DPoP 证明持有发送方私钥；TLS 仍是必要条件。它不签请求 body、query 或任意 header，
不能证明两次业务输入相同，不能提供业务 exactly-once。泄露 proof 的首次使用竞争，
以及发送方私钥本身泄露，也不能等同于已被解决的重复 proof 攻击。

## 2. 信任配置、三个 URI 与密钥轮换

| 配置/概念 | 约定 |
| --- | --- |
| `VEILWAY_AGENT_ISSUER` | 固定 issuer，精确匹配 JWT `iss`；不读取请求头推断 |
| `VEILWAY_AGENT_AUDIENCE` | 现有固定资源标识，精确匹配 `aud`；不等于某次请求 URL |
| `VEILWAY_AGENT_PUBLIC_BASE_URL` | 首版只允许外部 HTTPS origin：scheme、host、可选显式端口；无 userinfo、非根 path、query、fragment |
| DPoP `htu` | 固定 public origin 加已验证的实际外部请求 path，不含 query / fragment |
| 签名 key ring | 运维配置当前 signer `kid`、私钥文件/secret mount，以及 active / verify-only 公钥 |

issuer、audience、实际请求 `htu` 必须分别处理。资源 audience 可以是稳定逻辑 URL，
不能拿它代替 MCP、proxy 或 exchange 的真实请求 `htu`。固定 URI 配置沿用现有严格
URL 校验；开发 HTTP 例外必须显式 dev mode 且仅 literal loopback，生产不自动降级。

Host / `:authority` 和 Origin 使用明确 allowlist。Host、Forwarded、
X-Forwarded-* 都不能生成或覆盖 issuer、audience、public origin、proof target。
反向代理部署必须保持合同内的外部 path；首版不支持隐式前缀剥离。若后续支持 prefix，
须增加显式严格配置与路由测试。URI 比较采用 RFC 3986 的明确规范化规则，并固定测试
向量；不能让 URL 库无声改变路由含义。拒绝歧义的编码 slash / backslash、dot traversal
和不支持的 absolute-form target。query 参与业务输入但不进入 RFC 9449 的 `htu`。

JWT verifier 仅信任本地配置的 key ring；token 的 `jku` / `x5u` / 嵌入公钥不能扩展
信任。可增加服务器自己的 public JWKS 端点发布 active / verify-only 公钥；这本身不
构成 OAuth discovery。生产没有有效密钥必须启动失败，不自动生成生产密钥。
私钥、JWT、client key、完整 proof 不进入日志、审计 payload 或错误响应。

常规轮换顺序：所有实例预装新公钥 → 切换当前 signer → 旧公钥至少保留到其最后签发
token 到期并覆盖时钟偏差及缓存余量 → 移除旧公钥。被攻破的 `kid` 必须在所有实例
禁用；同时撤销受影响时间段/来源的 grant，无法精确归属时撤销更大范围，不能回退接受。
首版不持久化 session 的签名 `kid`；它属于 identity 信任集合，session 按完整 grant
核对。此选择使精确按 `kid` 批量撤销需要另加可靠签发索引，不能假装已有该能力。

JOSE 输入有固定大小上限：Authorization、DPoP header、JWT/JWK、`jti` 和各 claim。
拒绝重复 Authorization / DPoP header、重复 JSON 成员、未知 `crit`、`none`、HMAC、
算法/密钥类型混淆、私钥 JWK 成员。DPoP JWK 仅接受 P-256 公钥；使用 RFC 7638 的
必要成员规范化后计算 SHA-256 thumbprint，不能散列任意 JSON 序列化文本。

## 3. 管理员预绑定与 bootstrap HTTP 合同

创建 client key 时，受信任管理员提交 Agent 的 **public JWK**。服务器验证格式和曲线，
计算 `jkt`，与现有 audience / scopes / TTL ceiling 一起保存。拒绝私钥成员；不保存
私钥。列表展示绑定 thumbprint；缺少合法绑定的历史 key 不可签发。exchange 不能提交
或覆盖 `jkt`，禁止首次使用自动绑定。普通 client key 轮换继承同一个 `jkt` 及权限上限。
发送方密钥轮换是独立的受信任管理操作，使用新绑定 key 并撤销旧 key / sessions。

`POST /api/v1/sessions` 保留现有请求 JSON：workspace、agent、run、audience、scopes
与可选 TTL。现有 `Authorization: Bearer vwk_...` 只用于长期 client key 验证，另加一个
`DPoP` header。proof 必须满足 `typ=dpop+jwt`、ES256、公钥与来源 key 的预绑定 `jkt`
一致、`htm=POST`、实际外部 exchange `htu`、当前 `iat`、新 `jti` 和有效 bootstrap
nonce。这里没有资源 access token，故不套用资源访问的 `ath` 要求。

缺少或过期 nonce 时，使用 RFC 9449 的 token 请求挑战形式：HTTP 400、
`error=use_dpop_nonce`、`DPoP-Nonce`。此响应形状不使 bootstrap 成为 OAuth token
endpoint。客户端重新生成带 nonce 和新 `jti` 的 proof。不能在 nonce 失败后退回无 nonce
模式；挑战不等于已授权或已消费的 proof。

成功响应保留 `session_id`、`session_token`、`expires_at`，其中 `session_token`
变为真正签名的 access JWT；返回 `token_type: DPoP`、实际 audience / scopes 和
`expires_in`，并设置 `Cache-Control: no-store`。JWT、proof 和私钥不会被传入插件。

TTL 沿用当前上限：未指定时取 30 分钟、key ceiling、server ceiling 的最小值；显式值
不得超过任何 ceiling，绝对上限 60 分钟。签发时间使用数据库事务内的整秒权威时间，
`exp = iat + ttl_seconds`。短 TTL 限制暴露时间，本身不提供防重放。

## 4. JWT claims 与不可变 grant

| JWT claim | 持久化/验证语义 |
| --- | --- |
| `iss` | 当前可信 issuer，且与持久化 grant 相同 |
| `aud` | 单一固定资源 audience，且与 grant / 来源 key policy 相同 |
| `sub` | AgentId；与 grant 完全一致；来源 key 若已有可选 Agent 绑定也必须匹配，不能借 exchange 改绑 |
| `client_id` | 来源 ClientKeyId；私有 bootstrap 的身份含义，不声称 OAuth client registration |
| `jti` | SessionId；定位唯一持久化 session |
| `iat` / `nbf` / `exp` | 整数 epoch 秒；首版 `nbf=iat`，与 grant 的整秒时间逐项一致 |
| `scope` | 确定顺序、无重复的 scope 字符串；解析后必须与 grant 的完整集合相同 |
| `cnf.jkt` | 必须同时等于来源 key 绑定、grant 绑定、proof 公钥 thumbprint |
| workspace / run 私有 claims | 明确命名的 Veilway 私有字段，与持久化身份逐项一致；可选 run 的缺省规则固定 |

header 使用 `typ=at+jwt`、受支持的 RS256 和可信 `kid`；验证器可按 RFC 9068 接受
`application/at+jwt`。签名正确仍不足以准入：session 必须存在、未撤销、未过期，来源
key 必须仍有效，JWT 的身份、时间、audience、完整 scopes、confirmation binding 都
必须等于不可变 grant。不能只检查请求所需 scope 是 token 子集，也不能靠有效签名
绕过来源撤销。输入中未知/歧义 claim 的规则由严格解析器统一固定。

session JWT 的 `jti` 是可复用的 token / session 标识。每次请求 DPoP proof 的 `jti`
才是一次性标识，两者不可混用。新 profile 使用 jti 查 grant，不存储或查询 raw JWT
hash；持久化记录不能恢复明文 token。

## 5. 仓库接口与事务边界

接口名称是拟定合同，实施时先由 domain / identity / persistence / transport 四方冻结
类型后再并行修改。`Principal` 与 `PluginInvocationContext` 的序列化结构保持原合同。

```text
issue_dpop_session(key_id, request, trusted_issuer_policy, proof_receipt)
    -> immutable JwtSessionGrant

authorize_dpop_session(verified_claims, proof_receipt, requirement, trusted_replay_policy)
    -> ValidatedSession

revalidate_existing_session(grant_ref, requirement)
    -> ValidatedSession
```

identity 负责签名、JOSE、JWK、`htm` / `htu` / `ath` 的密码学验证；HTTP 负责从实际
请求和固定配置构造可信目标。receipt 只能由验证路径生成，不能从客户端 JSON 直接
反序列化成“已验证”。receipt 带已验证的 `jkt`、proof-jti、iat、nonce 和目标事实；仓库
仍在锁后重新验证 proof 时间、nonce 当前有效性、来源 key、grant、完整 claims、scope、
撤销和容量。提前验签后的等待不能延长有效期。业务 handler 仅在准入事务提交后运行。

初版统一锁顺序：replay guard → 来源 key → session（消费时），再读取当前数据库时间、
核验并写入。签发将完整整秒 grant、bootstrap proof 消费和 key `last_used` 原子提交。
消费将授权状态检查、资源 proof 消费和必要的 `last_used` 更新原子提交。撤销/轮换保持
key → sessions，不能持有 key 后反向请求 replay guard。SQLite 必须在读检查前取得
写入权，避免 deferred 事务的读转写竞争。

**JWT 签名在事务提交后、锁外进行**，只使用仓库返回的不可变 grant，避免 RSA/HSM
调用占据数据库锁。签名失败留下未交付 grant，执行尽力撤销并报告失败；已提交的 proof
不能释放或重用，客户端使用新 proof 重试。如果签名期间来源 key 被撤销，随后产生的
token 也会被在线授权拒绝，不能恢复 grant。签名或响应丢失不具备业务幂等语义。

撤销先提交，则后续 fresh-proof 准入拒绝；准入先提交，则已开始的调用可以完成。
不能追溯承诺取消已经发生的外部副作用。插入失败/事务取消时，grant、`last_used` 和
proof 消费一起回滚；准入成功后 handler 失败、上游超时或响应丢失不回滚 proof 消费。
时间水位的持久化遵循 §6：可控拒绝可以只提交水位，不因此创建 grant 或消费 proof；
无法可靠提交的时间观测不纳入回拨检测保证。

## 6. nonce、全局 proof 消费与数据库时间

首版采用共享数据库中的有界 nonce 状态：以密码学安全随机数签发 nonce，仅存其
digest、`jkt`、上下文和有效时间，区分 bootstrap 与 resource 上下文；所有实例可校验。
在已验证来源/签名的挑战路径签发，实施时为挑战另设有界配额，不能让无 nonce 请求
无限填表。nonce 必须在准入事务内复核；缓存结果不能跨过 nonce 到期或数据库故障。
有效 nonce **允许重复使用**；它限制 proof 预生成窗口，不是一次性标记。

资源请求使用 `Authorization: DPoP <JWT>` 加单一 DPoP header，proof 额外要求
`ath=base64url(SHA256(ASCII(raw_access_token)))`。资源 nonce 挑战为 HTTP 401、
`WWW-Authenticate: DPoP error="use_dpop_nonce"` 和 `DPoP-Nonce`。其他无效 proof、
重复 proof、无效 token、数据库故障和容量错误使用稳定的分类响应，不回显凭据或在
错误后尝试 Bearer/opaque fallback。缺所需入口 scope 返回现有权限拒绝。

replay 表主键是 `(jkt, SHA256(proof_jti))`，在安全保留窗口内覆盖整个数据库，包括不同
session、来源 key、bootstrap/resource 和路由。使用同一发送方 key 的客户端必须为每次
proof 生成新随机 `jti`；在记录保留期间，改变 token、key id、方法或 URI 不能释放已消费
的 `jti`。不同 `jkt` 的同字面 `jti` 可独立消费。未来多个独立 issuer 共库时须重新明确
命名空间，不能默默放宽去重。

安全回收之后，原 proof 必须因原始 `iat` / nonce 的有效窗口结束而拒绝。持有私钥者
此后用同字面 `jti`、新时间和有效 nonce 重新签名，属于另一份 proof；有限状态的服务器
不承诺永久检测这种历史 jti 重用。客户端仍须每次生成新随机 jti，不能依赖回收后重用。

记录至少包含可信 workspace 配额归属、`accepted_at`、`retain_until`（epoch BIGINT），
并建过期和 workspace 索引。不能对 session/key/workspace 做会提前删除 replay 行的
ON DELETE CASCADE；撤销、轮换和删除主体不能提前清理 proof，只按安全保留期回收。

全局 guard 行序列化时间、容量及 replay 准入；唯一约束是最终重复冲突边界。它牺牲
吞吐换取首版可以证明的跨实例一致性，需要用目标 QPS 测量后再决定分区方案。共享
PostgreSQL 承担多实例生产合同；SQLite 可用于同主机独立进程验证，不支持用网络共享
SQLite 文件声称跨主机高可用。

所有 deadline 检查使用**获取全部锁之后**的数据库 epoch 秒。PostgreSQL 使用
`clock_timestamp()`，不能用事务开始时冻结的 `CURRENT_TIMESTAMP`。guard 保存可靠提交
的时间 high-watermark；若数据库当前时间小于该水位，签发、授权、SSE 复检、nonce 签发
和过期回收都失败关闭，并保留 proof。不能用 `max(now, watermark)` 假装时间仍有效，
否则回拨时 expiry 可能停止前进。拒绝期间不删除活跃记录，也不将本地内存当作备用库。

正常准入与 nonce 签发将观测时间推进到水位并提交。可控拒绝路径（例如 token 或 nonce
已过期）若尚未写入 grant、proof 消费或 `last_used`，应仅提交水位更新，再返回拒绝；
不能把这类前跳观测随普通授权拒绝一并回滚。SSE 复检也遵循相同水位规则。数据库错误、
事务取消或 commit 故障均失败关闭，但未可靠提交的观测不具有持久回拨检测保证。
GC 必须先可靠提交覆盖本轮回收时间的水位，才可删除记录；删除阶段仍取得 guard 并
复核时间，不以新的未提交时间扩大回收范围。

回拨检测只针对**已经可靠提交的时间观测**，不保证发现未观测或未提交的任意系统时钟
跳变，也不保证跨 host 任意漂移安全。时钟故障会降低可用性，须由运维修复时钟/数据库
后恢复；不能重置水位或清空 replay 表来恢复服务。时间测试使用受控的公共数据库故障
fixture / 明确时间 seam，不改变真实主机时钟，不宣称解决任意真实跨 host 时钟故障。

保留期覆盖 profile 所支持的最大 proof 接受窗口、未来偏差和安全余量，即使 token 或
来源 key 更早失效也不提前删。不得先缩短保留期清理后再扩大接受窗口，使旧 proof 复活。
时间大幅前跳的观测可靠提交后，后续回拨由持久水位阻止；过期回收与接受窗口必须共用
这一合同。前跳观测无法提交时不得清理，也不能声称已经建立新的水位保护。

容量按峰值 QPS × 保留窗口 + burst 预算配置，另有 workspace / jkt 限额；不能照抄管理
缓存的任意条目数。容量满或数据库不可用拒绝新准入，不淘汰仍可能有效的 proof，不
回退进程内 cache。GC 分批并可独立提交；不能把清理与必然失败的容量准入绑在同一个
回滚事务里，造成容量永久无法释放。nonce 状态与其挑战配额也纳入容量与清理验收。

## 7. MCP、proxy、SSE 与业务副作用

MCP POST / GET 要求 `mcp:access`，proxy 要求 `proxy:access`；现有 Capability 继续
授权具体工具/资源。JWT/DPoP 失败时，规则查找、秘密解析、插件和上游调用都不能开始。
认证相关头不会透传上游；新增 DPoP header 也按敏感认证头剥离。

SSE 只在初始 GET 验证并原子消费一次 proof。目录事件、周期复检和到期计时器复用
已准入的 grant_ref，检查 session / key / audience / scope / expiry；不能反复消费原
proof。复检接口仅用于服务器已有的连接状态，不能成为外部绕过 DPoP 的入口。重连是
新 HTTP 请求，需要新 proof；撤销/过期或复检失败关闭连接。保留现有“周期不是撤销
硬期限”的边界，数据库等待和调度影响断开时机；不得宣称业务流可被追溯撤销。

同一业务请求使用同一个 proof 重试会被拒绝；换用新 proof 可以再次执行。业务写操作
另需 [MCP 设计 §5.3](05-mcp-design.md) 的幂等键协议，将 key 与已验证输入及结果绑定。
DPoP 没有覆盖 body / query，不能代替该协议，也不能把“共享数据库只准入一个相同
proof”写成“相同业务请求只执行一次”。

### 7.1 可运行的受控 Agent 客户端

首片必须交付用户能运行的最小参考客户端，拟放在 `tools/agent-dpop-client/`，使用
生产 identity 公共接口或独立标准实现，提供明确命令与示例配置。仅在 Rust 测试内
构造 proof 的 helper 不算可用客户端；完整标准 MCP adapter / OAuth 客户端兼容仍有
独立出口。该参考客户端至少支持以下流程：

1. 在 Agent 本机使用密码学安全随机数生成 ES256 / P-256 私钥，以仅当前用户可读写
   的文件保存，默认拒绝覆盖已有文件/符号链接；输出独立 public JWK 文件和 RFC 7638
   `jkt`。公钥/JKT 交给管理员核对绑定，私钥不上传网关或进入浏览器表单。说明如何
   持续安全保存私钥，不能每次请求新生成密钥使已有绑定失效；OS keychain/HSM 可后续
   接入。此工具生成的是 Agent 发送方密钥，不替网关生成生产 JWT issuer 密钥。
2. 从受保护文件读取 client key、发送方私钥和固定 public origin / audience 配置，
   对 exchange 发 proof，处理 nonce challenge，使用新 jti 重新签名并取得 JWT。
   原始 client key / JWT / proof 不作为命令行参数暴露在 shell history / 进程列表，不
   默认打印到日志；需落盘的 token 使用同等受限权限，错误诊断只显示安全元数据。
3. 对每个 MCP POST、MCP GET/SSE 或 proxy 请求生成新的随机 proof jti，使用当前
   实际方法/外部目标 path 和 token `ath`。缓存仅限同上下文且仍有效的 nonce，nonce
   更新时重新签名；bootstrap/resource 分开缓存。对明确的 nonce challenge 可进行有
   界重试，每次都使用新 proof；拒绝无限挑战循环，不自动重试已经可能执行的业务请求。
4. 禁止携带认证头自动跟随 redirect；请求 URL 受配置 origin / endpoint 合同约束。
   SSE 重连生成新 proof；session 到期通过重新 bootstrap 获取新 JWT，不假装有尚未
   实现的 OAuth refresh token。说明通用 MCP SDK 必须具备每次请求的 DPoP signing
   hook 才能使用本 profile，不能只把 JWT 填入静态 Bearer 设置。

README 提供从本地受限私钥、公钥管理员录入、session 交换到 MCP/proxy 的完整命令。
公开 E2E 以独立客户端进程启动该工具，对真实本地 TLS 网关和临时数据库走这些命令；
至少验证一次 nonce challenge、成功 exchange、两次不同 proof 的合法调用、精确复制
proof 的拒绝，以及撤销后的 fresh-proof 拒绝。不能只调用测试专用签名器来绕过此出口。
网络测试使用临时测试证书显式 trust bundle，不关闭 TLS certificate verification。

## 8. Schema 与迁移

拟定下一版本 SQLite `0016` / PostgreSQL `0006`；实施前核对实际序号。至少涉及：

- `client_keys.dpop_jkt`：受信任管理绑定；缺失/损坏时拒绝签发。
- sessions 增加显式 `credential_kind`、`issuer`、`dpop_jkt`，规范整秒 grant 时间。
  access JWT 的 `jti` 使用现有 session id，不增加含义相同的 access-jti 列。
- 现有 `agent_sessions.token_hash TEXT NOT NULL` 必须迁移。PostgreSQL 解除 NOT NULL；
  SQLite 重建表并保留全部历史及索引。旧行为标为 `opaque` 并保留原 hash；新 JWT 行
  `token_hash=NULL` 且必须有来源 key 和完整 JWT grant 元数据，以约束防止混合状态。
- 增加 replay guard、proof 消费表及 nonce 状态。replay 行不级联随主体删除。

迁移一次性撤销旧 active bearer sessions 和缺少可信 DPoP 绑定的 active keys，保留
历史和来源审计。不能通过迁移补一个占位 jkt 或允许攻击者首次交换时认领旧 key。
重复 migrate 必须保留迁移后创建的新 JWT grant。迁移窗口先停止旧网关，防止旧实例
继续签发 bearer 或绕过新的 replay 合同；回滚部署需要明确恢复方案，不能无声降级。

所有 Agent HTTP fixture 要切换到真实测试签名密钥、公钥管理员绑定、nonce 和 DPoP
helper。测试私钥只存在于测试 fixture；不能给生产增加“测试时接受任意 token/proof”
开关。旧 opaque 历史可查询但不能被新的身份入口 fallback 接受。

## 9. 分阶段所有权与首片验收

先冻结 domain 类型、时间单位、claim 名称、nonce 状态和锁顺序，再并行实现：

| 所有者 | 文件/责任边界 |
| --- | --- |
| Identity | `veilway-identity` 新 Agent JWT、key ring、JWK thumbprint、DPoP 模块；独立密码学测试向量 |
| Agent 客户端（Identity owner） | `tools/agent-dpop-client/` 最小参考工具、受限密钥文件和 README；与 Transport owner 共同维护独立进程公开 E2E |
| Domain / Store | `veilway-domain` 新 grant/receipt 接口；`veilway-persistence` SQLite、PostgreSQL、迁移与事务共享合同 |
| Transport | exchange / MCP / proxy / SSE 的真实请求认证与挑战；HTTP、上游零调用及跨实例测试 |
| Root / 集成 | server 配置与 wiring；web 公钥可信绑定输入/展示；部署样例、文档、统一出口 |

阶段 A 冻结接口和公共行为红灯；阶段 B 各层实现；阶段 C 接通真实 HTTP 与共享 PG；
阶段 D 验证迁移、密钥轮换、故障、SSE、浏览器管理入口并更新账本。只有 A–D 完成后
才记录本首片完成；不提前用某个 crate 的绿灯替代整个竖切面的结果。

最低验收矩阵如下；分层执行记录见 [仓库](35-agent-jwt-dpop-persistence-verification.md)、
[身份与客户端](36-agent-jwt-dpop-identity-verification.md)、[HTTP](37-agent-jwt-dpop-transport-verification.md)
和 [Web/启动](38-agent-jwt-dpop-web-startup-verification.md)。以下是本切片的验收合同；
已执行场景以这些记录及检查点28为准，不把所有故障注入位置都视为已实测：

1. 管理员创建预绑定 key → nonce bootstrap → 解析真实 JWT → DPoP MCP POST、GET
   和 proxy 成功。仅盗取 client key、没有绑定私钥，不能交换会话。
2. issuer、audience、kid、signature、typ、alg、JWK、完整身份/时间/scope/cnf 与 grant
   不符，以及 `ath` / `htm` / `htu` / nonce 不符时拒绝，真实上游调用数为零。重复 header、
   JSON 成员、歧义 URL 和 Host / Forwarded 注入同样覆盖。
3. 两个真实网关实例、独立池/进程、共享 PostgreSQL，同时提交同一 proof 最多一个
   准入及上游调用；数据库重开后仍拒绝。SQLite 同主机双进程复用同一仓库合同。
4. 在安全保留窗口内，同 jkt 跨 session、轮换后 key 或路由仍不能复用 proof jti；不同
   jkt 的同字面 jti 可独立准入。同一个有效 nonce 配合不同新 jti 可以成功，明确 nonce
   不是一次性。回收后原 proof 仍因时间/nonce 失效而拒绝，不声称永久保存历史 jti。
5. nonce 过期、预生成、强制 nonce 后缺失、proof 时间边界；先验签后等待锁跨过
   iat/exp 截止也拒绝。用受控 DB/time fixture 验证可控拒绝只提交水位、前跳水位提交后
   的回拨拒绝、GC 提交水位后才清理，以及提交失败时不清理；不扩大未提交观测的保证。
6. 极小 global / workspace / jkt 容量、nonce 挑战容量及数据库故障均失败关闭；活跃
   proof 不能被淘汰。独立 GC 提交后新 proof 可准入，旧 proof 因原时间窗口仍拒绝。
7. 签发插入失败/事务取消不留下 grant、last_used 或 proof；签发成功后签名失败使用
   新 proof 才可重试。准入 commit 后 handler 失败不释放 proof；fresh-proof 重试可能
   再次调用业务，测试说明这种行为不构成 exactly-once。
8. 撤销/轮换与 issue / authorize 并发，撤销先提交后的 fresh-proof 准入拒绝；轮换继承
   原 jkt 和 ceilings。JWT signer 新旧公钥重叠可验，移除/禁用旧 key 后拒绝旧签名。
9. SSE 首次 proof 仅消费一次；事件/周期可正常复检；重连需要新 proof；到期/撤销/
   数据库错误关闭。测试不要求把原 proof 永久保留到 SSE 结束，也不重复消费它。
10. 真实本地 TLS fixture 与反向代理/public-origin 路由合同；旧 schema 真实迁移、重开、
    历史保留和重复 migrate；全部现有 Agent fixture 使用生产认证路径，不加旁路。
11. 参考客户端按 §7.1 的 README 从 public JWK 管理员绑定走到真实 TLS 请求，覆盖
    nonce / session / fresh proof / replay / 撤销；可运行产物与示例一同交付，不能以测试
    helper 替代。检查私钥文件权限、敏感日志和 redirect 行为。

最终二进制已通过SQLite与真实PostgreSQL各一项本地TLS双网关闭环，以及两项真实Rust/SQLite
Chromium回归。工作区默认ignored项仍为未在默认命令执行；真实PG合同的分批执行另有记录。
取消注入覆盖等待锁阶段；签名失败不退还proof由提交后签名的事务结构与源码审查支撑，
没有专门signer故障注入证据。产品镜像与远程CI未在本轮重跑；同主机测试不证明跨主机时钟或HA。

本文件定义验收合同；实际测试结果以各层记录和任务计划统一出口为准，不以提案代替证据。尚未交付的 OAuth/OIDC、
业务幂等、企业 IdP、真实通用客户端和生产多实例运维边界继续按
[原生连接运行说明](84-native-connection-operations.md) 追踪。
下一切片的 [Capability分钟配额合同](39-capability-quota-plan.md) 与
[ADR-0008](adr/0008-capability-minute-quota.md) 已记录设计选择，尚不构成配额实现或验收证据。

## 10. 一手依据

- [RFC 9449 — DPoP](https://www.rfc-editor.org/rfc/rfc9449.html)：§4 proof，§5 token
  请求，§6 confirmation，§7 resource 请求，§8–9 nonce，§11 replay 与内容完整性边界。
- [RFC 9068 — JWT access token profile](https://www.rfc-editor.org/rfc/rfc9068.html)：
  claims、JOSE header、issuer/audience/签名验证与算法支持。
- [RFC 7638 — JWK Thumbprint](https://www.rfc-editor.org/rfc/rfc7638.html)：必要公钥
  成员、规范化排序、SHA-256 和 base64url。
- [RFC 8707 — Resource Indicators](https://www.rfc-editor.org/rfc/rfc8707.html)：资源
  标识与 audience 语义；不等于请求 endpoint htu。
- [RFC 8705 — OAuth mTLS](https://www.rfc-editor.org/rfc/rfc8705.html)：可选后续 sender
  binding 路线须绑定实际 TLS peer certificate，不能信任任意 forwarded cert header。
- [MCP 2025-06-18 Authorization](https://modelcontextprotocol.io/specification/2025-06-18/basic/authorization)
  与 [MCP 2025-11-25 Authorization](https://modelcontextprotocol.io/specification/2025-11-25/basic/authorization)：
  resource / AS metadata、PKCE、resource 参数和 HTTP token 使用方式。
