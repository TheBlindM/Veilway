# 73. 本地账户安全设置规范 (Account Security Spec)

> PostgreSQL 控制面存储相关段落已过时，见 [ADR-0023](adr/0023-sqlite-storage-and-proxy-boundary.md)。当前只维护 SQLite；旧 PostgreSQL 迁移、测试和部署记录不是当前支持承诺或待办。上游 PostgreSQL 应用代理不受影响。

状态：已实现并完成端到端验收
标签：`ready-for-agent`, `domain:identity`, `security:account`

## Problem Statement

Veilway 的本地账户此前只有“用户名 + 密码”一种登录方式：

1. 用户无法自行修改密码，只能由平台管理员在用户管理页重置；管理员重置还会保留旧的会话，密码变更后旧浏览器仍然可用。
2. 没有第二因素。密码一旦泄露（复用、钓鱼、日志泄漏），账户和其可管理的应用、凭证、Agent 接入即可被直接接管。
3. 没有抗钓鱼的登录方式。密码和一次性验证码都可能被实时钓鱼代理截获。
4. 没有自助删除账户的路径。用户离开组织后只能由管理员删除；管理员账户也可能因为担心误删而长期保留。
5. 旧密码策略只要求 6 个字符，低于当前对管理面账户的合理基线。

new-api 的安全设置页给出了清晰的产品形态：密码管理、Passkey 登录、两步验证、删除账户四张卡片。本规范参考其交互与安全语义，但按 Veilway 的本地账户、会话 Cookie、CSRF 和管理审计模型重新实现，而不是复制其 Go 架构。

## Solution

在 `/settings/security` 提供“账户安全”页面，只对本地账户显示，包含：

1. **密码管理**：校验当前密码（启用两步验证时还必须提交 TOTP/恢复代码）后设置新密码；新密码 8–128 个字符，必须与旧密码不同；成功后保留当前浏览器会话、撤销该账户其余全部管理会话。
2. **Passkey 登录**：使用 WebAuthn 注册可发现凭据（resident key），要求用户验证（指纹/面容/屏幕锁）；不信任、不保存认证器证明（attestation）；登录时校验 RP ID、来源、挑战、签名和计数器。
3. **两步验证（TOTP）**：RFC 6238（SHA-1、6 位、30 秒、±1 步）；密钥使用与凭证库相同的 AES-256-GCM 主密钥加密落库；登录密码通过后必须再提交 TOTP 或一次性恢复代码；启用时生成 10 个高熵恢复代码，仅返回一次。
4. **删除账户**：要求当前密码；启用两步验证时还要求 TOTP/恢复代码；拥有工作区或为最后一名平台管理员时拒绝；成功后硬删除账户及其会话、Passkey、两步验证材料、工作区成员关系、应用授权、设备归属并撤销其设备。
5. **管理员恢复路径**：平台管理员重置某用户密码时，在同一事务内清除该用户的 Passkey 与两步验证并撤销全部会话，避免用户丢失认证器后永久无法登录。

所有敏感操作都在管理端 Guard 之后执行，因此自动获得同源 CSRF 校验和管理审计（`management.authorized` / `management.completed`）。

## User Stories

1. As a local account holder, I want to change my password with my current password, so that a leaked password can be rotated without an administrator.
2. As a security-conscious user, I want a password change to sign out other browsers, so that a stolen session cannot survive the rotation.
3. As a local account holder, I want to register a passkey and sign in with my fingerprint or screen lock, so that phishing and password reuse cannot take over my account.
4. As a user with a passkey, I want to see its last-used time and remove it, so that I can revoke a lost or shared device.
5. As a local account holder, I want to enable TOTP two-step verification and receive recovery codes, so that a stolen password alone is insufficient.
6. As a user who lost their authenticator, I want to sign in with a one-time recovery code, so that I am not locked out.
7. As a user who suspects recovery codes leaked, I want to regenerate them after proving my password and a current TOTP code, so that the old codes stop working.
8. As a user who is leaving, I want to delete my own account after proving my identity, so that my sessions and credentials do not remain active.
9. As a workspace owner, I want account deletion to be blocked until I transfer ownership, so that a workspace cannot be left without an owner.
10. As a platform administrator, I want a password reset to also clear second factors and sessions, so that a locked-out user has a safe recovery path.
11. As a security auditor, I want every security mutation to be attributable in the management audit without storing passwords, TOTP seeds or recovery codes.
12. As an operator serving the console on an IP address, I want a clear explanation that passkeys require a domain name, so that I can configure the deployment correctly.

## Implementation Decisions

### 1. 范围与身份模式

- 页面和 API 只对 `AdminAuth::Local` 生效。OIDC 会话显示“由身份提供商管理”，不提供本地密码、Passkey、两步验证和删除操作（历史 `bootstrap` 模式已随 [ADR-0029](adr/0029-open-source-v0-1-native-gateway-boundary.md) 退役）。
- 所有接口位于 `/api/v1/account/...`，由现有管理员 Guard 保护；Guard 为本地用户注入 `HumanActor(UserId)`，接口不接受调用方传入的用户 ID。
- 密码登录接口 `/api/v1/auth/sign-in` 增加可选 `totp_code`；Passkey 登录使用独立的匿名端点。

### 2. 密码策略与会话

- 本地密码：8–128 个字符（按 Unicode 字符计数），最多 512 字节；Argon2id（沿用现有参数与并发信号量）。
- 修改密码必须提交当前密码；启用两步验证时必须同时提交 TOTP 或恢复代码；新密码与当前密码相同直接拒绝。
- 成功后调用 `revoke_other_local_sessions`：撤销同 issuer/subject 的其它 `admin_sessions`，保留当前 Cookie 对应的会话哈希。
- 管理员重置密码改为 `reset_local_credentials`：同一事务内更新密码、删除 Passkey/TOTP/恢复代码、撤销全部会话。这是丢失认证器后的唯一恢复路径，因此平台管理员拥有等效接管能力；该能力已被管理审计记录。
- 前端在用户管理页隐藏“重置密码”按钮对当前登录管理员自身的入口，避免自助管理员在不知情时被登出；本人应使用账户安全页。

### 3. TOTP 与恢复代码

- 参数：HMAC-SHA-1、6 位、30 秒周期、接受当前及前后各一步；密钥 20 字节，Base32 显示。
- 密钥在持久化层使用 `seal_secret`（AES-256-GCM，随机 96 位 nonce）加密；数据库只有密文与 nonce。缺少主密钥时设置失败关闭（400），不会明文落库。
- 待确认密钥存入 `account_totp.enabled = 0`；确认时校验六位码并将 `confirmed_at`、`last_used_step` 写入，同时插入 10 个恢复代码哈希。
- 防重放：`consume_totp_step` 以 `last_used_step < step` 为条件原子更新，同一时间步的验证码只能成功一次；恢复代码用 `used_at IS NULL` 条件原子消费。
- 恢复代码：16 个 Base32 字符（约 80 bit，排除易混淆字符），展示为 4 组；数据库只保存带域分离前缀的 SHA-256 十六进制哈希。一次性使用；重新生成会删除全部旧代码。
- 停用两步验证要求当前密码 + 当前 TOTP 或恢复代码；重新生成恢复代码要求当前密码 + 当前 TOTP（不接受恢复代码），与 new-api 的 `2fa` method 约束一致。
- 启用/停用/重新生成后撤销其它会话。

### 4. Passkey（WebAuthn）

- Relying Party 从 `LocalAuth.origin` 推导：RP ID 为 host，origin 必须与配置完全一致。拒绝 IP 地址（WebAuthn RP ID 不支持 IP）、非 HTTPS（`localhost` 的 HTTP 除外）与路径/查询参数。
- 仅支持 ES256（P-256/SHA-256）；注册时声明 `residentKey: required`、`userVerification: required`、`attestation: none`，`excludeCredentials` 去重。
- 服务端自行校验协议：
  - `clientDataJSON` 的 `type`、`origin`、`crossOrigin`；
  - 挑战哈希匹配（数据库只存 SHA-256，不存挑战明文）；
  - `rpIdHash`、UP/UV/AT 标志；
  - 注册：从 authData 解析 AAGUID、credential id、COSE 公钥，写入 SEC1 公钥；
  - 登录：credential id 必须匹配，签名覆盖 `authenticatorData || SHA-256(clientDataJSON)`；
  - 计数器前进（存储值和新值均非 0 时），否则视为可能克隆；
  - 单次使用、5 分钟过期的 ceremony 行。
- 不验证 attestation，因为第一方 passkey 不需要硬件来源证明；代码与文档明确此边界，不把 attestation 当作信任依据。
- 登录使用可发现凭据（`allowCredentials: []`），由 credential id 反查账户，避免登录页用户名枚举。
- **Passkey 登录本身满足第二因素**：它同时具备设备持有与用户验证，因此已启用 TOTP 的账户仍可直接使用 Passkey 登录。这是显式产品决定；如果未来要求 TOTP + Passkey 双因素，应改为登录后强制挑战。
- 注册/删除 Passkey 需要当前密码；启用两步验证时还必须提交 TOTP 或恢复代码，避免仅凭被窃会话新增登录路径。成功后撤销其它会话。`last_used_at` 在每次成功断言后更新。

### 5. 账户删除

- 请求体：`{password, code?}`；启用 TOTP 时 `code` 必填。
- 删除前检查：拥有任意活跃工作区 → 409；平台管理员且活跃管理员数 ≤ 1 → 409。前端同时返回结构化的 `delete_blockers` 用于本地化展示。
- 删除为硬删除：`local_users` 行、全部管理会话、Passkey、TOTP、恢复代码、待消费 ceremony、工作区成员关系、成员应用授权、设备归属与加入申请。账户批准的 Agent 设备在删除前通过现有 `revoke_installation_state` 撤销，避免出现无主设备继续调用上游。
- 审计事件保留：`admin_auth_events` 不以外键绑定 `local_users`，因此删除后仍可追溯“谁在何时执行了删除”；Guard 的完成事件也会记录。
- 删除成功后清除管理 Cookie；前端硬跳转到 `/login`。

### 6. 重认证、限流与审计

- 不引入 new-api 的短期 `X-Security-Proof` 令牌，而是每个敏感操作在请求内重新校验当前密码或第二因素。原因是 Veilway 已有 HttpOnly Cookie + 双提交 CSRF + 管理审计，额外的 step-up 令牌会扩大状态面；代价是每个操作多提交一次密码/验证码，功能等价。
- 密码校验与安全操作复用 `admit_local_auth`（全局 120 次/5 分钟，单账户 10 次/5 分钟）；Passkey ceremony 使用独立的 `admit_local_auth_flow`（全局 120，流程键 300/5 分钟），防止匿名端点刷写数据库。
- 失败信息统一为不泄露账户/凭据状态的安全文本；Passkey 验证失败统一返回 `AUTH_REQUIRED: Passkey verification failed`。
- 不在请求体、审计、日志或错误信息中保存/回显密码、TOTP 密钥、恢复代码、挑战明文或私钥。

### 7. 持久化

迁移 `veilway-persistence/migrations/0037_account_security.sql`（历史 PostgreSQL 控制面迁移已随 [ADR-0023](adr/0023-sqlite-storage-and-proxy-boundary.md) 与 [ADR-0029](adr/0029-open-source-v0-1-native-gateway-boundary.md) 退役）：

| 表 | 内容 |
| --- | --- |
| `account_totp` | 用户主键、密文、nonce、启用标志、确认时间、最后消费步、创建时间 |
| `account_recovery_codes` | 用户、代码哈希（主键一部分）、创建/使用时间 |
| `account_passkeys` | id、用户、credential id（唯一）、SEC1 公钥、计数器、transports、名称、创建/最后使用时间 |
| `account_auth_challenges` | 随机 id、类型、用户（注册时有）、挑战哈希、过期时间、消费时间 |

- 所有用户外键均显式清理；SQLite 不依赖外键级联。
- `account_totp.user_id` 主键保证每账户一条；Passkey 无数量上限但名称在同一用户内唯一，便于 UI 识别。

### 8. 控制台

- 新路由 `/settings/security`，页面标题“Account security”；`/settings` 顶部增加入口卡片，侧边栏将 `/settings/security` 归入 Settings。
- 四张卡片与截图对应：密码、Passkey、两步验证、删除账户；每张卡显示状态标签、说明和右侧主操作。
- 2FA 启用流程：密码 → 扫描二维码/复制设置密钥 → 输入六位码 → 一次性展示恢复代码。二维码由前端 `uqr` 从服务端返回的 `otpauth://` URI 渲染，服务端不生成图片。
- 恢复代码和设置密钥只展示一次；关闭后无法再次查看，只能重新生成。
- 删除弹窗要求输入用户名、当前密码，启用 2FA 时再输入验证码；存在阻断原因时主按钮禁用。
- 所有操作显示可本地化的成功/失败信息；OIDC 会话显示对应说明。

## API Summary

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| GET | `/api/v1/account/security` | 返回 TOTP/Passkey 状态、恢复代码剩余数、Passkey 可用性与删除阻断原因 |
| POST | `/api/v1/account/password` | `{current_password, new_password, code?}`；启用 2FA 时 `code` 必填；撤销其它会话 |
| POST | `/api/v1/account/totp/setup` | `{password}` → `{secret, otpauth_uri}` |
| POST | `/api/v1/account/totp/enable` | `{code}` → `{recovery_codes}` |
| POST | `/api/v1/account/totp/disable` | `{password, code}` |
| POST | `/api/v1/account/totp/recovery-codes` | `{password, code}`（必须是 TOTP）→ 新恢复代码 |
| POST | `/api/v1/account/passkeys/options` | `{password, code?}`；启用 2FA 时 `code` 必填 → WebAuthn 创建选项 + `ceremony_id` |
| POST | `/api/v1/account/passkeys` | `{ceremony_id, name, response}` → Passkey 摘要 |
| DELETE | `/api/v1/account/passkeys/{id}` | `{password, code?}`；启用 2FA 时 `code` 必填 |
| DELETE | `/api/v1/account` | `{password, code?}` |
| POST | `/api/v1/auth/passkey/options` | 匿名：可发现凭据登录选项 |
| POST | `/api/v1/auth/passkey/verify` | 匿名：断言校验并签发会话 |
| POST | `/api/v1/auth/sign-in` | 新增可选 `totp_code`；需要时返回 401 `TWO_FACTOR_REQUIRED` |

## Testing Decisions

- 外部行为测试优先：Axum 路由级集成测试覆盖密码、TOTP、Passkey、删除与管理员重置，不直接断言私有 SQL 辅助函数。
- TOTP 使用 RFC 6238 官方 SHA-1 测试向量（截断为 6 位），并验证 ±1 步窗口、重放和恢复代码单次消费。
- Passkey 使用测试内合成认证器：P-256 密钥、CBOR attestationObject/COSE key、DER 签名，验证注册与断言；同时通过 HTTP 全流程验证挑战存储、账户查找、会话签发与 `last_used_at`。
- Web 测试覆盖安全页渲染、密码修改（含 CSRF）、2FA 启用/恢复代码展示、登录 2FA 重试，以及 WebAuthn JSON↔ArrayBuffer 适配。
- 现有测试中“管理员重置密码后旧用户会话仍可授权”的断言随安全语义变化更新为重新登录后再断言 403。

## Out of Scope

- OIDC / 企业 SSO 账户的 MFA 与 Passkey 管理（由身份提供商负责）。
- 管理员单独“重置 2FA”或“重置 Passkey”按钮；当前由管理员密码重置统一清除。
- 可信设备、记住此设备、登录邮件通知。
- WebAuthn attestation 信任链、Ed25519/其他 COSE 算法、多 RP ID/多来源配置。
- 多因素策略强制（例如工作区要求所有成员必须启用 2FA）。
- 软删除/延迟删除。Veilway 当前选择立即硬删除，并在删除前阻断工作区所有者与最后管理员。
- 并发会话列表 UI；本版本只撤销其它会话，不展示逐个会话。

## Further Notes

- 部署在 IP 地址（如 `https://10.0.0.5`）时 Passkey 不可用，这是 WebAuthn 规范限制。页面会显示服务端返回的原因，其他安全功能不受影响。
- TOTP 密钥与凭证共用 `VEILWAY_MASTER_KEY`；更换主密钥会导致已存 TOTP 无法解密并使登录失败关闭。运维迁移必须同时迁移主密钥，或让受影响用户由管理员重置二次验证。
- 登录页的 Passkey 按钮只在安全上下文（HTTPS 或 `localhost`）显示。本地开发可使用 `http://localhost:<port>`（需显式开启 loopback 例外）；`http://127.0.0.1:<port>` 因 WebAuthn 不接受 IP RP ID 而无法使用 Passkey。
- 本地认证模式下，如果唯一一名平台管理员同时丢失认证器与全部恢复代码，系统内没有自助或 CLI 恢复入口：需要另一名管理员重置，或在部署层恢复数据库/主密钥。生产环境应至少保留两名有效的平台管理员。
- 管理员重置密码会撤销管理会话并清除该账户的二次验证方式，但不会自动撤销该账户此前批准的 Agent 设备；需要时由管理员在 Devices 页面单独撤销。账户自助删除则会撤销其设备。
