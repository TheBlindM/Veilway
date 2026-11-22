# 74. 本地账户安全设置验收记录 (Account Security Verification)

> PostgreSQL 控制面存储相关段落已过时，见 [ADR-0023](adr/0023-sqlite-storage-and-proxy-boundary.md)。当前只维护 SQLite；旧 PostgreSQL 迁移、测试和部署记录不是当前支持承诺或待办。上游 PostgreSQL 应用代理不受影响。

对应规范：[73-account-security-spec.md](73-account-security-spec.md)
状态：核心功能已实现并通过自动化验收；真实浏览器 Passkey 手势与真实认证器尚未在本次环境执行。

## 1. 交付范围

- 控制台新增 `/settings/security`：密码管理、Passkey 登录、两步验证、删除账户四张卡片及对应弹窗。
- 新增本地账户安全 API（密码、TOTP、恢复代码、Passkey 注册/删除、Passkey 登录、账户删除）。
- 新增 SQLite `0037_account_security.sql` 与 PostgreSQL `0027_account_security.sql`。
- 登录页支持 `TWO_FACTOR_REQUIRED` 后补输 TOTP/恢复代码，以及“使用通行密钥登录”。
- 管理员重置密码改为同时清除 Passkey/TOTP/恢复代码并撤销全部会话；账户删除会撤销其 Agent 设备。
- 密码最小长度从 6 提升到 8（登录/注册/用户管理/邀请加入/账户安全页一致）。

## 2. 自动化验收

### Rust

| 套件 | 结果 |
| --- | --- |
| `cargo test -p veilway-transport --lib` | 7 passed |
| `cargo test -p veilway-transport --test http_api` | 100 passed / 7 ignored |
| `cargo test -p veilway-persistence` | 103 passed / 60 ignored（PostgreSQL 容器专项按环境忽略） |
| `cargo clippy --workspace --all-targets -- -D warnings` | 通过 |

新增测试内容：

1. `totp::tests::rfc6238_vectors_match_at_six_digits`：RFC 6238 SHA-1 向量，6 位截断。
2. `totp::tests::clock_window_accepts_one_step_and_rejects_replay_material`：±1 步窗口与非法输入。
3. `totp::tests::secrets_and_recovery_codes_round_trip`：20 字节密钥、Base32 往返、16 字符恢复代码哈希稳定。
4. `webauthn::tests::a_synthetic_authenticator_can_register_then_assert`：合成 P-256 认证器完成注册与断言，验证错误来源、错误挑战、计数器不前进、签名篡改全部失败。
5. `account_security::password_change_rotates_sessions_and_requires_the_current_password`：错误旧密码 403、7 字符新密码 400、同密码 400、成功后旧浏览器失效而当前浏览器保留、旧密码不能登录、新密码可以登录。
6. `account_security::totp_can_be_enabled_replayed_recovered_and_disabled`：设置、确认、密码登录要求 2FA、错误码 401、正确码登录、同码重放失败、恢复代码单次消费、停用后仅密码登录。
7. `account_security::passkey_availability_follows_the_console_origin`：IP 来源拒绝 Passkey 并返回原因，选项接口 400；域来源下的完整流程见第 10 项。
8. `account_security::account_deletion_blocks_owners_and_the_last_administrator`：最后管理员删除 409；普通成员删除 204、Cookie 清除、旧密码登录 401；管理员仍可列出用户。
9. `account_security::administrator_password_reset_clears_second_factors_and_sessions`：启用 2FA 后密码登录 401；管理员重置后当前会话失效，新密码无需 2FA 可登录。
10. `account_security::passkey_registration_options_require_a_password_and_a_domain_origin`：错误密码 403、域来源返回 ES256/必选 resident key/UV 选项、ceremony 单次消费、完整注册 + Passkey 登录 + `last_used_at` 更新。
11. `account_security::password_change_requires_second_factor_when_enrolled`：启用 2FA 后仅凭当前密码改密返回 403；提交恢复代码后改密成功，并可用新密码 + 另一恢复代码登录。
12. `account_security::localhost_is_an_allowed_loopback_development_origin`：显式 loopback 模式下 `http://localhost` 可作为本地开发来源，未开启时仍拒绝纯 HTTP；HTTPS 域来源正常。
13. 原 `local_members::platform_admin_can_manage_users_and_toggle_registration` 更新：管理员重置密码后旧会话按新语义失效，测试重新登录后再断言普通成员权限 403。

### Web

| 检查 | 结果 |
| --- | --- |
| `pnpm test` | 124 passed / 22 files |
| `pnpm typecheck` | 通过 |
| `pnpm lint` | 通过（0 warning） |
| `pnpm format:check` | 通过 |
| `pnpm build` | 通过（SecurityPage chunk 生成） |

新增测试内容：

1. `account-security.test.ts`：安全页渲染四张卡片、Passkey 不支持提示、删除阻断原因；密码弹窗校验不一致并携带 `X-CSRF-Token` 提交；2FA 设置向导渲染二维码、显示分组密钥、提交六位码并一次性展示恢复代码；登录返回 `TWO_FACTOR_REQUIRED` 后补交 `totp_code` 成功。
2. `webauthn.test.ts`：base64url 选项转 ArrayBuffer、`navigator.credentials.create/get` 结果序列化、取消手势的错误文案。

## 3. 手工/环境验证

| 场景 | 结论 |
| --- | --- |
| 浏览器 Passkey 注册/登录真实手势 | 未执行：本次无真实认证器和交互式浏览器；协议层由合成认证器与 HTTP 全流程覆盖 |
| IP 地址部署的 Passkey 可用性 | 按规范拒绝，页面显示原因 |
| SQLite 迁移 0037 | 测试内存库与持久化套件全部通过 |
| PostgreSQL 迁移 0027 | SQL 与 SQLite 版本一一对应；未在本机启动 PostgreSQL 容器，专项测试按既有方式忽略 |
| 主密钥缺失时设置 TOTP | 失败关闭，返回配置错误，不写明文 |
| 管理员重置密码 | 清除二次验证并撤销会话，作为丢失认证器的恢复路径 |

## 4. 安全断言

- TOTP 密钥以 AES-256-GCM 密文落库；数据库行不含 Base32 密钥。
- 恢复代码只存 SHA-256 哈希，一次性消费；重新生成删除旧代码。
- WebAuthn 挑战明文不落库；只保存 SHA-256，ceremony 单次消费且 5 分钟过期。
- Passkey 断言校验 origin、RP ID hash、UP/UV、credential id、ECDSA 签名与计数器；失败统一返回通用错误。
- 所有账户安全接口经管理 Guard：本地会话 Cookie + 同源 CSRF + 管理审计。
- 已登录账户的重认证失败返回 `403 CAPABILITY_DENIED` 而不是 `401`，避免前端把一次输错密码误判为会话过期并强制登出。
- 密码、验证码、恢复代码、TOTP 密钥与私钥不进入审计、日志、错误消息或 URL。
- 账户删除硬删除本地用户数据并撤销其设备；审计事件保留主体标识以满足追溯要求。

## 5. 已知限制与后续

1. 真实浏览器/认证器端到端未运行。建议在 HTTPS（或 `localhost`）部署后补充 Playwright + 虚拟认证器（如 Chrome DevTools Protocol WebAuthn）用例。
2. 未验证 attestation；第一方 passkey 场景下明确不作为信任来源。若未来需要设备证明，应引入独立信任评估，而不是在当前代码上追加“看起来验证了”的字段。
3. 仅支持 ES256。主流平台认证器满足；未来可扩展 Ed25519，但需增加 COSE OKP 解析与测试向量。
4. OIDC 账户的安全设置仍由 IdP 负责；页面只显示说明，不提供跨 IdP 的 MFA 管理。
5. 管理员目前通过“重置密码”统一清除 2FA/Passkey，尚未提供独立的管理端“重置 Passkey/停用 2FA”按钮。
6. 可信设备、登录通知、强制 2FA 策略未实现。
7. 唯一平台管理员丢失认证器与恢复代码后无系统内恢复入口；管理员密码重置不会自动撤销 Agent 设备。这两项边界见规范“Further Notes”。
