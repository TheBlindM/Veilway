# ADR-0032 通用 SSH 交互认证与 TOTP 凭证

日期：2026-12-28。状态：**accepted**。关联决策：[ADR-0013](0013-ssh-first-use-host-trust.md)、[ADR-0019](0019-simple-shared-space-permissions.md)、[ADR-0021](0021-account-bound-agent-access.md)、[ADR-0022](0022-native-connection-sessions.md)、[ADR-0027](0027-inline-application-credentials.md)、[ADR-0029](0029-open-source-v0-1-native-gateway-boundary.md)。

## 背景

无论普通 Linux 主机启用 `pam_google_authenticator`（存在 `publickey/password,keyboard-interactive` 串联与 `PasswordAuthentication no` + `KbdInteractiveAuthentication yes` 纯 PAM 接管两种主流 `sshd` 形态），还是接入云堡垒机与 JumpServer，上游 SSH 服务都会在开放会话通道前要求完成 `keyboard-interactive` 多步验证。若将交互逻辑与特定堡垒机厂商文案绑定，或禁止跨人共享自动 TOTP 与连接复用，将导致标准 Linux 双因素主机无法接入，且 Agent 连续执行两条 SSH 命令会在同一 30 秒时间步内触发上游 `DISALLOW_REUSE` 防重放失败。

## 决策

1. **厂商无关的通用 SSH `keyboard-interactive` 协议引擎**
   `ssh-tunnel` 应用支持 `interactive_auth`（`off` | `if_requested` | `require_input`）：
   - 同时兼容首步认证（`password` / `private_key` / `certificate` / `ssh_ca`）返回 `partial_success: true` 后进入 `keyboard-interactive`，以及密码认证在服务端仅开放 `keyboard-interactive`（纯 PAM 栈）时由网关向首轮无回显密码提示自动填入一次主密码并继续后续 MFA 轮次；
   - 验证发生在主机指纹校验通过后、开放会话通道前，任何挑战与应答内容均不写入会话活动记录、实时活动流或终端录制；MCP 表面不新增任何验证码提交工具。

2. **一等 `totp` 凭证（内联与可复用对齐、本人当期码查看与防锁号熔断）**
   - 凭证类型新增 `totp`（保存加密的 Base32 密钥、算法 `SHA1/SHA256/SHA512`、6–8 位数与周期，支持浏览器端解析 `otpauth://` URI），与密码和私钥一致同时支持**应用内联凭据**（含原地提升为可复用凭证）与**可复用凭证**；
   - 仅凭证所有者本人在通过 CSRF 校验的控制面会话中可查看当期动态码与剩余秒数（响应强制 `Cache-Control: no-store`），任何接口永不回显种子，共享空间其他成员不可查看动态码；
   - `ssh-tunnel` 新增可选 `totp` 凭据槽位与应答模式（`auto` | `confirm` | `manual`）：内置通用 OTP 提示与编号式 MFA 菜单识别（覆盖 `Verification code`、`One-time password`、`OTP`、`TOTP`、`Authenticator`、`MFA code`、`动态口令` 等主流 PAM 与堡垒机提示），并支持应用级可选自定义提示匹配词；单次连接最多自动提交一次动态码，且同一 `(应用, TOTP 凭证)` 在同一时间步内一旦遭遇上游认证拒绝即触发熔断，不再自动重提同一动态码，未知或异常多轮提示一律安全回退人工。

3. **共享空间风险确认与按发起人路由的人工交互（`local` 与 `oidc` 统一支持）**
   - 将启用自动 TOTP 的 SSH 应用共享至共享空间（或在已共享应用上开启自动 TOTP）时，控制台要求应用所有者显式确认风险提示（空间有效成员建连时网关将自动代填上游动态码，不向成员披露种子或动态码），确认后即可共享；
   - 需要人工回答或确认的 SSH 交互挑战统一按认证主体 `(issuer, subject)` 绑定至**当前发起连接（或发起连接检测）的用户本人**控制台会话，同时支持 `local` 与企业 `oidc` 模式；设备身份仅能触发连接，无权读取或代答挑战。

4. **默认启用私密目录 OpenSSH `ControlMaster` 短时连接复用**
   对启用交互认证或绑定 TOTP 的 SSH 本地隧道，Agent 接入端默认在 `0700` 临时私密目录内启用 OpenSSH `ControlMaster` 短时连接复用（应用配置可显式关闭），使同一隧道内连续的 `ssh` 命令复用同一条已认证上游连接，规避 30 秒窗口内上游 OTP 防重放（`DISALLOW_REUSE`）拒连。
