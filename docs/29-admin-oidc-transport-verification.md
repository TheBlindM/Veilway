# 管理员 OIDC HTTP 链路

> PostgreSQL 控制面存储相关段落已过时，见 [ADR-0023](adr/0023-sqlite-storage-and-proxy-boundary.md)。当前只维护 SQLite；旧 PostgreSQL 迁移、测试和部署记录不是当前支持承诺或待办。上游 PostgreSQL 应用代理不受影响。

日期：2026-10-09。状态：HTTP/持久化/提供器/真实浏览器本地闭环及冻结源码的统一工作区验证均已通过。

对应 [ADR-0005](adr/0005-administrator-oidc.md)、P2-01 与 D-005。身份提供器、数据库和浏览器证据分别见 [26](26-oidc-provider-verification.md)、[27](27-admin-identity-store-verification.md)、[28](28-admin-oidc-web-verification.md)。这不是全项目生产验收。

## 部署合同

显式选择 `VEILWAY_ADMIN_AUTH_MODE=oidc`，并配置：

| 配置 | 含义 |
|---|---|
| `VEILWAY_OIDC_ISSUER` | 固定且精确匹配的发行者 HTTPS URL |
| `VEILWAY_OIDC_CLIENT_ID` | 为 Veilway 注册的客户端 |
| `VEILWAY_OIDC_CLIENT_SECRET` | 可选；未配置为 public client，配置后使用 client_secret_basic |
| `VEILWAY_PUBLIC_ORIGIN` | 唯一公开 origin，不含路径、查询或末尾斜杠 |
| `VEILWAY_OIDC_ADMIN_SUBJECTS_JSON` | 非空 subject 字符串数组；仅固定发行者的这些主体有全平台管理权限 |
| `VEILWAY_OIDC_SESSION_TTL_SECONDS` | 300–28800 秒，默认 3600 秒 |

在 IdP 注册准确回调 `${VEILWAY_PUBLIC_ORIGIN}/api/v1/auth/callback`，支持 code、RS256 和 S256 PKCE。前端授权范围固定为 `openid profile`。本版本只提供 platform_admin；不按 email、域名或 IdP 登录成功自动授权，不含 workspace 角色或 Groups 管理。

反向代理负责 HTTPS 并保留公开 Host；网关不信任 Forwarded/X-Forwarded-* 来改变认证 origin。生产 cookie 使用 `__Host-`、Secure、HttpOnly、Path=/ 和 SameSite=Lax。显式 `VEILWAY_DEV_MODE=true`、literal loopback listener 及 `VEILWAY_OIDC_ALLOW_INSECURE_LOOPBACK=true` 才允许本机 HTTP 测试；开发 cookie 没有 `__Host-`。

OIDC 模式不得同时设置 `VEILWAY_ADMIN_TOKEN`；provider 故障不回退为 bootstrap。默认 bootstrap 模式继续要求显式强令牌，开发默认值只在原有 loopback 开发门禁内可用。`--migrate` 保持独立，不要求配置管理员或联系 IdP。OIDC startup 只验证配置，discovery 在登录时执行。

## 登录与控制面合同

`GET /api/v1/auth/config` 返回显式模式。`GET /api/v1/auth/session` 对匿名/失效凭证返回 authenticated=false；数据库故障返回错误。有效 OIDC 会话返回安全身份、到期时间和 CSRF 值，不返回 cookie 或上游 token。前端将 CSRF 保存在内存。

`GET /api/v1/auth/login?redirect=/settings` 生成随机 state、独立 HttpOnly browser binding，以及由二者按不同域标签导出的 nonce/PKCE verifier。数据库只保留 hash 与最多五分钟的待处理记录；同一浏览器再次开始登录会复用 binding 并替换旧 pending state。回调在 token exchange 前原子消费 state 与 browser binding；非法、跨浏览器、重放和未映射主体均不能建立会话。失败只重定向到 `/login?error=oidc_failed`，不回显上游参数。未消费 pending 的旧/无关回调不清除浏览器 cookie，避免中断仍有效的登录。返回路径限制为本地绝对路径。

成功登录创建独立随机服务端会话，持久化 hash、身份及期限，并原子替换浏览器旧会话。每次控制面访问重新检查当前进程的固定 issuer/subject 映射。映射来自启动配置，修改后需重启/重部署各实例；尚未更新配置的旧实例仍使用旧映射，不承诺跨实例实时配置广播。撤销阻止后续鉴权，不追溯取消已经获准执行的操作。管理写请求和 `POST /api/v1/auth/logout` 同时检查精确 Origin 与 session 绑定的 `X-CSRF-Token`；logout 先持久撤销，再清除 cookie。它只退出 Veilway，不退出 IdP 的 SSO。

管理路由统一通过 guard；Agent `/sessions` 密钥交换、MCP 和 proxy 保持各自授权边界。所有 API 响应 no-store，回调添加 no-referrer。

## 管理审计与故障语义

管理审计独立于 Agent AuditEvent，仅保留已验证身份、session ID、动作、结果、方法、匹配的路由模板及服务端随机 request ID；不保存请求体、query、cookie、token、授权码或任意客户端 request ID。HTTP Trace 也只记录方法和路由模板，未知路由记为 unmatched。

管理 handler 执行前必须持久化 `management.authorized`；审计不可用时不执行业务操作。结果记录为 `management.completed`。每次审计 INSERT（包括连接池与数据库锁等待）限制两秒：前置失败返回安全错误，已提交业务/撤销的完成审计失败只记录安全错误日志，保留原来的成功响应。这避免用 500 暗示已提交写入可以安全重试；缺失完成事件仍需运维处理，不承诺 exactly-once 或业务回滚。

登录完成事件无法持久化时不发 session cookie，并尝试撤销新会话。若会话替换已经提交，旧浏览器会话也可能失效，需要重新登录。未认证探测和未消费登录事务的随机回调不创建持久审计行；只有已认证的拒绝与已消费、有容量限制的登录失败入库，避免匿名错误路径无界分配审计行。更完整入口限速和审计保留/清理仍属独立任务。

## 已执行验证

- HTTP tracer 先后取得缺失入口/回调、Trace query 泄露、缺失身份审计、旧回调错误清 cookie、匿名 audit 行分配的红灯，再验证修复。
- 独立审查推动 issuer 在管理配置层限制到存储可接受的 2048 字节、重复登录 binding 复用、可选 profile 过长不阻断登录。提供器的 response_mode 和前端 storage 降级问题另见 26/28。
- HTTP 安全矩阵通过 wrong-browser、8 路并发回调仅一次 exchange、未映射主体、重复 cookie、Host/Forwarded 伪造、旧 session 替换隔离、同 store 上加载更新 allowlist 的实例拒绝已移除主体的旧会话、不安全 redirect、过长 profile 和数据库故障 500。Trace 捕获包含真正 code exchange 成功路径。
- 最终工作区运行中的 `http_api` 套件 **42 passed / 6 ignored**（0.77 秒），包括 HTTPS 下 `__Host-`、Secure、HttpOnly、Path=/、SameSite=Lax 与无 Domain 的 cookie 合同。默认跳过的六项为下面单独执行的 PostgreSQL 故障测试。
- 真实 PostgreSQL 故障矩阵 **6 passed**（16.33 秒）：前置审计 RAISE/阻塞均无 workspace 写入；完成审计阻塞仍返回已提交 201；logout 完成审计阻塞仍返回 204 且旧 session 撤销；login 完成审计 RAISE/阻塞均不发 cookie。四个阻塞场景均先取得五秒外层超时红灯，修复后通过。测试 trigger 只用于故障注入，业务结果通过 HTTP/公开 store API 验证，临时容器已清理。
- 提供器 **24** 项、双数据库管理员仓库 **17** 项、前端 **31** 单测/**15** fixture Chromium、**2** 真实服务 Chromium 与 **8** 启动/迁移测试分别见 26–28。

```sh
cargo test -p veilway-transport --locked --test http_api
cargo test -p veilway-transport --locked --test http_api oidc_audit_postgres -- --ignored --test-threads=1
```

冻结源码后，`cargo test --workspace --locked --quiet` 最终退出 0：**358 passed / 0 failed / 38 ignored**，日志 `/tmp/veilway-checkpoint26-workspace-final.log`。`cargo fmt --all -- --check`、全 targets 严格 Clippy 和 credential 无 HTTP feature 构建均通过。最新服务二进制的两项真实浏览器测试再次通过（8.9 秒），日志 `/tmp/veilway-checkpoint26-live-final.log`。Core 正常依赖树仍无应用插件、SDK 或协议测试库。

首轮全量曾在既有容器 owner 测试发现 fork→exec 继承持锁描述符的竞态；诊断后在最后一个 owner 引用析构时显式解锁，保留活动恢复/清理工作的 Arc 生命周期。最终全量包含 **11 项**恢复回归，另两项真实 Docker SIGKILL 恢复与 Host 退出清理已单独通过，测试容器无残留。首轮失败日志保留在 `/tmp/veilway-checkpoint26-workspace-first.log`；根因、红绿及独立审查见[原生连接运行说明](84-native-connection-operations.md)。

38 项默认 ignored 不代表全部已执行；本轮真实 PostgreSQL、Docker 等显式验收分别按上述记录计数。既有 `russh 0.54.5` future-incompatibility 提示仍保留。CI 定义包含 PG 仓库及上述故障用例，尚未远程运行；本轮没有重建产品镜像。

## 外部出口

本地 loopback IdP fixture 不是外部企业 IdP 部署。真实 HTTPS/TLS、反代、多实例与数据库 HA、运营主体下线、外部密钥轮换演练仍需独立证据。Agent audience/scope/replay、完整 RBAC、审计保留/导出也不由本切片关闭。
