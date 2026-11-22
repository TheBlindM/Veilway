# Agent Session audience、scope 与期限的 HTTP 验收

> PostgreSQL 控制面存储相关段落已过时，见 [ADR-0023](adr/0023-sqlite-storage-and-proxy-boundary.md)。旧 PostgreSQL schema、双库契约、Docker fixture 和显式启用命令仅为历史记录，不作为当前运行指引或验收门禁。当前只维护 SQLite，上游 PostgreSQL 原生代理不受影响。

日期：2026-10-09。范围：固定资源 audience、key 签发上限、Agent 入口及 SSE 到期。
局部验证及最终冻结源码的统一工作区出口已通过；首轮预检超时的未决根因仍保留。
仓库与迁移见 [31](31-agent-session-persistence-verification.md)，前端与真实浏览器见
[32](32-agent-session-web-verification.md)，完整合同见 [30](30-agent-session-scope-plan.md)。

## 运行配置与 API

- `VEILWAY_AGENT_AUDIENCE` 必填，1–2048 个可见 ASCII 字节，必须是没有 userinfo、
  query 或 fragment 的 HTTPS URL；保留原字符串逐字比较，不做隐式归一化。
  HTTP 仅限显式 `VEILWAY_DEV_MODE`、literal loopback audience 和监听地址。
- `VEILWAY_AGENT_SESSION_MAX_TTL_MINUTES` 默认 30，严格整数范围 1–60。
  配置错误在建立数据库前拒绝，错误不回显值；`--migrate` 仍独立于身份配置。
- 管理员保护的 `GET /api/v1/session-policy` 返回固定 audience、服务器期限上限
  与有限 scope 枚举。它不更改管理端 `auth/config` 或 OIDC cookie 协议。
- 创建 key 必填 `scopes` 与 `max_session_ttl_minutes`，audience 由服务器赋值。
  列表和一次性创建/轮换结果增加 `session_policy`；历史空策略显示为需重建。
  轮换从数据库锁定记录继承策略，不能借请求字段提升权限。
- `POST /api/v1/sessions` 要求 audience 与 scopes；显式 TTL 超限拒绝，省略时
  取服务器、key 与默认 30 分钟中的最小值。结果返回 `token_type: Bearer`、
  实际 audience/scopes 和 `expires_in`，明文 session 仅出现在这次响应。

## 入口边界

MCP POST 与 GET/SSE 要求 `mcp:access`；proxy 在规则查询、凭据解析和上游请求前
要求 `proxy:access`。两者共用仓库消费验证，固定 audience 来自 `AppState`，
Host、Forwarded 和 X-Forwarded-Host 不能更改它。入口权限不替代现有 Capability。
未知/重复/空 scope、旧缺字段请求与模糊的重复 Authorization 头失败关闭。

SSE 在初始请求、每次目录事件及每 30 秒重新验权；验证错误终止流。
独立到期计时器使空闲流在原会话期限截止，不必等到下一次轮询。
撤销依赖上述复检，不保证同步断开；数据库或目录计算的等待也可能延长检查耗时，
因此 30 秒周期不是撤销断开的硬期限。已经获准开始的业务调用不会被追溯取消。
`Principal` 与插件 RPC 的序列化结构没有新增 audience/scope 字段。

## 红绿与局部结果

对上一检查点的真实服务，通过 HTTP 先取得两个行为红灯：MCP-only key 申请 proxy
scope 返回 201；MCP-only session 进入不存在的 proxy 规则返回 404，证明走到了规则查询。
新实现对同样请求均返回 403。脚本只使用临时 SQLite 和进程，并在结束时回收；
没有读取内部表或打印 key/session。日志分别是
`/tmp/veilway-agent-scope-http-{red,green-live}.log` 与
`/tmp/veilway-agent-entry-http-{red,green-live}.log`。

保留的回归通过 Axum 路由及公开仓库 API 验证：

- `auth/agent_scope.rs` 的 7 项：越权签发拒绝；MCP POST/GET 与 proxy 分别门控；
  同库不同 audience 的实例与伪造头；scope/TTL/旧缺字段拒绝；key ceiling 与轮换；
  空闲 SSE 精确到期；重复 Authorization 拒绝。
- `http_api` 全套 **49 passed / 6 ignored**（2.06 秒）。六项为管理员 OIDC 的
  PostgreSQL 审计故障用例，此次局部命令未启用。
- `proxy_flow` **10 passed**（0.10 秒），包含错误 audience/入口 scope 时真实
  上游收到零请求。首次执行有一个旧测试期待重复 Authorization 转发，现改为
  401/零上游，同时保留单一合法会话的 broker 凭据注入、客户端 token/cookie 不外传断言。
- server 全 tests **76 passed / 5 ignored**，含 5 项新增配置公开矩阵。
  真实 policy API 验证原始 audience、默认 30、显式 1/60 分钟和请求头不能覆盖配置。
- Web **39** 单测、**16** fixture Chromium、**2** 真实 Rust/SQLite Chromium 通过；
  live 同时验证轮换策略继承，旧新 key 都拒绝错误 audience/越权 scope 403 和超限 TTL 400。

```sh
cargo test -p veilway-transport --locked --test http_api --test proxy_flow
cargo test -p veilway-transport --locked --test proxy_flow
cargo test -p veilway-server --tests --offline
pnpm --dir web test:e2e:live
```

HTTP 与代理日志为 `/tmp/veilway-agent-transport-full.log` 和
`/tmp/veilway-agent-proxy-green.log`；服务器为 `/tmp/veilway-agent-server-green.log`。
独立只读审查覆盖 transport 与 web，未发现阻断项；仓库消费时间/严格解析的最终
红绿和独立复核另见 31。Compose 配置与两个镜像 smoke 脚本已补显式 audience，
仅通过配置/脚本语法检查，本轮尚未重建或运行新产品镜像。

## 冻结源码的统一出口

最终 `cargo test --workspace --locked --quiet` 退出 0：**377 passed、0 failed、
44 ignored**，包含 HTTP 49 passed / 6 ignored 和 proxy 10 passed。默认 ignored
不计为实跑；本切片另行执行的真实 PostgreSQL 11 项见 31。

`cargo fmt --all -- --check`、`cargo clippy --workspace --all-targets --locked -- -D warnings`
及 `cargo check -p veilway-credential --no-default-features --locked` 均退出 0。
`cargo tree -p veilway-server --edges normal --locked` 确认正常服务依赖没有应用插件、
Plugin SDK 或 `opensrv-mysql`。最新服务二进制的真实 Chromium suite 再次 **2 passed**
（6.1 秒）；两类测试容器标签均无残留。

首轮全量在 `runtime_preflight` 的即时 shell fixture 出现一次 3 秒预检超时，10 passed /
1 failed；随后同一二进制单项 50 次与完整 suite 10 次对照均通过，最终全量重跑通过。
没有修改源码、放宽 timeout 或增加自动重试；尚无同次失败的阶段证据，不能宣称根因
已修复或与历史插件加载波动同源，详见 [原生连接运行说明](84-native-connection-operations.md)。
既有 `russh` future-incompatibility 提示仍保留。

日志为 `/tmp/veilway-checkpoint27-workspace-final.log`、
`/tmp/veilway-checkpoint27-{fmt,clippy,credential-minimal,server-tree,browser-live}.log`；
首次失败日志 `/tmp/veilway-checkpoint27-workspace.log` 单独保留。
本轮只检查了 Compose 配置及 smoke 脚本语法，没有重新构建产品镜像或运行远程 CI。

## 尚未完成

本切片仍使用可重复提交的 opaque bearer，未交付 Agent JWT/OIDC、OAuth resource
discovery/token exchange、DPoP/mTLS、发送方 proof 或业务请求 replay/idempotency 防护。
两种 scope 是入口权限，不能宣称逐工具 scope 或只读授权。企业 IdP、完整 RBAC、
生产多实例、远程 CI 与完整发布出口均保留原账本状态。
