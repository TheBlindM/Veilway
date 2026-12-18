# Veilway 通用 HTTP 应用（`http-tunnel`）体验痛点剖析、同行调研与架构优化方案

调研与设计日期：2026-12-18。用途：跳出单一 LLM / DeepSeek 场景，系统审视 Veilway 现有通用 HTTP API 能力（`http-tunnel`，涵盖内部微服务 REST API、GitLab/Grafana/Prometheus/Jira 等研发基础设施 API、第三方 SaaS API 及大模型 API）在**配置、探活、本地接入、SDK 兼容、共享协作与排障**全链路的繁琐根因；结合零信任应用代理（Teleport、Boundary、Tailscale、Secretless）与现代 API/AI 网关（Agentgateway、LiteLLM 等）的一手设计，提出贴合 Veilway 架构边界（[ADR-0021](adr/0021-account-bound-agent-access.md)、[ADR-0022](adr/0022-native-connection-sessions.md)、[ADR-0023](adr/0023-sqlite-storage-and-proxy-boundary.md)）的系统化改造方案。

---

## 1. 核心诊断：为什么现有的 HTTP 用起来这么繁琐？

一句话总结根因：**我们把天然自带 URL 路由、Header 语义且无状态的 HTTP 协议，强行塞进了为 MySQL / PostgreSQL / SSH 这类有状态二进制协议设计的“一应用一随机 TCP 端口 + 一次性前台隧道”模具里。**

具体拆解为以下 **5 个结构性痛点**（均对应当前源码实现）：

### 1.1 接入形态笨重：“一应用一终端一随机端口”，且底层握手层层套娃
- **多应用无法聚合：** MySQL/PG/Redis 没有 URL 路由概念，必须每个库占一个本地 TCP 端口；但 HTTP 天然支持按路径或 `Host` 路由。当前若有 5 个内部 HTTP 服务（如 GitLab、Grafana、订单服务、配置中心、某个外部 SaaS），用户必须开 **5 个终端窗口**挂着 5 条 `veilway tunnel <UUID>`，维护 5 个随机端口和 5 份临时 `curl.conf`。
- **每次本地 TCP 连接触发 2～4 次网关 HTTPS 握手 + 每次请求重连上游 TLS：**
  - 核查 [`tools/agent-dpop-client/tunnel.mjs`](../tools/agent-dpop-client/tunnel.mjs) 第 220–234 行：本地客户端（如连续跑几次脚本或 `curl`）每连一次本地端口，`tunnel.mjs` 都要向网关重新执行 `requestSession`（签发新 Runtime Session 与 JWT，含 DPoP Nonce 挑战）→ WebSocket Upgrade（含 DPoP Nonce 重试）→ 断开时 `POST /runtime-sessions/.../end`。
  - 核查 [`crates/veilway-transport/src/native_connection.rs`](../crates/veilway-transport/src/native_connection.rs) 第 774–790 行：即使在同一条 WebSocket 内，**每一次 HTTP 请求**都会重新调用 `http::connect` 做一次全新的上游 TCP 建连与 TLS 握手，**零上游连接池复用**。
  - 底层连接还受 5 分钟设备 JWT 硬上限约束（[`device_enrollments.rs`](../crates/veilway-transport/src/device_enrollments.rs) 第 376 行），未接入 `RenewalRegistry` 自动续期。

### 1.2 本地客户端鉴权劫持了 `Authorization: Bearer`，破坏通用 HTTP 工具与第三方 SDK
- **强制占用业务 `Authorization` 头：** [`client_auth.rs`](../crates/veilway-transport/src/native_connection/client_auth.rs) 第 50–62 行写死本地请求必须携带 `Authorization: Bearer <43位随机临时密钥>`，随后由 [`http.rs`](../crates/veilway-transport/src/native_connection/http.rs) 第 347 行无条件剥离。
  - **后果 1（非 Bearer SDK 直接无法使用）：** 使用 `PRIVATE-TOKEN`（GitLab SDK）、`X-Vault-Token`、`X-API-Key`、Basic Auth（`curl -u`）、请求签名（AWS SigV4 / 阿里云签名）甚至无鉴权内部服务的客户端/SDK，默认根本不会发 `Authorization: Bearer <本地密钥>`，必须侵入修改业务代码去强塞一个给 Veilway 看的 Bearer 头才能跑通。
  - **后果 2（重启即失效 + 粘贴易错）：** 端口和密钥每次重启隧道都变，且密钥藏在 `/var/folders/.../curl.conf` 的 `header = "Authorization: Bearer ..."` 中，配合终端输出不带 `http://` 的 `127.0.0.1:<port>`，极易在 Postman / 本地环境配置 / GUI 客户端里触发 `Invalid URL` 和 `Bearer Bearer` 的 `401` 错误。

### 1.3 URL 路径语义反直觉，且共享空间成员与 Agent 处于“盲盒状态”
- **填了 Base URL 却不做路径挂载（Base Path Mounting）：**
  - 用户在控制台输入 `API 基础地址 = https://gitlab.internal/api/v4`（[`http-base-url.ts`](../web/src/lib/http-base-url.ts) 将 `/api/v4` 拆为 `allowed_path_prefix`）。按所有反向代理（Nginx `proxy_pass`、Kong、Envoy）的直觉，请求本地 `/projects` 应转发到上游 `/api/v4/projects`。
  - 但 [`http.rs`](../crates/veilway-transport/src/native_connection/http.rs) 第 313–340 行仅把它当白名单校验器——请求 `/projects` 直接报 `403 HTTP path is not permitted`，强迫所有客户端重复硬编码上游的内部前缀 `/api/v4/projects`。
- **共享成员与 MCP Agent 完全看不到调用契约：**
  - 在共享空间中，[`applications.rs`](../crates/veilway-transport/src/applications.rs) 第 844–853 行将非所有者的 `detail.config` 清空为 `{}`；
  - 在 MCP 侧，[`crates/veilway-mcp/src/applications.rs`](../crates/veilway-mcp/src/applications.rs) 第 129–135 行与 `veilway_tunnel_open` 返回值均不携带任何路径前缀或允许的 HTTP 方法。
  - **结果：** 团队成员或 Agent 拿到一个共享的“订单服务 API”，**连应该请求 `/`、`/v1` 还是 `/api/v2`、允许 `GET` 还是 `POST` 都无处可查**，只能盲猜试错！

### 1.4 协议限制过死（强制 `identity` 压缩、`HEAD` 探活假阴性锁死与假阳性误导）
- **上游返回 `gzip` 直接 `502` 失败：** [`http.rs`](../crates/veilway-transport/src/native_connection/http.rs) 第 379 行强制覆写 `Accept-Encoding: identity`，第 643–656 行一旦检测到响应含非 `identity` 的 `Content-Encoding` 直接报错 `502 UpstreamUnavailable`。现实中不少 CDN / Nginx（`gzip_proxied any`）或老服务会无视请求头返回 `gzip`，导致正常接口直接不可用。
- **`HEAD` 探活与“未通过检测禁止连接”形成死锁或误导：**
  - [`http.rs`](../crates/veilway-transport/src/native_connection/http.rs) 第 517 行固定发 `HEAD <allowed_path_prefix>`，仅在 `401`/`403` 时判失败；而 [`application.rs`](../crates/veilway-domain/src/application.rs) 第 542 行规定未处于 `Connected` 状态的应用**禁止建立任何连接**。
  - **假阴性死锁：** AWS API Gateway、Spring Security、企业 WAF 对未注册的 `HEAD /api` 经常统一返回 `403 Forbidden`——凭据明明是对的，应用却被永久卡死在 `Failed` 状态根本打不开隧道！
  - **假阳性误导：** 许多反代对 `HEAD` 不进鉴权直接回 `404` / `405`——凭据填错了也显示绿灯“已连接”，失去验真意义。
- **一刀切剥离 Cookie / 禁止 WebSocket：** 无条件删除 `Cookie` / `Set-Cookie`（[`http.rs`](../crates/veilway-transport/src/native_connection/http.rs) 第 350、573 行）和拒绝 `101 Switching Protocols`（第 657 行），使依赖 Session Cookie 的内部后台 API 或带 WebSocket 事件流的现代 HTTP 服务无法通过配置放行。

### 1.5 日常使用链路过长（无论人还是 Agent）
- **对人：** 缺少一键装好全局 `veilway` CLI + 信任内网私有 CA 的引导；应用只有 `01a28781-...` 这种 UUID 没有短别名（slug）；想随手调一个接口测一下，没有类似 `gh api` 的一行命令，必须先开隧道窗口、再找 `curl.conf`、再开第二个窗口跑 `curl`。
- **对 MCP Agent：** 调一次简单 HTTP GET 要跨 `applications.list` → `veilway_tunnel_open` → 读临时文件 → 派生 bash `curl` 子进程 → `veilway_tunnel_close` 共 5 步，且强依赖 Agent 运行环境装有 `curl`。

---

## 2. 同行产品是怎么把通用 HTTP / API 访问做轻的？（一手证据汇总）

综合两个调研子 Agent 对 8 款同行产品的官方文档与源码核查，成熟方案在通用 HTTP 接入上高度收敛于以下 5 条设计原则：

### 2.1 单一后台守护进程 + 稳定本地入口 + 按需透明拨号（告别手动挂多个终端与随机端口）
- **Teleport Connect (`tshd`) & `tsh proxy app --port`：** 桌面后台守护进程独立于终端维护本地代理，并**将每个应用的本地端口号持久化在用户目录，跨重启保持不变**（[Teleport Connect 文档](https://goteleport.com/docs/connect-your-client/teleport-clients/teleport-connect/)、[tsh CLI 参考](https://goteleport.com/docs/reference/cli/tsh/)）。
- **HashiCorp Boundary（`-listen-port` 与 Transparent Sessions）：** 支持固定 `-listen-port`；其后台 Client Agent 拦截固定别名（如 `order-api.boundary`），**仅在本地应用发起请求时按需在后台完成会话鉴权与拨号**，无需事先手动执行 `connect`（[Boundary Transparent Sessions](https://developer.hashicorp.com/boundary/docs/concepts/transparent-sessions)、[boundary connect http](https://developer.hashicorp.com/boundary/docs/commands/connect/http)）。
- **Tailscale Aperture / Serve & CyberArk Secretless Broker：** 本机常驻守护进程固定提供明文 `http://` 本地入口（如 `aperture serve --bridge <name> --port <fixed-port>` 或 `secretless.yml` 中的固定 `127.0.0.1:<port>`），在守护进程内部自动轮换上游短期凭证并强制上游 TLS——**同时解决了“端口/凭据天天变”和“Node.js/Python/Electron 客户端不信任系统钥匙串私有 CA”两大难题**（[`aperture-cli` README](https://github.com/tailscale/aperture-cli/blob/main/README.md)、[Secretless 配置文档](https://docs.secretless.io/Latest/en/Content/Get%20Started/configuration.htm)、[Aperture Claude Code 文档](https://tailscale.com/docs/aperture/how-to/use-claude-code)）。

### 2.2 本地鉴权不劫持业务 Header，且绝不每次重启随机换本地密钥
- Teleport 的 `tsh proxy aws` 曾采用“每次启动随机生成临时本地凭据”的做法，直接导致所有静态配置的客户端每次重启代理全部瘫痪（[gravitational/teleport#44475](https://github.com/gravitational/teleport/issues/44475)）。
- `tsh proxy app`、`boundary connect http` 与 `Secretless Broker` 对本机回环采取无冲突策略（或不占用业务 `Authorization` 头，或使用持久化本地凭据/Unix Socket 权限隔离），保证 GitLab/AWS/Basic Auth/任意自定义 Header 的原生 SDK 零代码修改直接接入。

### 2.3 上游基础路径在网关侧挂载/重写（Base Path Mounting）
- **Agentgateway**（`urlRewrite.path` / `pathOverride`，[LLM 与路由文档](https://agentgateway.dev/docs/llm)）、**Secretless**、**LiteLLM**、**Portkey**、**New-API** 全部在服务端消化上游的基础路径前缀（如 `/api/v4`、`/compatible-mode/v1`），客户端永远面向干净的根路径发起请求。

### 2.4 可配置的真实探活（避免 `HEAD` 假阳性与 `403` 假阴性）+ 在线一键测试
- **Agentgateway / Envoy / Kong** 支持自定义主动健康检查路径与期望状态码范围；**LiteLLM**（[`health_check.py`](https://github.com/BerriAI/litellm/blob/main/litellm/proxy/health_check.py)）与 **New-API**（[`channel-test.go`](https://github.com/QuantumNous/new-api/blob/main/controller/channel-test.go)）提供专门的「测试连接」动作，发真实 `GET`/`POST` 探针并直接向管理员展示上游实际返回的 HTTP 状态码与耗时。

### 2.5 双模接入：本机无密守护（服务本机开发/CLI/桌面工具）+ 网关受限令牌直连（服务无本地守护或云端中继环境）
- 当调用方跑在云端/容器/第三方 SaaS（例如云端 Webhook、CI 任务、Dify、或由云端发起请求的 Cursor IDE，见 [LiteLLM Cursor 文档](https://docs.litellm.ai/docs/tutorials/cursor)）时，不存在本机 `127.0.0.1` 守护进程。**Agentgateway**（哈希存储的 `apiKey` / `jwt` 入站策略 + `backendAuth` 出站凭据注入，[API Key Auth](https://agentgateway.dev/docs/security/auth/api-key)）、**Bifrost**（多 Header 兼容的 Virtual Keys，[Bifrost 文档](https://github.com/maximhq/bifrost/blob/dev/docs/features/governance/virtual-keys.mdx)）通过网关 HTTPS 路由 + 受限作用域令牌补齐了免安装直连场景。

---

## 3. Veilway 通用 HTTP 体系化改造方案

在不破坏 Veilway 核心安全承诺（**上游凭据绝不离开网关、本机设备 DPoP 持有证明、1 秒级撤权断流、单 Rust 二进制 + SQLite**）的前提下，建议对 HTTP 能力做以下四层减法与升级：

### 3.1 第一层：把本机接入从“多终端临时隧道”升级为“单端口常驻 HTTP 本地网关 + 一行 `veilway http` CLI”

1. **单一本地常驻守护进程（`veilway daemon`）+ 按应用别名（Slug）单端口路由：**
   - 给每个应用增加好记的短标识 `slug`（如 `gitlab`、`orders`、`grafana`、`bailian`，可根据应用名称自动生成并在同一作用域内唯一）。
   - 本机只需跑**一个**后台守护进程（`veilway daemon install`，写入 macOS `launchd` / Linux `systemd --user`，开机自启、无需挂终端窗口），默认监听一个固定本地端口（如 `http://127.0.0.1:43100`）：
     - **单端口路径路由模式**：请求 `http://127.0.0.1:43100/gitlab/projects` 自动路由到 `gitlab` 应用；请求 `http://127.0.0.1:43100/orders/list` 自动路由到 `orders` 应用——**50 个 HTTP 应用也只需 1 个本地进程、1 个固定端口！**
     - **独立固定端口绑定模式**（可选，`veilway bind gitlab --port 18080`）：为不便带路径前缀的专用 SDK 绑定独立持久端口 `http://127.0.0.1:18080`，端口号持久化在本机配置中跨重启不变。
   - **按需会话与连接复用（砍掉逐 TCP 连接重签 DPoP 与 WebSocket 套娃）：**
     - 守护进程平时**零远端长连接开销**；收到本地 HTTP 请求时，在内存缓存并自动续期 5 分钟 DPoP JWT（无需每条本地 TCP 连接都调一次 `/auth/token` 和 `/runtime-sessions/end`！）。
     - 网关侧为 HTTP 应用提供原生流式 HTTP 转发通道（或复用上游 `hyper` TLS 连接池），消除“每次请求重新 TCP+TLS 握手”的延迟，同时彻底解除 5 分钟单连接断流问题。

2. **解耦本地客户端鉴权：不再霸占 `Authorization: Bearer`！**
   - 利用 Veilway 现有的客户端派生验证子机制（[`client_auth.rs`](../crates/veilway-transport/src/native_connection/client_auth.rs)），本机持久化一把 `0600` 保护的**固定本地接入令牌 `<local_token>`**（支持随时 `veilway token rotate`），同时接受 **3 种无冲突传入方式**：
     1. **专用头 `X-Veilway-Token: <local_token>`**：完全不触碰业务请求的 `Authorization` 头（Basic Auth、GitLab `PRIVATE-TOKEN`、自定义签名 SDK 全部零改造直通！）；
     2. **URL 嵌入式本地路由 `http://127.0.0.1:43100/@<local_token>/<app-slug>/...`**：**任何不支持自定义 Header 的 GUI 工具、前端 `vite.config.ts` 本地联调 `proxy`、第三方 SDK，只要粘贴这一个固定 URL，既完成了本机跨用户防越权鉴权，又无需填任何 API Key！**
     3. **兼容 `Authorization: Bearer <local_token>`**：当上游应用本身配置为由网关覆写 `Authorization` 时，允许直接把 `<local_token>` 填进各类工具自带的 Bearer Token / API Key 框。

3. **提供 `gh api` 风格的即用命令行 `veilway http`（免开隧道随手调接口）：**
   - 开发者或脚本想直接调一次 HTTP 接口，无需开任何端口或找 `curl.conf`，直接跑：
     ```sh
     veilway http gitlab /projects
     veilway http orders -X POST /refund -d '{"order_id":"123"}'
     ```
     CLI 直接用本机已配对的 DPoP 设备身份向网关发起受控请求并把响应输出到 stdout，用完即走。

4. **一条 `veilway init` 命令合并完成“装 CLI + 信私有 CA + 配对设备 + 启后台服务”：**
   - 控制台复制一行引导脚本：自动下载校验 `~/.veilway/ca.crt`、导入系统信任库、安装全局 `~/.local/bin/veilway`、拉起浏览器配对并可选注册后台 `daemon`。彻底告别 `command not found` 与私有证书白屏。

---

### 3.2 第二层：修正 HTTP 反向代理协议语义（符合直觉、不误杀正常服务）

1. **把 API 基础地址真正做成「基础路径挂载（Base Path Mounting）」：**
   - 控制台填 `https://gitlab.internal/api/v4`：
     - `base_path = "/api/v4"`（网关自动把客户端请求的 `/projects` 拼成上游的 `/api/v4/projects`；若客户端已带 `/api/v4/projects` 则智能兼容不重复拼）。
     - 若需进一步限制权限，在「访问限制」Tab 单独提供清晰的子路径规则（如仅允许 `/projects/*`、禁止 `/admin/*`）。
2. **向共享空间成员与 MCP `applications.describe` 公开“非敏感调用契约”：**
   - 隐藏上游真实内网 IP/域名和凭据，但**必须向有权使用的成员和 Agent 返回**：应用 `slug`、允许的 HTTP 方法（如 `GET, POST`）、允许的子路径范围、以及管理员填写的简短接口说明（Description），终结“拿到共享 HTTP 应用却不知道该调什么路径”的盲盒体验。
3. **自动兼容上游 `gzip` / `deflate` / `br` 响应，改进凭据回显处理：**
   - 当上游无视 `Accept-Encoding: identity` 仍返回压缩响应时：若未注入秘密则直接透传；若需做凭据回显扫描，则在网关侧流式解压后扫描再输出，**绝不再直接弹 `502` 挂掉**。
4. **补充 `allow_cookies` 与 `allow_websocket` 显式开关：**
   - 默认保持高安全剥离；对依赖 Cookie 的内部老系统或含 WebSocket 的服务，允许应用所有者显式勾选放行。

---

### 3.3 第三层：重做 HTTP 连接检测与排障反馈（不锁死、不假绿灯、一眼看懂错在哪）

1. **三档可选的连接检测模式（替代写死的 `HEAD <prefix>`）：**
   - **模式 A — 仅网络与 TLS 连通检测（TCP + TLS Handshake）**：适合无固定无副作用 GET 路径、或对未知 `HEAD` 返回 `403` 的严格 API 网关，**绝不因 `HEAD` 被拒而锁死应用**；
   - **模式 B — 指定健康检查请求（Method `GET`/`HEAD` + Path 如 `/health` 或 `/user` + 期望状态码默认 `200-299`）**：真正校验注入的 Token/Basic 凭据是否有效（解决填假 Key 返回 `404` 却判成功的假绿灯）；
   - **模式 C — 常见平台一键预设**（GitLab、GitHub、Grafana、Prometheus、飞书/钉钉、OpenAI/百炼/DeepSeek 等，自动带出标准 Base URL、认证方式与验真路径）。
2. **控制台内置「测试请求」调试器与分层错误响应头：**
   - 在编辑弹窗直接点「测试」即可看清：`DNS 解析 ✓ → TCP/跳板路由 ✓ → TLS 证书 ✓ → 上游 HTTP 状态码 200 (42ms)`；
   - 运行时若请求被拒绝，明确通过结构化错误码区分是 **`VEILWAY_LOCAL_AUTH_FAILED`（本地令牌不对）**、**`VEILWAY_POLICY_PATH_DENIED`（网关路径/方法限制）**、**`VEILWAY_UPSTREAM_CONNECT_FAILED`（网关连不上上游）**，还是**上游自身返回的业务 `401/403/404`**。

---

### 3.4 第四层：控制台与客户端“零粘贴踩坑”输出 + 可选网关直连模式

1. **在控制台应用卡片点「连接 / 使用」直接弹出即拷即用面板：**
   - 直接给出完整的本地固定地址：`http://127.0.0.1:43100/@<token>/gitlab`（一行免 Header URL）或拆分的 `Base URL` + **纯裸 Token（无 `Bearer ` 前缀）**；
   - 提供 `curl`、Python `requests` / JS `fetch`、前端 `vite.config.ts` 反代配置、以及 AI 客户端的一键复制片段。
2. **（P1 扩展）面向无本地 CLI 环境的「网关直连 HTTPS + 受限应用令牌 `vw_http_...`」：**
   - 对 CI/CD、云端 Webhook、容器或云端中继 IDE（如 Cursor），允许针对指定 HTTP 应用签发带 TTL、方法/路径限制、IP 白名单与一键冻结的受限网关令牌，直接请求 `https://<gateway>/http/<app-slug>/...`，与本机 DPoP 守护模式形成完整互补。

---

## 4. 推荐落地优先级（投入产出比排序）

| 优先级 | 改造模块 | 解决的核心痛点 | 复杂度评估 |
| --- | --- | --- | --- |
| **Step 1** | **协议语义修复**：Base Path 自动挂载 + 上游 `gzip` 流式兼容 + 三档可配置连接检测（修掉 `HEAD` 假阳性/`403` 死锁）+ 向共享成员/MCP 暴露 `slug` 与方法/子路径契约 | 消除 `403` 路径反直觉、上游 `gzip` 报 `502`、凭据填错假绿灯或被 `HEAD 403` 锁死、共享应用盲猜路径 | 低～中（集中在 `http.rs`、应用配置与详情接口） |
| **Step 2** | **本机单端口守护与无冲突鉴权**：`veilway daemon` 单端口按 `slug` 路由（兼顾 `--port` 独立固定端口）+ 持久化本地令牌 + 支持 `@<token>` URL 嵌入与 `X-Veilway-Token` + 内存缓存复用 DPoP 会话与自动续期 | 终结“开 N 个终端窗口、每次重启端口密码全变、霸占业务 `Authorization` 头、每次连接 4 次握手、5 分钟断流” | 中（主体在 `tools/agent-dpop-client` + 网关开放 HTTP 会话续期/连接复用） |
| **Step 3** | **极简 CLI 与接入引导**：`veilway init` 一键装 CLI/CA/服务 + `veilway http <slug> <path>` 即用命令 + 控制台「即拷即用连接面板」与常用 SaaS/LLM 预设模板 | 终结 `command not found`、私有 CA 折腾、手工 `cat curl.conf` 及 `Invalid URL` / `Bearer Bearer` 粘贴错误 | 低～中（CLI 子命令 + 前端交互优化） |
| **Step 4** | **免客户端直连互补 & 菜单栏托盘**：网关受限 HTTP 访问令牌 `vw_http_...`（供 CI / Web / 云端 IDE 使用）+ 纯 Rust 轻量菜单栏托盘 | 覆盖无本地守护进程场景与非命令行团队成员体验 | 中～高（涉及新令牌表与桌面端打包） |
