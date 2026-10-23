# Veilway

Secretless access gateway for AI agents.

Veilway 让 Codex、Zcode、Claude Code 等 coding agent 使用 MySQL、Redis、内部应用和 SaaS，同时不把上游用户名、密码、API key 或长期 token 暴露给 agent。

> Agents get access. Secrets stay behind.

当前优先做好 SSH、MySQL、Redis 的接入和日常操作；下一阶段计划扩展通用 LLM、MCP、A2A 网关能力。阶段顺序已确认，后续具体范围与排期待设计，见[产品阶段与扩展计划](docs/60-product-roadmap.md)。

## 当前文档

- [多用户与只读/可编辑工作区共享（设计方案）](docs/62-multi-user-workspace-sharing-design.md)
- [WeKnora 共享空间源码调研](docs/61-weknora-sharing-research.md)

- [Agent 接入 V2 实现与验证](docs/59-agent-onboarding-v2-implementation.md)
- [产品阶段与扩展计划](docs/60-product-roadmap.md)
- [真实应用总览（已保存的 SSH 连接）](docs/53-live-application-overview.md)
- [开发者优先的接入与控制台简化（设计中）](docs/49-developer-first-access-design.md)
- [统一应用配置与类型插件（架构提案）](docs/50-application-plugin-design.md)
- [应用交互原型（仅开发环境）](web/src/features/applications/prototype/README.md)
- [应用接口合同与 SSH 首个实现切片（待实现）](docs/51-ssh-application-contract.md)
- [真实 Agent MCP 接入验证（Claude Code → Redis）](docs/52-real-agent-mcp-verification.md)
- [Agent Gateway 初步调研](docs/01-agent-gateway-research.md)
- [开源竞品与相邻项目](docs/02-open-source-competitors.md)
- [架构设计方案](docs/03-architecture-design.md)
- [实施任务计划](docs/04-task-plan.md)
- [完整完成账本（P0–P8、缺口和证据）](docs/18-completion-ledger.md)
- [MCP Capability Gateway 设计](docs/05-mcp-design.md)
- [同类产品 MCP 工具治理调研](docs/06-mcp-competitor-research.md)
- [应用插件架构](docs/07-plugin-architecture.md)
- [应用插件生态与 MCP 工具治理调研](docs/08-plugin-ecosystem-research.md)
- [官方工具规模与动态发现机制调研](docs/08-official-tool-discovery-research.md)

## 当前架构方向

Veilway 采用三种接入方式：

1. HTTPS 透明代理：降低 Codex/Zcode 接入成本。
2. MCP capability gateway：通过固定 action 提供更强的权限边界。
3. MySQL/Redis connector：兼容原生客户端，但默认限制为显式 capability。

应用接入采用独立插件：用户按 workspace 选择、启用和授权插件，未安装或未绑定的插件不进入 agent 的 MCP 工具面。

凭据只存在于 gateway/connector 信任域内；agent 只持有短期 session 和被授权的 capability。

## 运行

Agent 使用短期 RS256 JWT 和逐请求 ES256 DPoP。先由运维提供 RSA PKCS#8 私钥及
SPKI 公钥（2048–4096 bit，e=65537）；服务不会自动生成签名密钥。私钥文件必须由
运行服务的用户可读，Unix 权限为 `0600` 或更严格。不要部署仓库内公开的测试密钥。

创建非秘密 key ring 配置 `/absolute/path/agent-keyring.json`，其中 PEM 路径必须是绝对路径：

```json
{
  "active_kid": "agent-2026-10",
  "signing_private_key_file": "/absolute/path/agent-private.pem",
  "verification_keys": [
    {"kid":"agent-2026-10","public_key_pem_file":"/absolute/path/agent-public.pem"}
  ]
}
```

```bash
cargo test --workspace

export VEILWAY_ADMIN_TOKEN="$(openssl rand -hex 32)"
# 首次生成后保存到部署 secret store；后续启动和所有副本必须复用同一主密钥。
export VEILWAY_MASTER_KEY="$(openssl rand -hex 32)"
export VEILWAY_AGENT_ISSUER=https://veilway.example.com/issuer
export VEILWAY_AGENT_AUDIENCE=https://veilway.example.com
export VEILWAY_AGENT_PUBLIC_BASE_URL=https://veilway.example.com
export VEILWAY_AGENT_KEYRING_PATH=/absolute/path/agent-keyring.json
VEILWAY_LISTEN_ADDR=127.0.0.1:8080 \
VEILWAY_DATABASE_URL=sqlite://veilway.db \
cargo run -p veilway-server
```

生产通过 HTTPS 入口转发到内部 listener，并保留外部 Host、Origin 和 path。
`PUBLIC_BASE_URL` 首版只允许 origin，无隐式 path prefix；Host/Forwarded 不能决定
issuer、audience 或 DPoP target。下文所有服务启动示例均继承上述四项 Agent 身份配置。
仅显式 `VEILWAY_DEV_MODE=true`、literal loopback listener 和 URL 才允许开发 HTTP；
参考 Agent 客户端始终校验 HTTPS 证书。

工作区凭证库支持 password、keypair、token、certificate；在独立 `/credentials` 页面创建、复用、编辑、
轮换和显式查看。Agent 只有受 Capability 授权的 `credentials.list` / `credentials.create`，
不能查看、更新或删除已存凭证。应用绑定使用 `cred_<UUID>`；单点轮换在下一次连接生效，
被目标、跳板、代理、TLS 或插件绑定引用的凭证无法删除。查看操作必须先持久化管理员审计，
返回值禁止缓存。凭证功能验收见 [工作区凭证验收](docs/56-workspace-credentials-verification.md)。

生产必须设置稳定的 `VEILWAY_MASTER_KEY`（32 字节，64 位十六进制或 base64）。
显式本地开发模式可在 `VEILWAY_DATA_DIR` 指定的目录（默认 `.veilway`）自动创建
`master.key`，Unix 权限为 0600；已有凭证时丢失或错误的主密钥会拒绝启动。备份数据库时
须同时安全保存原主密钥；替换环境变量不会重新加密已有数据。`--migrate` 不需要主密钥。


管理员先建立工作区和应用，并完成真实连接检测。在 `/agents` 选择工作区，复制
Codex TOML 或 MCP JSON。配置只含公开网关 URL、工作区标识及客户端类型；开发版本
使用网关按 SHA-256 提供的实际 npm 包，无须在配置中填写凭证。客户端要求 Node.js 22+。
完整命令与本地身份说明见 [Agent 客户端](tools/agent-dpop-client/README.md)。

首次启动在本机生成 P-256 身份并主动打开浏览器，自动带入公开配对码。未登录时先登录，
登录后回到同一申请；浏览器无法打开时返回手动地址。管理员核对工作区、申请
及公钥指纹，显式选择应用并批准。客户端消费批准后获得 Installation；复制公开配置到
另一台电脑会申请另一个设备。同机多个窗口共享本地身份，各自使用独立运行会话。
`/devices` 可修改设备应用范围、查看运行记录及撤销；撤销立即阻止现有 JWT 和后续换票。

MCP stdio 默认命令为 `veilway connect`。初始化立即完成，首次登录由 `veilway.login`
工具或终端 `veilway login` 引导。`status` / `devices` 显示当前本机登记，`logout` 清除
本机身份；网关上的设备仍须在设备页撤销。丢失或撤销身份后，`login --force` 重新申请并
经过浏览器批准。控制台生成的终端命令引用与 MCP 配置相同的真实包。

新换票入口 `/api/v1/auth/token` 要求 Installation 与发送方持有证明，不发放长期
client key。设备 JWT 仅用于 MCP，寿命不超过 5 分钟；JWT 续期保留当前运行会话 ID。
MCP 请求使用 `Authorization: DPoP <JWT>` 和每次新签的 ES256 proof。DPoP 绑定
方法、目标、nonce、token 与公钥，不签 body/query，也不保证业务幂等；客户端不会
自动重试结果不确定的业务调用。

`VEILWAY_AGENT_AUDIENCE` 是固定资源标识，交换与消费逐字匹配。底层签发策略默认
30 分钟，`VEILWAY_AGENT_SESSION_MAX_TTL_MINUTES` 范围 1–60；设备接入进一步限制
为最多 5 分钟。业务仍需该设备明确获授的 Capability。所有实例共享同一 PostgreSQL
的 nonce/replay 状态；数据库或容量不可用时拒绝新准入。签名密钥轮换先在所有实例预装
新公钥，再切换 signer；保留旧公钥直到所有旧 JWT 到期并覆盖必要余量，然后移除。

开发阶段不保留旧接入兼容：旧 Connection、安装码及 `/api/v1/sessions` 路由已退役。
升级前停服务并备份数据库及原 master key；SQLite 0024/0025、PostgreSQL 0014/0015
撤销旧托管接入授权并移除连接表，保留工作区、应用和加密凭证。设备须通过新的浏览器
批准流程登记。禁止新旧服务混跑；回退需要升级前整库、源码/二进制及同一 master key。
实际升级证据、测试和剩余平台/发布边界见 [V2 实现与验证](docs/59-agent-onboarding-v2-implementation.md)。

### Capability调用额度

创建Capability时可设置 `rate_limit_per_minute` 为 `1..4294967295` 的整数；省略或
`null` 表示无限。管理页面可输入和显示该值，创建和列表API也明确返回有限值或 `null`。
同一grant下的Agent、session与匹配动作共享额度；MCP Direct/Discovery和proxy执行都经过
数据库准入，发现、列表、指南和SSE不扣调用额度。窗口按数据库UTC整分钟划分，
不是滚动60秒；窗口交界附近可能短时间准入约两倍额度。

超额proxy请求返回429 / `RATE_LIMITED`，MCP返回工具错误 `isError=true`。
静态输入或规则拒绝不扣额；准入后上游失败不退款。新proof的业务重试是新调用，
参考CLI不会自动重试业务请求。多个匹配grant按 `created_at,id` 选取首个有效授权，
不会因为其额度耗尽或被 `approval_required` 静态门禁拒绝而尝试后续grant；每个新grant是独立的管理员授权，
不构成跨grant总预算。

升级到分钟配额版本前，停止所有旧网关，备份数据库并完成SQLite 0017 / PostgreSQL 0007
迁移后再启动新版本。此前保存但未执行的有限额度会开始生效，禁止与不扣额的旧版本混跑。
历史零值、越界或损坏的授权失败关闭，迁移不会把它们改成无限。
实现合同与实际验收进度见 [分钟配额](docs/39-capability-quota-plan.md) 和
[ADR-0008](docs/adr/0008-capability-minute-quota.md)；policy版本和全局并发限制仍独立跟踪；统一审批/幂等状态机不纳入当前范围（[ADR-0016](docs/adr/0016-no-unified-approval-idempotency.md)）。

### 撤销Capability授权

管理员可从工作区的Capabilities列表确认撤销某个grant，或调用
`POST /api/v1/workspaces/{slug}/capabilities/{id}/revoke`。首次及重复撤销均返回204，
列表保留原ID、额度、期限及服务器提供的 `revoked_at`；新建响应明确返回null。
这仅撤销指定grant，其他独立授权仍可能允许同一动作；已经准入的请求仍可能完成。
撤销不可恢复，需要重新授权时创建新grant。

撤销状态和带管理员、目标授权及服务器request ID的事件原子提交。管理员通过
`GET /api/v1/workspaces/{slug}/capabilities/{id}/events?limit=50` 查询安全元数据，
limit范围1–200；未知或跨workspace目标返回空列表。UI在204后重新获取服务器历史，
若刷新失败会明确区分“撤销成功”和“历史刷新失败”，不会在浏览器生成撤销时间。

撤销版本新增SQLite0018 / PostgreSQL0008迁移，保留既有授权、审计和用量；
升级必须停止旧网关后完成全部迁移，再只运行新版本，旧版本不理解撤销状态。
实现及当前验收进度见 [ADR-0009](docs/adr/0009-capability-revocation.md) 和
[撤销验证](docs/45-capability-revocation-transport-verification.md)。不可变版本发布仍待完成；统一审批/幂等状态机不纳入当前范围（[ADR-0016](docs/adr/0016-no-unified-approval-idempotency.md)）。

### 当前实现状态

以下为已实现切片；全任务状态以[完整账本](docs/18-completion-ledger.md)为准。
Agent JWT/DPoP 实现及当前验证范围见 [身份验收](docs/36-agent-jwt-dpop-identity-verification.md)；外部 IdP/HTTPS 部署、完整 Agent OAuth/OIDC、完整配额与运维出口继续逐项跟踪。统一审批/幂等/补偿状态机不纳入当前范围（[ADR-0016](docs/adr/0016-no-unified-approval-idempotency.md)）；`approval_required` 仅为静态拒绝门禁，Manifest 的 `idempotency` 仅为声明元数据。

- [x] Cargo workspace：`veilway-domain / identity / plugin / policy / credential / persistence / mcp / transport / server`
- [x] 配置、`/healthz`、`/readyz`、统一错误 envelope、请求 ID
- [x] PostgreSQL / SQLite 共享 DatabaseStore 与独立迁移；真实 PG 仓库契约和并发 revision 测试，见 [验收](docs/20-postgres-verification.md)
- [x] 管理员 OIDC Code + PKCE、显式 subject 映射、可撤销 HttpOnly cookie 会话、CSRF 和身份审计；保留独立强 bootstrap 模式，见 [配置与验收](docs/29-admin-oidc-transport-verification.md)
- [x] Deny-by-default capability 授权器（workspace 隔离、agent 绑定、TTL、resource constraint）
- [x] Client key：明文返回一次、hash 存储；key metadata、原子轮换/撤销与派生 session 失效及管理页面闭环，见 [原阶段验收](docs/23-client-key-verification.md)。新 Agent Session 使用签名 JWT 与持久 grant，按当前来源 key、nonce 和 proof 防重放状态在线授权。
- [x] `CredentialProvider` seam：只有 `execute_with_credential`，无 `get_secret`
- [x] MCP Streamable HTTP endpoint（initialize、tools/list、tools/call、workspace 事件归属及会话可见目录双重过滤的 SSE `tools/list_changed` 通知，30 秒复核会话状态，call-time 重新授权）
- [x] MCP 单消息协商：参数/版本/协议会话状态、两版 tools 表示与跨协议会话取消隔离；完整协议差距见 [验收](docs/24-mcp-negotiation-verification.md)
- [x] 固定 action `customer.summary.read`（JSON Schema 校验、结果投影、secret 脱敏、大小限制）
- [x] 审计事件：decision、status、error code、延迟、字节数、input hash
- [x] 管理 UI（`web/`，Vue 3 + Vite + Tailwind v4）：登录、Workspaces、Agents/Client Keys/Capabilities/Proxy Rules 管理、Usage 审计页；Rust 单端口伺服 SPA（`VEILWAY_WEB_DIST` 或 `web/dist`）
- [x] 受限 HTTPS proxy：`ANY /proxy/{slug}/{*path}`，固定 upstream、method/path prefix/header allowlist、凭据信任域内注入（`VEILWAY_SECRET__*` env 后端）、不跟随 redirect、响应 secret 脱敏、全量审计
- [x] Deploy action：`deploy.image.pull` MCP tool —— agent 指定 SSH target 名 + 镜像，gateway 用信任域内的 SSH 密码/私钥 + ACR 凭据（`username:password`）在目标机执行固定 `login → pull → logout`；镜像严格校验 + repo allowlist；密钥不出信任域；全量审计
- [x] Direct/Discovery surface：Direct tools 返回标准 MCP input/output schema；大目录只预加载 `search_actions`、`get_action_guide`、`execute_action`，搜索与执行均按 capability 过滤并在调用时重授权
- [x] 应用插件第一阶段：Manifest/schema lint、持久化 lifecycle、workspace/pack binding、健康检查、独立进程 PluginHost、版本化 stdio RPC、崩溃后按需重启与 circuit breaker；禁用后缓存 action 也无法调用
- [x] 插件进程基础硬化：平台可用的 CPU/内存/进程数限制、Linux `no-new-privileges` 和独立 process session；容器级隔离仍后置
- [x] 插件 Credential Broker continuation：插件只提交 Manifest 声明的 opaque credential alias、operation、host/path/method；Core 代执行并拒绝 secret-shaped response，不提供 `get_secret()`
- [x] 独立 Rust Plugin SDK：封装 Plugin RPC、broker continuation、health/shutdown 和身份校验；SDK 与应用插件不进入 `veilway-server` 依赖图
- [x] GitHub 只读参考插件：`plugins/github` 独立构建、Manifest conformance lint、真实进程 + broker 集成测试
- [x] 插件包准入：`unverified / verified / quarantined` 状态、immutable digest 目录、Manifest/runtime/SBOM SHA-256、Ed25519 publisher signature、启动时 runtime digest 复验；未验证包不能启用
- [x] 插件管理 UI：Manifest 登记、包准入、签名状态、启停、健康状态、Direct/Discovery pack 与 workspace binding
- [x] Plugin binding credential reference 表单：只提交受限 opaque alias → reference 映射，不接受或回显 secret
- [x] 按需插件目录：管理页支持搜索受信任 catalog、单击安装；目录元数据不等于授权，安装后仍需验证、启用、workspace binding 和 capability grant
- [x] 签名 OCI catalog：真实 Distribution manifest/blob、独立信任、digest/大小/过期验证、失败关闭刷新和安装闭环；见 [验收与配置](docs/19-oci-catalog-verification.md)
- [x] 插件 side-by-side upgrade/rollback：候选 artifact 先健康检查，再切换 active revision；旧 verified revision 持久化可回滚
- [x] 插件 runtime 排空：升级/回滚切换后，新调用立即走新版本；旧版本完成在途调用后异步停止；停用先撤销可见面再等待在途调用完成
- [x] 升级 manifest diff preview：action/pack/egress/credential permission 变化必须先预览并显式确认；无契约变化的版本修复可直接切换
- [x] 插件运行时失败自动 quarantine：启动/健康检查失败会撤销可见面、停止 runtime、保留 provenance 并要求重新准入后恢复
- [x] 插件执行 provenance：审计保留 plugin id/version、immutable artifact digest、signer key 与 contract version；Core 工具 provenance 为 null
- [x] OCI Distribution puller：digest 固定主 manifest、detached attestation referrer、blob 校验、HTTPS/重定向限制、大小限制和安全 staging
- [x] Vault KV-v2 credential backend：opaque credential reference、HTTPS 默认、短请求读取、流式响应上限；插件只通过受控 broker 操作使用凭据，不接收 raw secret
- [x] SSH 连接：目标与逐跳 SHA256 指纹固定、HTTP CONNECT / SOCKS5、最多四级跳板；每跳独立选择密码、未加密/加密私钥或 OpenSSH 用户证书（固定签发 CA）；管理 API 与部署 UI 仅配置/切换凭据引用，registry password 仅走 SSH stdin
- [x] 独立 Redis 只读插件：`project.cache.get`、workspace 连接绑定、ACL 凭据、固定 key namespace、默认 TLS、复用代理/SSH 跳板；不提供任意 Redis command
- [x] Redis 私有 CA / mTLS：仅 Core 解析证书与私钥引用；通过证书错误负例和 Agent → SOCKS5 → SSH → mTLS 测试；真实 Redis 8.0.5 另行验证 ACL 密码轮换和撤权
- [x] 独立 MySQL 只读插件：`orders.recent.list`、管理员声明式 read plan、预编译参数、workspace 隔离与绑定恢复、两类代理 → SSH → mTLS；MySQL 8.4.11 实测包含视图 grants、密码轮换与账号撤权，见 `plugins/mysql/README.md`
- [x] MySQL/Redis 应用直通：`mysql.exec` / `redis.exec`、应用级操作授权、SQL 与命令原样转发、单条/大小/结果上限、超时不重试、文本审计；MySQL/Redis 应用创建、列出、启停与删除 API 及控制台入口；执行器已在 Docker MySQL 8.4.11 / Redis 7.0.15 实测，见[契约](docs/65-database-passthrough-contract.md)与[验收](docs/66-live-database-passthrough-verification.md)
- [ ] MySQL/Redis 应用连接检测与编辑、HTTP/MCP 全链路真实实例验收
- [x] 实际 Docker plugin sandbox：非 root/只读/断网/资源限制内核断言，正常停止/超时/取消/Host 释放的容器清理；范围及启动波动见 `docs/11-container-sandbox-verification.md`
- [x] 容器持久 owner 与恢复：Core SIGKILL 重启回收、暂时不可达重试和延迟创建补偿，保留活动实例
- [x] 可选 rootless 服务端预检：启动和插件重启时检查 Docker/Podman 报告，未知状态拒绝；真实 rootless 内核验收仍待完成
- [x] 环境凭据默认零缓存、可选 0–300 秒缓存 TTL；Vault KV 每次读取
- [x] Infisical Universal Auth provider：固定项目/环境/目录、每次读取 secret、身份 token 有界缓存；协议与 Redis Agent 回归通过，真实部署待验收
- [x] 管理端基础组件、亮/暗/系统主题、响应式导航、登录过期处理、ESLint/Vitest/Chromium 回归；见 [验收](docs/21-web-foundation-verification.md)
- [x] 统一 `make check`、CI 定义、固定基础镜像的 single-port Docker、`--migrate` job 和非 root/只读容器 smoke；见 [验收](docs/22-startup-and-delivery-verification.md)
- [x] 工作区多人协作：本地账号、Owner/Editor/Viewer 成员、邀请、设备归属、应用操作授予、执行正文日志、Editor 连接变更提案与 Owner 审批；见 [实现](docs/63-workspace-sharing-implementation.md) 与 [连接变更提案](docs/64-ssh-connection-change-proposals.md)
- [ ] rootless Docker/Podman 真实隔离与恢复验收、其他 MySQL/MariaDB 版本兼容性、Infisical 真实部署与更多身份认证方式、动态凭据签发/续租/撤销、Redis/MySQL 原生客户端兼容（后续阶段）

**当前范围外**：统一审批/幂等/补偿状态机（[ADR-0016](docs/adr/0016-no-unified-approval-idempotency.md)）。`Capability.approval_required` 只是命中即拒绝的静态门禁，Manifest 的 `idempotency` 只是声明元数据；Veilway 不承诺 at-most-once / exactly-once。

### 受信任插件包目录

OCI puller 或本地开发工具把包写入固定的 digest-addressed 目录；管理 API 只能提交 plugin id 和 digest，不能提交任意路径或信任公钥：

```text
$VEILWAY_PLUGIN_PACKAGE_DIR/
  com.example.crm/
    0123...cdef/            # artifact sha256 的 64 位 hex（不含 `sha256:`）
      package.json          # manifest + artifact digests + Ed25519 signature
      plugin                # 可执行文件；通过 stdio 使用 Plugin RPC 1.0
      sbom.json             # CycloneDX 或 SPDX JSON
```

```bash
VEILWAY_PLUGIN_PACKAGE_DIR=/opt/veilway/plugins \
VEILWAY_PLUGIN_TRUST_KEYS_JSON='{"org-release":"<base64-ed25519-public-key>"}' \
cargo run -p veilway-server
```

生产环境可把凭据后端切换到 Vault KV-v2。Core 只在进程内保存 Vault token，按 opaque
`credential_ref` 读取 `data/<path-prefix>/<credential_ref>` 的 `value` 字段；不会缓存长期
secret，也不会把 Vault API 暴露给 Agent 或插件：

```bash
VEILWAY_VAULT_ADDR=https://vault.example.com \
VEILWAY_VAULT_TOKEN=<workload-token> \
VEILWAY_VAULT_MOUNT=secret \
VEILWAY_VAULT_PATH_PREFIX=veilway \
VEILWAY_PLUGIN_PACKAGE_DIR=/opt/veilway/plugins \
cargo run -p veilway-server
```

本地测试 Vault 才可显式设置 `VEILWAY_VAULT_ALLOW_INSECURE_HTTP=true`。插件 broker 只接受
Manifest 声明且 workspace 已绑定的 `http`、`redis.get` 或 `mysql.read` 操作；`resolve_secret` 仅供 Core 内部
SSH/deploy、路由与数据库协议适配器使用，插件不能请求它。

也可选择 Infisical Machine Identity 的 Universal Auth：

```bash
VEILWAY_INFISICAL_ADDR=https://us.infisical.com \
VEILWAY_INFISICAL_CLIENT_ID=<machine-identity-client-id> \
VEILWAY_INFISICAL_CLIENT_SECRET=<reusable-client-secret> \
VEILWAY_INFISICAL_PROJECT_ID=<project-id> \
VEILWAY_INFISICAL_ENVIRONMENT=prod \
VEILWAY_INFISICAL_SECRET_PATH=/veilway \
cargo run -p veilway-server
```

地址、client ID、client secret、project ID 和 environment 必须一起配置；目录默认 `/`。
`credential_ref` 是该目录内大小写敏感的 secret 名称，仅允许 1–128 个 ASCII 字母、数字、
下划线、连字符或点（不允许 `.`/`..`）。不导入其他目录、不展开 secret references，也不读取
personal override；返回的项目、环境、路径和名称必须与配置匹配。机器身份应只获该范围的读取权限。

每次业务调用重新读取 secret；仅身份 access token 缓存，最多 300 秒且不超过后端返回的
有效期。401 清除对应 token，当前调用失败、下次重新登录；不会自动重放业务请求或回退环境凭据。
Vault 与 Infisical 配置互斥；仅本地开发测试可显式设置
`VEILWAY_INFISICAL_ALLOW_INSECURE_HTTP=true`。当前不实现 periodic token 续期或一次性
bootstrap client secret 工作流；client secret 更新仍需更新服务配置并重启。
协议、失败边界和真实部署限制见 [Infisical 验收](docs/17-infisical-verification.md)。

`POST /api/v1/plugins` 只登记 unverified Manifest；`POST /api/v1/plugins/packages/admit` 从固定目录读取包并完成签名、digest 与 SBOM 验证。只有 `verified` 包可启用。服务启动和每次进程启动都会继续执行门禁；数据库中遗留的未验证 enabled/bound 记录会被安全降为 disabled。

当前已提供 OCI Distribution puller：它从配置的 registry 拉取 digest 固定的主 manifest、detached attestation referrer 和 blobs，再落入上述目录并复用同一签名/SBOM 校验；外部漏洞数据库扫描和运行中插件的主动健康策略仍是下一阶段。启动/健康检查失败的插件会自动进入 quarantine，保留 provenance 供审计，必须重新完成 package admission 才能恢复。

生产配置可额外设置：

```bash
VEILWAY_PLUGIN_REGISTRY_URL=https://registry.example.com \
VEILWAY_PLUGIN_REGISTRY_REPOSITORY_PREFIX=veilway \
VEILWAY_PLUGIN_REGISTRY_BEARER_TOKEN=<registry-token> \
VEILWAY_PLUGIN_DENY_SEVERITY_AT_OR_ABOVE=high \
VEILWAY_PLUGIN_DENY_COMPONENTS='openssl@3.0,pkg:generic/libfoo@1.2' \
VEILWAY_PLUGIN_DENY_VULNERABILITIES='CVE-2099-0001,GHSA-example' \
VEILWAY_PLUGIN_PACKAGE_DIR=/opt/veilway/plugins
```

环境凭据 provider 默认每次 Core 协议调用重新读取进程内的 `VEILWAY_SECRET__<REF>`。
管理员可将连接切换到已存在的另一凭据引用；修改外部 shell 或容器配置不会改变
运行中服务的进程环境，注入新的环境值仍需重启。若确定需要
短时内存 lease，可设置 `VEILWAY_SECRET_CACHE_TTL_SECONDS=1..300`；过期后 provider
会再次解析，超过 300 秒或非法值直接拒绝启动。该值只影响 Core 信任域内的 provider
缓存，不会出现在 Agent、插件 RPC、MCP 结果或审计中；Vault provider 仍不缓存 secret。

本地测试 registry 才允许设置 `VEILWAY_PLUGIN_REGISTRY_ALLOW_INSECURE_HTTP=true`；生产 registry 必须使用 HTTPS。

插件运行时默认使用本地 exec adapter（适合开发/一致性测试）。生产建议启用容器
sandbox；插件通过 Core broker 出站，因此容器默认无网络、只读根文件系统、非 root、无
Linux capabilities，并带 memory/pid/cpu 限制：

```bash
VEILWAY_PLUGIN_SANDBOX_MODE=container \
VEILWAY_PLUGIN_SANDBOX_RUNTIME=docker \
VEILWAY_PLUGIN_SANDBOX_REQUIRE_ROOTLESS=true \
VEILWAY_PLUGIN_SANDBOX_STATE_DIR=/var/lib/veilway/plugin-containers \
VEILWAY_PLUGIN_SANDBOX_IMAGE=registry.example.com/veilway/plugin-base@sha256:<digest> \
VEILWAY_PLUGIN_PACKAGE_DIR=/opt/veilway/plugins
```

可选设置 `VEILWAY_PLUGIN_SANDBOX_SECCOMP_PROFILE` 和
`VEILWAY_PLUGIN_SANDBOX_APPARMOR_PROFILE`。容器运行参数由服务端策略生成，插件 manifest
和 Agent 输入不能覆盖 runtime、image、mount、network 或 user。

`VEILWAY_PLUGIN_SANDBOX_REQUIRE_ROOTLESS` 默认 `false`，上例显式开启后要求容器模式，
在服务启动及每次插件启动/重启前核验同一 runtime 的服务端报告。非 root 用户、
未知格式、超时或 CLI 失败均不能代替 rootless 证据，Docker Desktop 通常会被拒绝。
Core 清空 launcher 环境；需要指定 socket、HOME 或 XDG_RUNTIME_DIR 时，使用管理员维护的
绝对路径 wrapper 固定这些值，并让预检、启动和恢复始终选择同一个 daemon。
预检不代替真实隔离验收，详见 [rootless 预检验收](docs/16-rootless-runtime-verification.md)。

容器模式必须配置持久化 `VEILWAY_PLUGIN_SANDBOX_STATE_DIR`。Core 创建私有 owner
状态（目录 0700、文件 0600），持有独占锁，启动时先回收本 owner 遗留容器，再恢复插件；
后台每 5 秒重查，覆盖控制端暂时不可达及延迟出现的容器。只删除经标签/名称验证的
完整容器 ID，不执行全局 prune。状态目录不要放入 plugin package、挂载给插件、
运行中删除/替换，或复制给其他部署；每个 Core/固定 daemon endpoint 独立配置。
旧版无 owner 标签的残留不会自动接管。详见 [崩溃恢复验收](docs/15-container-recovery-verification.md)。

### 按需插件目录

管理页的 Plugin catalog 由只读索引驱动。生产可以通过
`VEILWAY_PLUGIN_CATALOG_PATH=/etc/veilway/plugin-catalog.json` 指向管理员维护的本地
catalog；仓库内的 [`plugins/catalog.json`](plugins/catalog.json) 是 GitHub 参考格式。
索引只用于展示和选择，`artifact_digest` 必须是 immutable SHA-256。单击安装不会直接把
工具暴露给 Agent：Core 仍会执行 manifest 校验、签名/digest/SBOM 准入，然后管理员还要
启用插件、绑定 workspace、选择 capability pack 并授予 capability。

远程目录使用 `VEILWAY_PLUGIN_CATALOG_URL=https://catalog.example.com/index.json` 和
`VEILWAY_PLUGIN_CATALOG_TRUST_KEYS_JSON`（key id 到 base64 Ed25519 公钥的 JSON 对象）。
目录签名密钥与插件包签名密钥分开配置。远程模式与本地 `CATALOG_PATH` 互斥。
服务启动时拉取并验证 `index.json` 和 `index.json.sig`，每五分钟按需刷新；
拉取或验证失败会拒绝该次目录操作，不继续使用刷新期限已到的旧目录。
索引最大 2 MiB，签名文档最大 4 KiB，不跟随 HTTP 重定向。

签名索引格式为 `{"expires_at":"<RFC3339 UTC>","plugins":[...]}`，有效期最多
30 天；`.sig` 为 `{"key_id":"...","algorithm":"ed25519","value":"<base64>"}`。
发布端对 `veilway_plugin::catalog_signing_payload(index_bytes)` 签名，即
`dev.veilway.plugin-catalog.v1` 加一个 NUL 字节，再拼接原始 JSON 字节；签名后不能重排或格式化索引。
本地测试可显式设置 `VEILWAY_PLUGIN_CATALOG_ALLOW_INSECURE_HTTP=true`。
安装请求必须携带用户选中的 `artifact_digest`；目录刷新改变该插件版本时会拒绝旧选择，要求重新选择。

### 部署动作（deploy.image.pull）

```bash
# 1. 服务端注入两个凭据（不会出现在任何 API 响应 / agent 输出中）
export VEILWAY_SECRET__SSH_PROD_GPU_1="<ssh 密码>"
export VEILWAY_SECRET__ACR_PERSONAL="acr-username:acr-password"

# 2. 管理员注册 SSH 目标（含镜像 repo 白名单）和 registry 凭据
curl -X POST :8080/api/v1/workspaces/ops/ssh-targets ... -d '{
  "name":"prod-gpu-1","host":"10.0.0.5","user":"deploy",
  "credential_ref":"ssh-prod-gpu-1",
  "host_key_sha256":"SHA256:<经可信渠道核实的目标公钥指纹>",
  "image_repo_allowlist":["registry.cn-hangzhou.aliyuncs.com/alg"]}'
curl -X POST :8080/api/v1/workspaces/ops/acr-credentials ... -d '{
  "name":"default","registry":"registry.cn-hangzhou.aliyuncs.com","credential_ref":"acr-personal"}'

# 3. 将 tools/call JSON 保存为 agent-profile/deploy-request.json，使用逐请求 proof
node tools/agent-dpop-client/client.mjs request \
  --config agent-profile/config.json --method POST --path /mcp \
  --body agent-profile/deploy-request.json
```

`registry` 支持 hostname/IPv4 加可选端口（如 `registry.internal:5000`），不接受 URL、
userinfo、路径或零/超范围端口。登录/拉取失败返回 MCP `isError:true`，审计为 `error`；
不会把 SSH 命令已退出误当成部署成功。真实 Docker 拉取、两类代理与跳板、失败后凭据清理的
可复现验收见 [SSH Docker 验收](docs/12-ssh-docker-verification.md)。

Direct/Discovery 业务调用支持 MCP 取消通知及错误审计；SSH 取消会发送 TERM 并有界
等待清理。原生 OpenSSH 的临时凭据清理、Redis/MySQL 两种代理/跳板取消与插件恢复已有实测，
边界与命令见 [调用取消验收](docs/13-invocation-cancellation-verification.md)。取消不等于外部副作用回滚。

### 受限 HTTPS proxy

SSH 出站代理/跳板、旧目标指纹补录、Redis/MySQL 插件绑定与安全限制见
[连接路由说明](docs/09-connection-routing.md)。这些出站连接配置不是 Agent 可以调用的万能网络工具。

```bash
# 1. 在 gateway 环境注入上游凭据（不会出现在任何 API 响应中）
export VEILWAY_SECRET__GITHUB="ghp_..."

# 2. 管理员配置固定 upstream 规则
curl -X POST :8080/api/v1/workspaces/demo/proxy-rules -H "Authorization: Bearer $VEILWAY_ADMIN_TOKEN" \
  -H 'content-type: application/json' -d '{
    "slug":"github", "upstream_base_url":"https://api.github.com",
    "allowed_methods":["GET"], "allowed_path_prefix":"/repos",
    "allowed_headers":["accept"], "credential_ref":"github", "injection_mode":"bearer"}'

# 3. 授予 capability（agent 只能按 slug 寻址，无法指定 host）
curl -X POST :8080/api/v1/workspaces/demo/capabilities -H "Authorization: Bearer $VEILWAY_ADMIN_TOKEN" \
  -H 'content-type: application/json' -d '{"tool_patterns":["proxy.github"],"ttl_minutes":60}'

# 4. 管理员创建 public JWK 预绑定、scope 含 proxy:access 的 key
# 按 Agent 客户端 README 保存受限 client.key，并在 session-request.json 请求 proxy:access
node tools/agent-dpop-client/client.mjs session \
  --config agent-profile/config.json --request agent-profile/session-request.json

# 5. 每次请求使用新 proof；上游凭据由 gateway 注入
node tools/agent-dpop-client/client.mjs request \
  --config agent-profile/config.json --method GET --path /proxy/github/repos/veilway/veilway
```

### 管理界面开发

```bash
cd web
pnpm install
pnpm dev        # 开发服务器（代理 /api、/mcp 到 127.0.0.1:8080）
pnpm build      # 产物输出到 web/dist，由 Rust 单端口伺服
```

SPA 与 API 同端口。在 bootstrap 模式打开 `http://127.0.0.1:8080/`，输入 `VEILWAY_ADMIN_TOKEN` 登录；
token 只存 sessionStorage（tab 级），不落 localStorage。OIDC 模式显示身份服务登录入口，
管理 cookie 为 HttpOnly，CSRF 仅驻留内存；刷新恢复身份，退出会持久撤销会话。
配置 `VEILWAY_ADMIN_AUTH_MODE=oidc`、固定 issuer/client、`VEILWAY_PUBLIC_ORIGIN` 和 subject 映射，
并移除 `VEILWAY_ADMIN_TOKEN`；回调为 `/api/v1/auth/callback`，详见 [OIDC 配置](docs/29-admin-oidc-transport-verification.md)。
仓库 `compose.yaml` 仍是 bootstrap 部署示例；OIDC 部署应按该合同提供独立服务环境，不能继承其必需 token。
Compose 额外要求 `VEILWAY_AGENT_ISSUER`、`VEILWAY_AGENT_AUDIENCE`、
`VEILWAY_AGENT_PUBLIC_BASE_URL` 和绝对 `VEILWAY_AGENT_KEY_DIR`。该目录由部署 secret store
提供并只读挂载到 `/run/secrets/agent-jwt`；其中 `keyring.json` 的私钥/公钥路径必须使用
这个容器内绝对路径，私钥由 UID 10001 可读且权限为 `0600` 或更严格。
测试用 fixture key 只供隔离测试，不能用于 Compose 部署。`--migrate` 服务不挂载签名密钥。

工作区页支持 client key 列表、Agent 绑定、轮换和撤销；轮换/撤销会失效对应派生会话。
升级需先停旧服务并迁移；迁移撤销旧 opaque sessions 和缺少可信 DPoP 绑定的 key。
管理员重新绑定公钥并创建 key，Agent 重新交换 JWT；历史记录保留，重复迁移不撤销新 grant。
`make live-browser-check` 使用临时数据库、测试 key ring 和真实 Rust 服务验证 key 页面及 OIDC 浏览器闭环。
`make agent-client-check` 验证参考 CLI；`make agent-live-check` 使用两个真实 Rust 进程分别在临时 SQLite 和 owned PostgreSQL 上验证 TLS / DPoP 防重放和撤销。

MCP 协商、HTTP 会话状态与版本范围见 [MCP 验收](docs/24-mcp-negotiation-verification.md)；
安全边界、攻击路径与剩余风险见 [威胁模型](docs/25-threat-model.md)。
