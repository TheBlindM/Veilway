# Veilway

Secretless access gateway for AI agents.

Veilway 让 Codex、Zcode、Claude Code 等 coding agent 使用 MySQL、Redis、内部应用和 SaaS，同时不把上游用户名、密码、API key 或长期 token 暴露给 agent。

> Agents get access. Secrets stay behind.

当前应用接入覆盖 MySQL、PostgreSQL、Redis、HTTP 和 SSH 原生连接。各协议实测组合和部署状态见 [原生连接运行说明](docs/84-native-connection-operations.md)。

个人开发者可以直接创建应用，并把应用共享到一个或多个空间。Agent 按网关账号配对一次，从同一个目录使用个人应用和团队应用。见[账号级 Agent 接入](docs/adr/0021-account-bound-agent-access.md)。

## 当前文档

- [账号级 Agent 接入](docs/adr/0021-account-bound-agent-access.md)
- [共享空间成员与应用权限](docs/adr/0019-simple-shared-space-permissions.md)
- [产品阶段与扩展计划](docs/60-product-roadmap.md)
- [默认个人作用域与共享空间模型](docs/77-personal-scope-and-shared-spaces.md)（[ADR-0018](docs/adr/0018-personal-scope-and-shared-spaces.md)、[SS-02 数据模型](docs/78-ownership-and-sharing-data-model.md)）
- [原生连接运行说明](docs/84-native-connection-operations.md)
- [改造实施规格](docs/82-connection-proxy-spec.md)
- [应用交互原型（仅开发环境）](web/src/features/applications/prototype/README.md)
- [Agent Gateway 初步调研](docs/01-agent-gateway-research.md)
- [开源竞品与相邻项目](docs/02-open-source-competitors.md)
- [架构设计方案](docs/03-architecture-design.md)
- [MCP Capability Gateway 设计](docs/05-mcp-design.md)
- [同类产品 MCP 工具治理调研](docs/06-mcp-competitor-research.md)
- [官方工具规模与动态发现机制调研](docs/08-official-tool-discovery-research.md)

## 当前架构方向

- MySQL、PostgreSQL、Redis、HTTP 和 SSH 通过配对设备上的回环端口接入，使用各协议的原生客户端。应用配置由网关绑定上游目标和凭据。
- MCP 提供应用发现和现有隧道的打开、列表、关闭。用户在应用和工作空间中管理配置、绑定和使用范围。
- 访问记录以一等连接会话保存来源、时间、字节和结果，并按独立会话录制密钥加密保存脱敏后的结构化协议活动记录与仅含下行输出的 SSH 交互终端录像（绝不录制客户端上行击键，见 [ADR-0026](docs/adr/0026-connection-session-audit-and-recording.md)）。

网关保持上游凭据，账号可选择个人来源或某个明确的共享来源。

## 运行

### 本机 Docker

从源码构建镜像后，用绑定到本机回环地址的端口运行：

```sh
docker build -t veilway:local .
docker run --rm --name veilway -p 127.0.0.1:8080:8080 -v veilway-data:/data veilway:local
```

打开 `http://127.0.0.1:8080` 初始化账号（生产容器须显式注入 `VEILWAY_MASTER_KEY`；主密钥不落盘到数据卷，见 [ADR-0025](docs/adr/0025-keyring-rotation-and-vault-ssh-ca.md)）。数据卷保存 SQLite 数据库、加密会话录制流和 Agent 签名配置。使用相同的数据卷与主密钥重建容器可继续使用相同的账号和数据。

Veilway 自身持久化只维护 SQLite，PostgreSQL 控制面存储与迁移已退役。作为上游应用的 PostgreSQL 原生代理继续保留。Agent 使用现有应用发现和隧道管理入口，经原生客户端访问服务；不提供 `ssh-exec` 等远程执行 MCP。边界见 [ADR-0023](docs/adr/0023-sqlite-storage-and-proxy-boundary.md)。

内网跨机器接入使用可信 HTTPS。没有公网域名时，可以用固定内网 IP 和 Caddy 私有 CA，Veilway 后端仍监听主机回环端口。 [内网 HTTPS 部署步骤](docs/84-native-connection-operations.md#无公网域名的内网部署)

### 自定义部署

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

工作区凭证库支持 password、keypair、token、certificate 与绑定外部 Vault / OpenBao 的动态 `ssh_ca`（[ADR-0025](docs/adr/0025-keyring-rotation-and-vault-ssh-ca.md)）；既可在独立 `/credentials` 页面创建、复用、编辑和轮换，也可在配置单个应用或跳板时直接输入**应用内联凭据**并按需原地提升为可复用凭证（[ADR-0027](docs/adr/0027-inline-application-credentials.md)）。Agent 只有受 Capability 授权的 `credentials.list` / `credentials.create`，
不能查看、更新或删除已存凭证。应用绑定使用 `cred_<UUID>`；单点轮换在下一次连接生效，
被目标、跳板、代理、TLS 或应用绑定引用的可复用凭证无法删除，应用内联凭据随所属应用或槽位替换自动销毁。

服务启动必须通过环境变量注入稳定的 `VEILWAY_MASTER_KEY`（32 字节，64 位十六进制或 base64，不自动落盘生成 `master.key`），支持通过 `VEILWAY_MASTER_KEY_OLD` 零停机轮换重加密（[ADR-0025](docs/adr/0025-keyring-rotation-and-vault-ssh-ca.md)）；已有凭证时丢失或错误的主密钥会拒绝启动。备份数据库时
须同时安全保存主密钥。`--migrate` 不需要主密钥。


本地账号在 MCP 页面（`/agents`）选择操作系统后复制通用 MCP JSON。配置含公开网关 URL 和账号标识。
个人应用和账号有权使用的团队应用通过同一份配置发现与调用。开发版本
使用网关按 SHA-256 提供的实际 npm 包，无须在配置中填写凭证。客户端要求 Node.js 22+。
完整命令与本地身份说明见 [Agent 客户端](tools/agent-dpop-client/README.md)。

首次启动在本机生成 P-256 身份并主动打开浏览器，自动带入公开配对码。未登录时先登录，
登录后回到同一申请；浏览器无法打开时返回手动地址。用户在浏览器核对并批准设备。
客户端消费批准后获得 Installation；复制公开配置到
另一台电脑会申请另一个设备。同机多个窗口共享本地身份，各自使用独立运行会话。
`/devices` 可查看运行记录并撤销设备。移出共享空间会收回该空间的访问，设备仍可调用个人应用。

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
为最多 5 分钟。每次应用调用都检查设备状态、账号当前的成员与共享关系以及应用连接状态。
签名密钥轮换先加入新公钥，再切换 signer，保留旧公钥直到用旧密钥签发的 JWT 到期。

从按空间配对的测试版本升级时，先停止服务并备份 SQLite 文件和主密钥。SQLite 迁移 `0041` 撤销旧设备及其会话，保留原有账号、应用、凭据、成员和共享关系。升级后在 `/agents` 复制新配置并重新配对一次。见 [账号级 Agent 接入](docs/adr/0021-account-bound-agent-access.md)。

### Capability调用额度

通过管理 API 为直接工具或代理规则创建 Capability 时，可设置 `rate_limit_per_minute` 为 `1..4294967295` 的整数。省略或 `null` 表示无限。
同一grant下的Agent、session与匹配动作共享额度；MCP Direct/Discovery和proxy执行都经过
数据库准入，发现、列表、指南和SSE不扣调用额度。窗口按数据库UTC整分钟划分，
不是滚动60秒；窗口交界附近可能短时间准入约两倍额度。

超额proxy请求返回429 / `RATE_LIMITED`，MCP返回工具错误 `isError=true`。
静态输入或规则拒绝不扣额；准入后上游失败不退款。新proof的业务重试是新调用，
参考CLI不会自动重试业务请求。多个匹配grant按 `created_at,id` 选取首个有效授权，
不会因为其额度耗尽或被 `approval_required` 静态门禁拒绝而尝试后续grant；每个新grant是独立的管理员授权，
不构成跨grant总预算。

实现合同与实际验收进度见 [分钟配额](docs/39-capability-quota-plan.md) 和
[ADR-0008](docs/adr/0008-capability-minute-quota.md)；policy版本和全局并发限制仍独立跟踪；统一审批/幂等状态机不纳入当前范围（[ADR-0016](docs/adr/0016-no-unified-approval-idempotency.md)）。

### 撤销Capability授权

管理员调用
`POST /api/v1/workspaces/{slug}/capabilities/{id}/revoke`。首次及重复撤销均返回204，
列表保留原ID、额度、期限及服务器提供的 `revoked_at`；新建响应明确返回null。
这仅撤销指定grant，其他独立授权仍可能允许同一动作；已经准入的请求仍可能完成。
撤销不可恢复，需要重新授权时创建新grant。

撤销状态和带管理员、目标授权及服务器request ID的事件原子提交。管理员通过
`GET /api/v1/workspaces/{slug}/capabilities/{id}/events?limit=50` 查询安全元数据，
limit 范围 1–200。未知或跨 workspace 目标返回空列表。

实现及当前验收进度见 [ADR-0009](docs/adr/0009-capability-revocation.md) 和
[撤销验证](docs/45-capability-revocation-transport-verification.md)。不可变版本发布仍待完成；统一审批/幂等状态机不纳入当前范围（[ADR-0016](docs/adr/0016-no-unified-approval-idempotency.md)）。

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
等待清理。原生 OpenSSH 的临时凭据清理以及代理和跳板的取消路径已有实测，
边界与命令见 [调用取消验收](docs/13-invocation-cancellation-verification.md)。取消不等于外部副作用回滚。

### 原生应用连接

在个人作用域添加应用，绑定凭据并完成连接检查。通过 `veilway tunnel <应用 ID>` 打开本地端口。团队成员按控制台给出的 `--share <共享 ID>` 选择来源。各协议的客户端参数、路由和验收命令见 [Agent 指引](tools/agent-dpop-client/README.md#原生应用连接)。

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

`make agent-client-check` 验证 Agent CLI。`make shared-space-live-check` 使用真实网关、临时 SQLite 数据库和 HTTPS 上游验证原生 HTTP 应用、账号配对、共享访问和撤销。

MCP 协商、HTTP 会话状态与版本范围见 [MCP 验收](docs/24-mcp-negotiation-verification.md)；
安全边界、攻击路径与剩余风险见 [威胁模型](docs/25-threat-model.md)。
