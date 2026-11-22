# Agent 接入 V2.0：现有代码分析与 P0 实施方案

> PostgreSQL 控制面存储相关段落已过时，见 [ADR-0023](adr/0023-sqlite-storage-and-proxy-boundary.md)。当前只维护 SQLite；旧 PostgreSQL 迁移、测试和部署记录不是当前支持承诺或待办。上游 PostgreSQL 应用代理不受影响。

本文记录改造前的历史方案。现行本地账号的设备接入见 [ADR-0021](adr/0021-account-bound-agent-access.md)。

初审日期：2026-10-13。方案修订：2026-10-14。

状态：**本文件保留改造前的第一轮分析；P0 已按此方案实现，当前实现与验证记录见 [实施记录](59-agent-onboarding-v2-implementation.md)。** 分析基于当前工作目录的源码，包含此前正在完成的凭证与真实 SSH 改动，不把原型、历史设计文档或运行中的旧二进制当成新功能的实现证据。

用户原始要求完整保存在 [V2.0 需求](requirements/agent-onboarding-v2-2026-10-13.md)，SHA-256 为 `ce56efc7cf0ecc73cf0dd954f44f349ef36ff72191b9af09241a6a4b40753fbf`。本文是该需求第十八节要求的第一轮交付，不代表 P0 已完成或 npm 已发布。

**最新范围决定（2026-10-14）**：用户明确项目仍在开发、尚无人使用，**不需要保留旧接入兼容**。本修订覆盖原始需求中的旧版本迁移和兼容要求。旧 Redeem、安装码配置、旧运行包摘要、旧本地身份布局、旧 JWT 接入合同均不作为兼容目标；不建立双轨接入或旧设备映射。复用已经验证的安全机制与执行能力，直接实现新模型。此决定不等于删除工作区、应用、上游凭证或 master key；本文修订没有修改运行数据。

## 1. 架构判断

接入体验复杂同时来自领域对象耦合与页面流程。`AgentConnection` 目前同时承载一次安装申请、持久客户端身份、应用授权和配置导出。控制台必须先创建它，客户端才能兑换安装码。因此，即使把页面合并为一个按钮，配置仍不能成为可公开同步、跨设备复用的配置。

**复用认证与执行内核，直接拆分设备注册、身份和运行会话。** 不另建 JWT 验证器、DPoP 实现或 MCP 执行通道，继续使用 `applications.list`、`applications.invoke` 等现有工具合同。P0 移除 AgentConnection 接入模型：Enrollment 承担配对申请，Installation 直接承载设备身份与撤销状态，Installation 的资源授权使用现有 Capability/应用策略约束，Agent Session 表示一次独立运行。完整 Access Profile 和工作区成员模型不作为 P0 前置条件。

有三处需修正对现有能力的预期：

1. 客户端已经部分模块化，并且已有持久身份、跨进程注册互斥、会话续期和多窗口隔离；不是从零开始。
2. 浏览器身份认证已有 Bootstrap/OIDC **平台管理员**路径，但没有工作区成员授权模型。P0 的批准人限定为现有平台管理员；不能声称普通成员已经能为自己的工作区批准设备。设备“批准人”也不等于经过认证的本机操作者。
3. JWT 与 MCP 协议会话已有绑定。共享持久设备身份可复用；共享 JWT 文件会影响会话隔离，不作为本次默认实现。对刷新流量先做并发测量，不为满足“缓存”字样倒退已有隔离。

## 2. 现有模块与可复用能力

下表的路径均相对仓库根目录。

| 模块 | 实际代码 | 已实现行为 | V2.0 改造判断 |
| --- | --- | --- | --- |
| npm 入口 | `tools/agent-dpop-client/agent.mjs:5` | 读取 `VEILWAY_CONNECTION_CONFIG`，先 `enroll()`，成功后才 `runStdio()`；顶层错误统一提示 | 命令分派与未登录模式；只接受新公开配置 |
| 本机身份与注册 | `tools/agent-dpop-client/enrollment.mjs:14`、`:42`、`:62` | P-256 私钥；受限文件；临时写入、fsync、rename；loopback listener 注册互斥；pending/active；同事务注册恢复 | 抽出 LocalIdentityStore，替换为 DeviceEnrollmentClient；移除旧 vwe 注册模块 |
| HTTP / DPoP | `tools/agent-dpop-client/client.mjs:176` | 每次尝试新签名；`htm/htu/iat/jti/ath`；nonce 一次重试；TLS 校验；拒绝重定向；请求/响应大小限制 | 直接复用，新增无既有身份的注册请求调用，保留安全约束 |
| 短期会话 | `tools/agent-dpop-client/client.mjs:223`、`:238` | `vwk_` + P-256 proof 换 JWT；stdio 每进程内存 JWT/nonce；旧 CLI 文件模式独立 | AuthManager 使用 Installation 私钥证明获取短期 JWT，统一新 token API |
| MCP stdio | `tools/agent-dpop-client/stdio.mjs:26` | 有界 JSON-RPC；初始化、透明续期及重建 MCP 会话；失败不重放业务调用 | 增加未登录时的合法 initialize 与本地引导工具，授权后接入现有转发器 |
| 接入导出 / Redeem | `crates/veilway-transport/src/agent_connections.rs:158`、`:187`、`:316` | 管理员先授权应用，导出安装码；客户端带 DPoP 兑换；固定摘要运行包下载 | 移除 Redeem 和安装码导出；配置不创建连接、不包含安装码 |
| 生命周期事务 | `crates/veilway-persistence/src/agent_connections.rs:51`、`:573` | JSON ConnectionRecord；安装码摘要/代次/注册事务/jkt；原子消费、绑定 key、创建 capability、激活；十分钟受限恢复 | 提取事务内激活 helper，给新 Enrollment 复用；不能从批准 handler 分别调用多个已提交事务 |
| JWT / JOSE | `crates/veilway-identity/src/agent/mod.rs:186`、`:262`、`:270` | 严格 RS256 JWT、ES256 DPoP、public JWK/jkt、token hash、URI 和 claim 检查 | 原实现复用，新增注册公钥的已验证类型，避免由 HTTP JSON 构造“验证成功”对象 |
| nonce / 防重放 / 撤销 | `crates/veilway-persistence/src/agent_identity.rs:37`、`:187`、`:271` | 数据库锁、数据库时钟、nonce 容量、proof 消费、持久会话匹配、key 和 Connection 状态复检 | 改为 Installation/key/grant 实时校验，不能只查 JWT 签名或缓存中的 active 状态 |
| 资源权限 | `crates/veilway-persistence/src/agent_connections.rs:766`；`crates/veilway-mcp/src/applications.rs` | 当前应用策略 + Connection 应用集合 + Capability；调用前复核；SSH/MySQL/Redis 既有调用路径 | 批准时显式选应用，激活时再复检；应用增减仍走现有授权路径 |
| 管理员身份 | `crates/veilway-transport/src/admin_auth.rs:492` | Bootstrap Bearer；OIDC cookie；allowlisted subjects；OIDC 修改请求 same-origin CSRF；可信 AdminMutationContext | 配对批准/拒绝复用 guard；P0 不对任意已登录账户开放 |
| 审计 | `crates/veilway-domain/src/audit.rs`；`crates/veilway-persistence/src/admin_auth.rs` | MCP workspace/agent/session/run/resource；管理动作 issuer/subject/request；安全元数据 | 直接关联批准人、Installation、运行会话和资源 |
| 接入 UI | `web/src/features/applications/AgentConnectionsPanel.vue`、`AgentsPage.vue` | 选择应用、创建 Pending、导出、重签、撤销、管理授权 | 替换为公开配置、设备配对和设备管理；删除安装码/重签入口 |
| 构建与分发 | `tools/agent-dpop-client/package.json`；transport 内 `include_bytes!` | 包版本 0.2.0；Node >=22；单 bin `veilway-agent`；网关仅提供当前内嵌摘要包 | 只分发已验证的新版 artifact；不维护旧摘要；公开 npm 发布需完成 |

当前注册 identity 的隔离键实际上是 `[public_origin, audience, connection_id]`，不是文档中设想的独立 `Gateway + Workspace`。默认路径为 `os.homedir()/.local/share/veilway/agents/<hash>/identity.json`。它使用了 homedir，但仍是 Unix 目录布局和 POSIX 权限规则；Windows 支持尚未得到证明。

`identity.json` 保存客户端私钥和受限 `vwk_` 凭据。后者不是上游密码，但仍是敏感本地状态；V2.0 删除安装码不能让它失去文件保护。客户端私钥不上传网关，DPoP header 只含公钥。

## 3. 当前接入流程和身份数据流

```mermaid
sequenceDiagram
    participant Web as 管理员控制台
    participant GW as Rust Gateway
    participant DB as 数据库
    participant CLI as Node 接入程序
    participant MCP as MCP Host
    Web->>GW: 创建 Connection，显式选择应用
    GW->>DB: Pending + 安装码摘要 + 批准人 + 授权范围
    GW-->>Web: 含 vwe_ 安装码的 MCP 配置
    MCP->>CLI: 启动 agent.mjs
    CLI->>CLI: 注册锁内持久保存私钥与 registration_id
    CLI->>GW: Redeem（安装码 + ES256 DPoP）
    GW->>DB: nonce / 防重放 / 原子绑定 jkt 与 client key / Capability
    GW-->>CLI: vwk_ 客户端凭据和 Connection 元数据
    CLI->>CLI: 原子保存 active 身份
    CLI->>GW: POST /api/v1/sessions（vwk_ + DPoP）
    GW->>DB: 校验存续、登记短期 JWT grant
    GW-->>CLI: RS256 JWT，cnf.jkt
    MCP->>CLI: initialize / tools/list / tools/call
    CLI->>GW: /mcp（JWT + 每请求 DPoP）
    GW->>DB: 当前会话、撤销、防重放、应用/Capability 验权
    GW-->>MCP: 经投影/脱敏的工具响应
```

一次安装码十分钟有效；Active 身份不受已消费安装码的时间影响。相同配置在另一台电脑上没有已注册私钥，旧 Redeem 不会给它第二个设备身份。这是预期的旧协议限制。

网关当前不保存原始安装码、原始客户端凭据或原始 JWT；分别保存摘要、jkt 和持久 grant。上游凭证留在已有受信任 credential provider，不能进入设备登录响应或 MCP 配置。

已有 audit `session_id` 对应 JWT 的 `jti`，续期会改变；`run_id` 已支持可选字符串，但默认 `enrollment.mjs` 没有为每个 stdio 进程生成它。因此已有多个短会话可追踪，但尚没有 V2.0 的完整 Agent 运行会话管理页。

## 4. 目标模型与 P0 边界

| 概念 | 目前 | P0 目标 | P1/P2 |
| --- | --- | --- | --- |
| 公开配置 | Connection ID、代次、安装码 | 公开 Gateway URL、Workspace 标识、固定运行包版本 | 更多宿主安装集成 |
| Enrollment | Connection 的 pending 状态 | 独立请求，无默认权限，不在正式设备列表展示 | 保留/清理策略和完整管理员队列 |
| Installation | Active Connection + agent/key 组合 | 独立设备身份、状态与公钥；直接关联资源授权，不依赖 AgentConnection | 完整成员归属和丰富设备状态 |
| Access Profile | 应用 ID 列表 + Capability + 应用策略 | 继续使用显式应用集合，不新建第二种权威权限来源 | 复用这些约束增加命名授权模板 |
| Agent Session | 短期 JWT grant，关联 MCP session | 独立运行会话实体，关联 Installation；每 stdio 进程独立；短期 JWT 续期仍归同一次运行 | 更丰富的在线/离线状态与会话管理 |
| 设备授权人 | 创建连接的管理员 | 浏览器批准的已认证平台管理员，界面称“批准人” | 工作区成员、角色、资源所有者边界 |
| 设备令牌 | vwk_ + 私钥 -> JWT | Installation ID + 私钥持有证明 -> 短期 JWT；公开 ID 不授予权限 | 工作负载身份等其他认证入口 |

新的配对流程：

1. MCP 配置只包含公开网关和工作区；不创建 Pending Connection、不申请权限。
2. 客户端取得本机注册锁，读取该网关/工作区的身份。已有有效身份则直接复用，锁不会覆盖 MCP 进程整个生命周期。
3. 无身份时先持久保存 P-256 私钥和随机注册事务 ID，再发起新 Enrollment；服务器验证私钥持有证明，登记 jkt。
4. 返回公开 user code/URL 与高熵私有 device credential。公开码只能定位申请，不能获得身份或资源权限。
5. 管理员登录设备批准页，核对自己发起的申请、工作区、设备名称和短指纹，显式选择应用后批准或拒绝；不预选全部应用。
6. 客户端按间隔带私有 device credential 和同一私钥的 fresh proof 轮询。批准后，在单一事务中最终复检批准和应用资格，建立 Installation、公钥绑定及受限资源授权，并标记 consumed；不创建 AgentConnection。
7. 客户端原子保存 Installation 身份，再通过新 token API 建立独立运行会话和短期 JWT，沿用 MCP/DPoP 执行链；无须保存额外的长期 vwk 凭据。

设备名称、client type、hostname 和 `run_id` 均是展示/关联信息，不作为可信硬件身份。复制私钥文件仍会复制签名能力，不能承诺识别不可克隆的物理电脑。

MCP Host 下不等浏览器登录才开始读 stdin。未登录时本地合法完成初始化，随后 `connect` 自动异步发起一个可取消的设备申请，暴露 `veilway.status`、`veilway.login`；这些工具返回 URL、公开码和有限状态，不输出 device credential/JWT。重复调用复用当前未过期申请；过期或拒绝后由明确的 login 操作重新申请，不后台无限制造 Pending。后台轮询不阻塞 MCP 输入循环等待数分钟。授权后能通知的 Host 使用 `notifications/tools/list_changed`；其他 Host 可重新获取工具目录，必要时重新连接同一配置。既有业务工具名字和参数保留，未授权期间调用受保护工具返回明确认证状态。

## 5. Gateway API 设计

以下是第一轮分析提出的契约，当前实现见实施记录。保持项目既有 `/api/v1` 命名空间。

| 接口 | 调用者 | 行为和安全要求 |
| --- | --- | --- |
| `GET /api/v1/agent-runtime/settings` | 未注册客户端 | 仅公开版本、支持能力和 audience；不返回工作区资源、管理员信息或凭据 |
| `POST /api/v1/device-enrollments` | 未注册客户端 + P-256 proof | 固定公开 Workspace、设备名、client name、registration_id、公钥；验证 JWK 与 proof 的 jkt 一致；无权限；限制长度、速率和未完成请求数量 |
| `POST /api/v1/device-enrollments/token` | 私有 device credential + 同 sender proof | 返回 pending/slow_down/rejected/expired；批准后原子消费并激活；仅公开 enrollment ID 不足以轮询结果 |
| `POST /api/v1/device-enrollments/lookup` | 现有管理员 guard | body 中提交公开 user code，返回安全的申请详情；不把码放入日志、审计或 URL 路径 |
| `POST /api/v1/device-enrollments/{id}/approve` | 现有管理员 guard + CSRF（OIDC） | body 带 expected_version、显式 application_ids、可选期限；工作区和 sender 取持久记录；禁止客户端扩大范围 |
| `POST /api/v1/device-enrollments/{id}/reject` | 同上 | 终态且审计；与 approve/consume 串行，不能重新激活 |
| `GET /api/v1/workspaces/{slug}/installations` | 同上 | 返回设备及有效授权元数据，排除未完成请求；不返回 key/hash/code |
| `POST /api/v1/workspaces/{slug}/installations/{id}/revoke` | 同上 | 同一事务撤销 Installation/key/session/Capability；不等 JWT 到期 |
| `PUT /api/v1/workspaces/{slug}/installations/{id}/applications` | 同上 | 复用现有动态应用授权；不会签发新 MCP 配置 |
| `POST /api/v1/auth/token` | Installation ID + 已登记私钥的 DPoP proof | 验证 sender、公钥绑定、nonce/replay、设备状态与当前授权；创建或续期该运行的短期 JWT |

创建响应形状：

```json
{
  "enrollment_id": "<opaque-id>",
  "verification_uri": "https://gateway.example.com/device",
  "user_code": "ABCD-1234",
  "device_code": "<32-random-bytes-encoded>",
  "expires_in": 600,
  "interval": 5
}
```

`device_code` 是短期私有轮询凭据，不进入公开配置、工具结果、授权 URL、argv 或日志。服务端只保存其摘要；在 DPoP 中绑定同一 sender，并把对应凭据纳入 `ath`。首次请求没有旧 token 时，使用 identity crate 的 bootstrap 验证能力及数据库 nonce/replay 机制，不取消 possession 校验。建议有界 user code 使用独立 keyed digest 和短期查询记录，不依靠短码摘要保护资源权限。

采用 Device Authorization Grant 的轮询和拒绝/过期语义，遵守 interval 和 slow_down，而不是固定高频重试。Veilway 的配对接口仍是项目自己的 sender-bound 注册协议；未实现全部标准端点与参数时不称完整 OAuth Server。[RFC 8628](https://www.rfc-editor.org/rfc/rfc8628.html)；逐请求绑定继续按 [RFC 9449](https://www.rfc-editor.org/rfc/rfc9449.html) 验证。

### 状态与并发

```text
pending -> approved -> consumed
pending -> rejected
pending / approved -> expired
```

approved 只冻结经服务器核实的批准内容，不提前返回访问凭据。consume 时检查版本、期限、sender、批准人当前资格和最新应用策略；批准人与用户身份暂以现有平台管理资格为边界。OIDC allowlist 移除批准人后的新会话及请求也需拒绝，当前旧 Connection 路径没有完整的批准人存续校验，新路径必须补齐。

沿用已验证的锁原则，明确 `auth guard -> workspace -> Enrollment/Installation -> key/capability` 的确定顺序。所有批准、消费、撤销及响应丢失恢复需要同一状态约束。提取事务 helper，而不是在 HTTP 层“先查询批准，再单独创建设备，再单独绑定公钥”。SQLite/PostgreSQL 均验证竞争结果。

客户端状态落盘前响应丢失：使用相同注册事务、jkt 和私有轮询凭据，十分钟窗口内恢复同一个 Installation 的注册结果；每次仍需 fresh proof。结果不包含长期客户端凭据，不新增第二个设备、不重建 Capability、不重置额度。窗口之外不得自动恢复；丢失私钥必须重新注册。撤销优先于恢复。

### 单一接入协议与公开配置

- 移除 `/api/v1/agent-enrollments/{id}/{transaction}`、AgentConnection 管理/重签/安装码导出，以及 `VEILWAY_CONNECTION_CONFIG` 解析；不提供兼容别名或旧接入 UI。
- 新设备认证统一到 `/api/v1/auth/token`。JWT `sub` 明确为 Installation ID，独立运行会话另有标识，`jti` 标识单个短期 token；继续验证 `iss/aud/iat/exp/cnf.jkt`。MCP 授权 Principal 与现有策略执行器在内部适配，不要求旧 JWT 或 Agent 身份合同仍可用。
- 新配置只使用公开 `VEILWAY_URL`、`VEILWAY_WORKSPACE` 和固定运行包版本；不要求旧本地 identity 可读，不迁移或继承旧安装身份。
- 网关只分发当前新运行包，不维护历史 0.2.0 摘要。公开 npm 包可获取前，可使用网关的已验证新包或本地打包测试；不能先导出不存在的 npm 命令。
- 对旧格式输入返回清晰的重新配置说明，不能静默把旧 installation_code 当作新设备授权。

### 错误与恢复合同

当前 DomainError 已有 `AUTH_REQUIRED/SESSION_EXPIRED/SESSION_REVOKED/CAPABILITY_DENIED/RESOURCE_NOT_FOUND` 等代码，但客户端 catch 会丢失具体状态。P0 直接定义一致的新接入错误合同，AuthManager 保留可操作的原因；资源执行仍使用已验证的安全错误与 MCP Tool 合同，不将认证失败统称为 VALIDATION_FAILED。

| 客户端状态 | 展示与下一步 |
| --- | --- |
| `NOT_ENROLLED` | 设备尚未登记；connect 建立一次申请，显示登录引导 |
| `ENROLLMENT_PENDING` | 等待浏览器批准；展示当前公开码，不创建重复请求 |
| `ENROLLMENT_EXPIRED` | 本次申请过期；明确 login 重新申请 |
| `ENROLLMENT_REJECTED` | 管理员拒绝；停止后台轮询，不自动重试授权 |
| `AUTH_REQUIRED` | 当前身份不能认证；解释重新登录，不输出原始失败响应 |
| `INSTALLATION_REVOKED` | 当前 sender 对应设备已撤销；停止受保护调用，须重新明确批准 |
| `TOKEN_EXPIRED` | 有效 Installation 重新申请短期 JWT；不据此自动重放业务调用 |
| `PERMISSION_DENIED` | 当前应用/工具不在有效范围；引导管理员管理授权，不能重登扩权 |
| `RESOURCE_NOT_FOUND` | 资源不可用；不通过跨工作区查询暴露其他资源 |
| `GATEWAY_UNAVAILABLE` | 有限退避、超时与诊断；不自动重放执行结果未知的命令 |

只有在持有证明和身份关联已经核实后，才向该 sender 展示具体撤销状态；公开 ID 探测不泄露他人的设备状态。状态工具返回状态元数据，不返回私钥引用的文件内容、JWT 或 device_code。

## 6. 数据库增量及回滚

目前有 `agents`、`client_keys`、`agent_sessions`、`capabilities`、`agent_connections` 及 nonce/proof/audit 表。**没有**设备 Enrollment、用户成员、Access Profile 或正式 Installation 表；插件表 `plugin_installations` 与 Agent 设备不是同一概念。

拟新增 SQLite `0024_device_enrollments.sql`、PostgreSQL `0014_device_enrollments.sql`（实施前复核最新迁移序号）：

| 表/字段 | P0 内容 | 权威来源 |
| --- | --- | --- |
| `agent_device_enrollments` | id、workspace_id、registration_id、jkt、已验证 public_jwk、展示名称、状态/version、device_code_hash、user_code_digest、created/expires/poll time、批准人、application_ids、批准期限、consumed_at、installation_id | 配对状态和已批准范围；尚未消费不能访问资源 |
| `agent_installations` | id、workspace_id、批准 issuer/subject、jkt、public_jwk、名称、status、created/last_seen/revoked_at、可选 expires_at | 设备身份与撤销状态的权威来源，无 backing connection_id 或旧设备映射 |
| Installation 资源授权 | installation_id、workspace_id、显式 application_ids 或关联 Capability、授权上限与期限 | 复用现有 Capability/应用策略约束；绑定到新设备，不继承旧 Connection 授权 |
| 注册限流记录 | 有界 DB-backed bucket 或等效共享限流存储、窗口/清理索引 | 多网关实例一致限流；仅进程内 Map 不足以保护公开配对入口 |
| `agent_runtime_sessions` | id、installation_id、client_type、started_at、last_seen_at、ended_at | 一次 MCP 进程运行；JWT grant 关联它，续期不创建新的设备或新的运行会话 |

新 sender 公钥只能来自经过 identity 验证、与 proof jkt 一致的规范化数据，不能把原 HTTP JSON 原样保存为已验证绑定。

不做旧 Active/Pending 设备映射、公钥补齐、身份文件转换或授权继承。开发环境接入状态可以失效后重新登录。迁移只处理废弃接入模型及其关联 key/session/grant，顺序按实际外键验证；不能清空整个数据库。保留工作区、应用、上游凭证及 master key，审计不作为兼容负担也不需要为了移除接入协议而删除。

不维护面向旧用户的在线回滚或双轨协议。开发恢复采用源码快照与数据库备份成对恢复；或者在保全资源/凭证后重建设备认证状态并重新配对。迁移仍要在隔离数据库验证，并记录 SQLx migration 版本与恢复步骤；不能只换回旧二进制、忽略它无法识别的新 schema。没有用户不意味着可以删除真实上游凭证。

原始轮询凭据和 JWT 不落数据库；过期 Enrollment 的短期材料可清理，批准/拒绝/消费/撤销安全事件按审计保留策略留存。

## 7. 客户端与 Web 文件清单

这些是建议改动，不是新文件已经存在。

| 类型 | 新增或修改文件 | 责任 |
| --- | --- | --- |
| 改 | `tools/agent-dpop-client/agent.mjs` | connect/login/status/devices/logout 命令分派；无参数 connect；只支持公开新配置 |
| 新 | `tools/agent-dpop-client/auth-manager.mjs` | 提供身份状态、开始/查询配对、有效 session context；不实现 MCP JSON-RPC |
| 新 | `tools/agent-dpop-client/local-identity.mjs` | 提取 protected read、atomic write、注册互斥；平台路径与存储适配；按 Gateway/Workspace 隔离 |
| 新 | `tools/agent-dpop-client/device-enrollment.mjs` | 新注册、poll/slow_down/expiry/recovery，公共码和私有凭据分别处理 |
| 删 | `tools/agent-dpop-client/enrollment.mjs` | 安全存储/锁 helper 提取后删除旧 vwe 注册实现 |
| 改 | `tools/agent-dpop-client/client.mjs` | 原签名/请求/短期 session 继续复用；安全的结构化状态错误；bootstrap 请求支持 |
| 改 | `tools/agent-dpop-client/stdio.mjs` | 未登录初始化与 status/login 工具；每进程 JWT、nonce、MCP session 与稳定 run 关联 |
| 改 | `tools/agent-dpop-client/package.json`、`README.md` | 单 bin、支持命令、files allowlist、实际 Node/platform 支持范围；固定 prerelease |
| 新 | `crates/veilway-domain/src/device_enrollment.rs`、`installation.rs`、`agent_runtime_session.rs` | 注册、设备与运行会话独立合同，安全 DTO 不携带上游凭证 |
| 改 | `crates/veilway-domain/src/lib.rs` | 导出新增领域合同 |
| 新 | `crates/veilway-persistence/src/device_enrollments.rs`、`installations.rs`、`agent_runtime_sessions.rs` | 注册、设备、运行会话各自持久化；消费/撤销事务覆盖授权与审计 |
| 替换 | `crates/veilway-persistence/src/agent_connections.rs` | 应用策略/验权移入独立应用仓库；事务安全机制复用到 Installation 仓库后移除 Connection 生命周期 |
| 改 | `crates/veilway-persistence/src/agent_identity.rs` | 新 Installation 存续/批准资格复检，保留 nonce/replay/time/lock 约束 |
| 改 | `crates/veilway-persistence/src/lib.rs` + 两套 migrations | 导出仓库模块；增量建表及迁移策略 |
| 新 | `crates/veilway-transport/src/device_enrollments.rs` | public start/poll 与受保护批准/拒绝/设备管理路由，安全错误映射 |
| 替换 | `crates/veilway-transport/src/lib.rs`、`agent_connections.rs` | 移除 Connection/Redeem/重签路由；应用策略 API 与新公开配置导出拆分到独立模块 |
| 改 | `crates/veilway-domain/src/agent_identity.rs`、`principal.rs`、`audit.rs` | JWT subject、授权 Principal、Installation/运行会话审计关联；复用原验证语义 |
| 改 | `crates/veilway-identity/src/agent/mod.rs` | 提供规范化已验证注册公钥结果，复用当前 ES256/RS256 验证器 |
| 改 | `crates/veilway-transport/src/agent_auth.rs`、`state.rs` | 接入批准人资格校验和新安全状态，不取消原 session authorization |
| 改 | `crates/veilway-server/src/config/agent_identity.rs`、`config.rs`、`main.rs:292` | 功能开关、公开入口策略和 AppState 模块装配 |
| 新 | `web/src/features/applications/ConnectAgentPage.vue` | 选择宿主、复制无秘密配置、CLI 备用登录说明 |
| 新 | `web/src/features/devices/DeviceApprovalPage.vue` | 输入/核对公开码、登录回跳、显示工作区和申请、显式资源选择、批准/拒绝 |
| 新 | `web/src/features/devices/DevicesPage.vue` | 正式 Installation 列表、批准人、授权范围、撤销；与 Pending 分开 |
| 替换 | `web/src/features/applications/AgentsPage.vue`、`AgentConnectionsPanel.vue` | 删除旧安装码/重签流程，改为公开配置与设备管理；应用深链衔接设备授权 |
| 改 | `web/src/features/applications/ApplicationsPage.vue` | 应用授权入口衔接设备选择/设备配对，无隐式自动授权 |
| 改 | `web/src/app/router.ts`、`web/src/App.vue`、`web/src/lib/api.ts`、`web/src/locales/zh-CN.json` | 页面、导航、API 类型、状态与错误提示 |
| 改 | `Makefile`、`.github/workflows/check.yml` | Node + Windows/macOS/Linux matrix、pack/bin 校验、新注册与安全回归测试 |

P0 CLI 最少 connect/login/status；devices/logout/login --force 随相同身份生命周期切片实现，不将它们显示为已存在。logout 清除本机可用身份但不冒充服务端撤销，应提示设备仍在网关登记；如需 revoke 由已授权管理路径执行。login --force 生成新注册身份，不能偷偷替换服务端已撤销设备的 key。

Windows 使用标准配置路径与用户 ACL，验证重解析点/替换风险，不能把 Unix `chmod 0600` 视作 Windows 权限证明。已有 loopback listener 锁可先复用，但需测 Windows exclusive 行为、端口冲突和崩溃释放；不宣称它是成熟的系统 keychain。系统安全存储可做后端扩展，文件后端明确本机同用户进程能读取或调用身份的边界。

P0 只共享持久身份，私钥初始化/注册互斥，JWT/nonce 每个 MCP 进程独立；刷新提前量增加随机抖动、有界退避与服务器容量控制。量化并发启动/续期后再决定是否需要调度锁，不能自动关闭或抢占另一进程的活跃授权会话。已有业务调用仍不自动重试。

## 8. P0 实施顺序与依赖

| 顺序 | 实施切片 | 依赖 | 完成证据 |
| --- | --- | --- | --- |
| 0 | 固定安全机制和真实 SSH 行为基线；明确废弃接口和数据范围 | 本文代码审查及开发模式决定 | JWT/DPoP、隔离、即时撤销、资源验权测试保留语义；无旧协议兼容门槛 |
| 1 | 定义 Enrollment/Installation/运行会话合同与 schema；提取 LocalIdentityStore/AuthManager | 0 | 设备、授权与短期 token 各自有唯一权威来源；无 Connection 映射层 |
| 2 | 新领域状态 + SQLite/PostgreSQL Enrollment 仓库 + public start/poll，验证 possession 与限流 | 0 | 无批准永远没有受保护权限；伪造 key/code/ID、重放与跨 workspace 均失败 |
| 3 | 管理员批准/拒绝 + 原子创建设备/授权 + 运行会话/token API + 撤销 | 2 | approve/consume/revoke/recovery 竞争均无双授权；撤销后旧 JWT 立即拒绝 |
| 4 | 浏览器配对页，显式资源选择，CLI connect/login/status 与有限轮询 | 1、3 | 全新本地身份从固定配置登录，再经真实 Gateway 执行获准 SSH；未登录 initialize 合法 |
| 5 | 公开配置导出、设备管理；删除旧 Redeem/Connection/安装码/旧包入口与旧格式处理 | 4 | 配置无 vwe/vwk/JWT/私钥；第二个身份目录同配置获得独立 Installation；无双轨协议 |
| 6 | 多进程/恢复/平台 matrix、npm pack 与实际 bin/npx 安装验证 | 5 | 两进程首次注册一致；一进程崩溃不影响另一个；三平台日志无秘密 |
| 7 | 已验证 prerelease 发布和正式配置版本锁定 | 6 + npm namespace 发布资格 | 从公开 Registry 的全新缓存用 npx 启动成功 |

新主流程启用前先验证完整切片，不把只有静态复制按钮的页面当作接入完成。浏览器页面可以和后端合同同步开发，但不得先生成尚无服务端支持的注册配置。

P0 默认授权沿用此前用户确认的“直到主动撤销”，可选有限期限；不迁移或继承开发期旧接入授权。短期 Access Token 仍约五分钟，长期授权存续与 JWT 续期不是同一件事。完整 Access Profile、成员角色、企业 SSO、Workload Identity 和 Daemon 属于后续能力。

## 9. 安全风险和验收

| 风险 | 必需验证 |
| --- | --- |
| 公开配置变成权限入口 | 只凭 URL/Workspace/另一 Installation ID，不能取得 JWT 或受保护工具结果 |
| 设备配对诱导 | 页面明确“仅批准你本人刚发起的请求”，核对码/短指纹与工作区；名称不作可信身份；批准使用 authenticated POST + CSRF |
| 短码暴力枚举 / 服务端资源消耗 | unknown/expired 响应安全；公开 start、lookup、poll 的共享限流和容量；DB TTL 清理；客户端 obey interval/slow_down |
| 注册 key 偷换 | public JWK 与 proof jkt 一致；批准后 jkt 不可改；轮询有高熵 credential + fresh proof + nonce/replay 校验 |
| 双消费 / 竞争批准 / 被撤销后恢复 | SQLite/PostgreSQL 并发请求；同一注册事务只创建设备一次；失败不分配 Capability，不重置配额；实时撤销而非等 JWT TTL |
| 批准资格或资源变更 | approve 到 consume 之间、JWT 签发前和工具调用前重检；移除应用或批准人资格立即约束后续请求 |
| 审计错归人 / 设备 / 会话 | 批准 issuer+subject -> Installation -> runtime_session_id -> JWT jti -> connector/application；客户端名称不当作认证身份 |
| stdio 死锁 / 非协议输出 | 未登录不阻塞 initialize；登录提示走 stderr 或 tool result；仅合法 JSON-RPC stdout；pending poll 可取消、超时明确 |
| 多进程损坏本机状态 | 两进程冷启动同目录；在落盘/请求/消费/响应/保存各阶段 kill；复用同一 sender 和事务，无 timeout 抢锁 |
| JWT 并发干扰 | 共用身份但隔离 session/nonce；交错调用、续期与进程重启；不读写旧共享 session_file |
| 本地 key 丢失 / revoked 自动重登 | 状态可操作；私钥丢失需新批准；revoked 不后台自动获得新授权；不会使用另一个设备的 key |
| 上游凭证或 token 泄露 | MCP 配置/工具结果/stdout/stderr/HTTP errors/审计/npm tarball 中查 fixture secrets；真实材料不打印 |
| 废弃接口残留 / 数据误清理 | 旧 Redeem、安装码导出、旧格式输入不能继续授权；schema 改动不删除工作区、应用、上游凭证或 master key |
| 跨平台未经验证 | Windows/macOS/Linux 独立进程、目录权限/ACL、锁、stdio、npx/bin、退出和 TLS 验证；不以 macOS 一次成功代替三平台 |

不要将资源权限问题表述为 DPoP 已经解决。DPoP 防 sender 不匹配与重放，不限制拥有本机签名能力的 Agent 能调用哪些操作。继续执行现有 resource/tool 权限、审批、额度、输出控制和远端 SSH 账号权限边界。

## 10. 初审核实结果与尚未实现的部分

以下为 2026-10-13 的初审结果。2026-10-14 仅修订实施方案，没有重新执行这些测试或检查服务运行状态；旧接入测试作为代码审查证据，后续替换为新模型测试，不作为兼容验收要求。

- `make agent-client-check`：**10 项通过**，包括签名、verified TLS/nonce、stdio、自动续期、双进程共享身份与会话隔离。测试有受控 HTTP fixture，不能称为新浏览器设备注册验收。
- `cargo test -p veilway-persistence --locked --test agent_connection_contract`：**3 项通过**，覆盖旧注册 sender 绑定/恢复/撤销、Pending 重签及 Redis/MySQL 应用授权生命周期；本次使用 SQLite。
- `cargo test -p veilway-identity --locked --test agent_crypto`：**5 项通过**，覆盖独立 JOSE/proof 向量、拒绝恶意参数、公钥规范化、URI 与签名 key rotation。
- `npm pack --dry-run --json --ignore-scripts`：0.2.0 包 **6 个文件**，README、agent/client/enrollment/stdio 模块和 package.json；该列表未包含服务器 key、.env 或本地身份文件。没有执行 publish。
- 2026-10-13 查询公开 `https://registry.npmjs.org` 的 `@veilway/agent` 元数据：**E404**。这证明本次查询不可获取该包，不证明命名空间归属或当前账户没有发布资格；未检查或输出 npm 凭据。
- CI 当前执行器是 Ubuntu，Node job 使用 24；没有 Windows/macOS matrix。README 明确现有参考客户端覆盖 macOS/Linux，不能将目标 Windows 支持写成已通过。
- 当前源码中的凭证管理、SSH 自动指纹检测/草稿/复核恢复、可选长期授权已有此前实现切片；它们继续作为资源层基础。**运行中的 8088 服务尚未用这批源码重启**，现有 5177 `/prototype/ssh-console` 仍为模拟原型。本文没有替换服务器、修改用户应用或授权设备。
- 新 CLI login/status/devices/logout、公开固定配置、client-initiated Enrollment、浏览器批准页、独立 Installation/运行会话、跨平台验收与公开 npm 发布：**尚未实现**。

验证日志：`/tmp/veilway-v2-agent-baseline.log`、`/tmp/veilway-v2-persistence-baseline.log`、`/tmp/veilway-v2-crypto-baseline.log`、`/tmp/veilway-v2-npm-pack.json`。临时日志不是长期审计；后续 P0 验收需把安全的结果摘要写入仓库。
