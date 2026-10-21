# Veilway Agent 接入架构优化方案 V2.0

## 一、项目背景

Veilway 是一个面向 AI Coding Agent 的零上游凭据访问网关（Secretless Access Gateway）。

核心理念：

**Agents get access. Secrets stay behind.**

支持的 Coding Agent 包括：

- Claude Code
- OpenAI Codex
- Cursor
- Windsurf
- 其他支持 MCP 协议的客户端

Veilway 允许 AI Agent 在不直接获取 SSH 私钥、数据库密码、SaaS API Key 等上游长期凭据的情况下，通过 MCP 工具访问受控资源。

现有技术机制：

1. Veilway Gateway 负责资源访问、凭据存储、权限校验和审计。
2. `@veilway/agent` 是基于 Node.js 的 MCP stdio 适配器。
3. 客户端首次运行生成 P-256 非对称密钥对。
4. 服务端绑定客户端公钥。
5. 日常使用短期 RS256 JWT 及 ES256 DPoP 请求签名。
6. 网关验证身份和权限后执行 SSH、MySQL、Redis 等操作。

**本次优化保留现有 Gateway、MCP 工具能力、JWT 和 DPoP 安全架构，重点重构客户端接入及设备身份生命周期。**

---

## 二、当前存在的问题

### 2.1 MCP 配置包含一次性安装码

目前的流程：

1. 用户登录 Web 控制台。
2. 手动创建 Agent Connection。
3. 选择可以访问的应用。
4. 生成有效期为 10 分钟的一次性安装码。
5. 复制包含安装码的 MCP 配置。
6. Agent 首次启动后兑换安装码并绑定设备公钥。
7. 安装码消耗后不能再次使用。

导致的问题：

- 同一配置不能直接复用于多台电脑。
- 配置同步到其他机器后无法完成注册。
- 本地密钥丢失后需要重新创建 Agent。
- 用户必须提前进入控制台创建连接对象。
- 控制台会产生大量失效的 Pending Agent。
- 配置具有短期有效期，不适合 dotfiles 等长期配置管理方式。

### 2.2 用户体验不符合开发者习惯

开发者希望：

- 复制一份固定的 MCP 配置即可使用。
- Windows、macOS、Linux 都能接入。
- 换电脑后使用相同配置即可重新授权。
- 日常打开 Claude Code 时自动连接。
- 多个 Agent 窗口不需要重复登录。
- 不需要预先创建一个名叫 My Agent 的对象。

### 2.3 客户端职责耦合

目前 `@veilway/agent` 同时负责：

- MCP stdio 通信。
- 首次设备注册。
- 本地私钥管理。
- JWT 获取与刷新。
- DPoP 签名。
- 网关请求代理。

这些能力本身合理，但需要拆分成独立模块，避免 MCP 配置与设备认证生命周期强耦合。

---

## 三、优化目标

新架构必须满足以下要求。

### 3.1 用户体验

1. MCP 配置永久可复用，不包含安装码或长期敏感凭据。
2. 不同电脑可以共享完全相同的逻辑配置。
3. 首次使用时由客户端主动发起设备注册。
4. 用户通过浏览器完成身份认证和设备授权。
5. 后续启动自动复用本地设备身份。
6. 多个 Coding Agent 窗口可以共享设备认证状态。
7. 支持重新登录、设备撤销和丢失设备恢复。
8. 保留 npx 免全局安装的能力。

### 3.2 安全要求

1. 上游 SSH 私钥、数据库密码等长期凭据不得进入 Agent 上下文。
2. 每个 Installation 拥有独立的设备密钥对。
3. 保留逐请求 DPoP 签名。
4. 保留短期 Access Token。
5. 服务端支持单个 Installation 独立撤销。
6. 操作审计必须关联用户、Installation、Agent Session 和资源。
7. 新注册设备不得未经授权直接获得资源访问权限。
8. Workspace ID 不是访问凭据。
9. 不允许通过复制 MCP 配置自动继承另一台机器的设备身份。
10. 权限检查必须在服务端执行。

设备身份代表一个独立安装实例，而不能仅凭主机名声称具备不可伪造的物理机器身份。

### 3.3 工程原则

**优先渐进式升级，而不是重写。**

保留：

- 现有 MCP Tool 契约。
- 现有 Gateway 核心能力。
- P-256 公私钥机制。
- RS256 JWT。
- ES256 DPoP。
- 已经能够正常使用的旧 Agent Connection。

优先改造：

- 客户端身份模块。
- 注册与绑定 API。
- Web 授权页面。
- MCP 配置生成逻辑。
- 设备与会话数据模型。
- 认证失败与恢复流程。

---

## 四、最终推荐架构

采用：

**CLI 身份管理 + 浏览器设备配对 + MCP stdio Adapter + Gateway 统一授权**

整体架构：

```text
Claude Code / Codex / Cursor
             |
             | MCP stdio
             v
       @veilway/agent
             |
       +-----+------+
       |            |
   MCP Adapter   Auth Manager
       |            |
       |       Device Identity
       |       Key Manager
       |       Token Manager
       |       DPoP Signer
       |            |
       +-----+------+
             |
       HTTPS + DPoP
             |
             v
       Veilway Gateway
             |
       Authentication
       Authorization
       Audit
       Tool Execution
             |
       +-----+------+
       |     |      |
      SSH   MySQL  Redis
```

其中 Auth Manager 与 MCP Adapter 为逻辑模块，不要求初期采用两个常驻进程。

暂时不引入本地 Daemon。

只有当实际性能测试证实需要集中连接管理、签名服务隔离或高并发会话复用时，才考虑 Daemon。

---

## 五、MCP 配置优化

### 5.1 删除一次性安装码

新配置：

```json
{
  "mcpServers": {
    "veilway": {
      "command": "npx",
      "args": [
        "-y",
        "@veilway/agent",
        "connect"
      ],
      "env": {
        "VEILWAY_URL": "https://gateway.example.com",
        "VEILWAY_WORKSPACE": "acme"
      }
    }
  }
}
```

要求：

- `VEILWAY_URL` 为公开网关地址。
- `VEILWAY_WORKSPACE` 为公开工作区标识。
- 不包含 Workspace Token。
- 不包含一次性安装码。
- 不包含 JWT。
- 不包含客户端私钥。

用户可以将配置同步到其他机器。

注意：Windows 上部分 MCP Host 可能需要通过 `cmd /c npx` 或 `npx.cmd` 调用，具体应按客户端的进程启动机制适配。不能假设所有平台的底层可执行文件解析完全一致。

### 5.2 多设备行为

假设用户有两台电脑。

电脑 A：

1. 首次启动。
2. 本地没有设备身份。
3. 生成独立 P-256 密钥。
4. 浏览器完成授权。
5. 获得 Installation A。
6. 后续自动连接。

电脑 B：

1. 使用完全相同的 MCP 配置。
2. 本地没有设备身份。
3. 生成另一组密钥。
4. 浏览器完成授权。
5. 获得 Installation B。
6. 后续自动连接。

两台电脑共享 Workspace 配置，但不共享私钥。

管理员可以单独撤销 Installation A，不影响 Installation B。

---

## 六、首次设备注册流程

### 6.1 注册逻辑

客户端启动时执行：

```text
检查本地身份
      |
      +-- 已存在有效身份
      |       |
      |       v
      |   获取短期 JWT
      |       |
      |       v
      |   启动 MCP 服务
      |
      +-- 不存在有效身份
              |
              v
         生成 P-256 密钥
              |
              v
         创建 Enrollment Request
              |
              v
         获取设备配对 URL
              |
              v
         用户浏览器授权
              |
              v
         网关绑定客户端公钥
              |
              v
         创建 Installation
              |
              v
         激活并保存本地身份
```

### 6.2 浏览器设备授权

建议采用标准化的 OAuth Device Authorization Grant 思路；桌面浏览器可用时，也可采用 Authorization Code + PKCE。

例如用户运行：

```bash
npx -y @veilway/agent login
```

CLI 显示：

```text
Veilway Device Login

Workspace: acme

Open:
https://gateway.example.com/device

Enter code:
ABCD-1234

Waiting for approval...
```

用户打开浏览器：

```text
Veilway 设备接入请求

设备名称：MacBook Pro
工作区：acme
客户端：Veilway CLI

申请访问：
- Development SSH
- Staging MySQL

[允许] [拒绝]
```

重要要求：

- 用户必须先完成浏览器身份认证。
- 必须验证用户对目标工作区的授权资格。
- 权限由用户或管理员明确选择。
- 禁止默认授予整个工作区的全部资源。
- 配对码必须具备有效期、限流和防暴力枚举能力。
- 授权页面必须防止恶意设备配对诱导。
- 服务端必须验证客户端确实持有提交的公钥对应私钥。
- 配对批准与最终绑定必须保证原子性或等效的一致性控制。

### 6.3 MCP Host 内的首次登录

需要特别处理 MCP stdio 的限制。

`stdout` 只能输出 MCP 协议消息，不能直接打印登录提示。

要求：

1. 未登录状态下，适配器仍应尽可能完成合法的 MCP 初始化。
2. 可以暴露 `veilway.status`、`veilway.login` 等引导工具。
3. 登录工具返回可供用户打开的授权 URL。
4. 对于支持工具列表变更通知的 Host，授权完成后刷新工具能力。
5. 如果 Host 无法正确展示登录 URL，必须提示用户使用终端登录。
6. 不能因为等待用户浏览器授权而无限阻塞 MCP 初始化。

显式 `login` 命令始终是可靠的接入备用路径。

---

## 七、本地 CLI 设计

建议继续发布一个 npm 包：

`@veilway/agent`

内部增加 CLI 能力。

### 7.1 命令设计

```bash
# MCP 接入
npx -y @veilway/agent connect

# 首次登录
npx -y @veilway/agent login

# 查看本地状态
npx -y @veilway/agent status

# 查看已登记设备
npx -y @veilway/agent devices

# 本地退出登录
npx -y @veilway/agent logout

# 重新完成设备注册
npx -y @veilway/agent login --force
```

这些命令是目标设计，需要实现，而不是假设当前已经存在。

建议无参数运行 `npx -y @veilway/agent` 时默认进入 `connect` 模式，兼容原有用户习惯。

### 7.2 本地身份持久化

客户端至少管理：

```text
Veilway Local State

Workspace ID
Gateway URL
Installation ID
Device Public Key
Device Private Key Reference
Token Cache
Registration State
```

其中：

- Private Key 不允许写入 MCP 配置。
- 不允许上传至 Gateway。
- 不允许写入普通应用日志。
- 尽可能使用系统安全存储。
- 普通文件存储应限制权限，且明确其安全边界。
- 密钥丢失应通过重新授权完成注册，不能直接重发既有身份密钥。

跨平台路径推荐通过 Node.js `os.homedir()` 和平台标准配置目录获取，不应硬编码 Unix 风格路径。

本地身份唯一性建议至少包含 Gateway 与 Workspace 的组合，防止不同网关环境的缓存和设备身份混淆。

### 7.3 登录状态恢复

正常情况下：

- 设备身份持久存在。
- JWT 可以过期。
- JWT 过期时自动重新获取短期令牌。
- 获取令牌时通过本地私钥证明设备身份。
- 不需要用户每次重新登录。

如果设备已被服务端撤销，则不得自动恢复授权，必须重新完成设备注册流程。

---

## 八、Gateway API 改造建议

以下接口为建议契约，实际命名可按现有 Gateway 框架调整。

### 8.1 创建设备注册申请

`POST /v1/enrollments`

参数：

```json
{
  "workspace": "acme",
  "client_name": "claude-code",
  "device_name": "macbook-pro",
  "public_key_jwk": {},
  "proof": "<signed-registration-challenge>"
}
```

客户端名称和设备名称仅是展示信息，不能作为可信身份依据。

返回：

```json
{
  "enrollment_id": "enr_123",
  "verification_uri": "https://gateway.example.com/device",
  "user_code": "ABCD-1234",
  "expires_in": 600,
  "poll_interval": 5
}
```

需要有与注册请求绑定的高熵轮询凭据，避免任何获知 `enrollment_id` 的人都能获取注册结果。不要仅以公开注册 ID 兑换身份。

### 8.2 查询注册状态

`POST /v1/enrollments/token`

行为参考 OAuth Device Flow。

状态包括：

```text
pending
approved
rejected
expired
consumed
```

注册成功后返回与已验证设备公钥绑定的 Installation 身份或初始令牌。

轮询应使用服务端指定的间隔，并处理限流和过期状态。

### 8.3 设备令牌签发

`POST /v1/auth/token`

要求：

1. 使用已登记设备身份。
2. 通过 DPoP 证明对应私钥的持有权。
3. 验证设备未被撤销。
4. 验证对应 Workspace 和用户授权仍然有效。
5. 签发短期、限定受众和权限范围的 JWT。

建议 JWT 包含或能够关联：

```json
{
  "sub": "inst_456",
  "workspace_id": "ws_123",
  "principal_id": "user_789",
  "aud": "veilway-gateway",
  "cnf": {
    "jkt": "<public-key-thumbprint>"
  }
}
```

实际还应有 `iss`、`iat`、`exp`、`jti` 等标准字段。

建议初始 Access Token TTL 为约 5 分钟，后续根据系统负载与风险评估调整。

不建议签发长期有效、可离线无限使用的访问 JWT。

### 8.4 设备管理

建议补充：

```text
GET    /v1/installations
GET    /v1/installations/:id
PATCH  /v1/installations/:id
POST   /v1/installations/:id/revoke
```

所有管理接口均需验证调用者是否拥有相应工作区管理权限，不能仅凭 Installation ID 操作。

---

## 九、数据模型调整

当前 Agent Connection 同时承载了配置、注册、身份和授权等多个概念。

建议拆分为：

### Workspace

负责组织资源和成员。

### Access Profile

定义允许访问的资源及工具能力，例如：

```text
Development Read Only
Staging Debug
Production Limited
```

### Enrollment

表示一次尚未完成的设备注册申请。

字段示例：

```text
id
workspace_id
public_key_thumbprint
device_display_name
requested_profile_ids
status
expires_at
approved_by
created_at
consumed_at
```

### Installation

表示某个已成功登记的客户端安装实例。

字段示例：

```text
id
workspace_id
principal_id
public_key
key_thumbprint
device_display_name
status
created_at
last_seen_at
revoked_at
```

### Agent Session

表示某个 Agent 的运行会话。

字段示例：

```text
id
installation_id
client_type
started_at
last_seen_at
ended_at
```

这些对象关系：

```text
Workspace
   |
   +-- Access Profiles
   |
   +-- Installations
   |       |
   |       +-- Agent Sessions
   |
   +-- Enrollment Requests
```

新注册的设备最终成为 Installation。

Pending Enrollment 不应该直接作为正式 Agent 设备显示。

过期注册请求可按保留策略清理，同时保留必要的安全审计记录。

---

## 十、多窗口与并发处理

同一台电脑可能同时运行：

- 多个 Claude Code 会话。
- Codex。
- Cursor。
- 多个 MCP stdio 子进程。

要求这些进程可以复用本地设备身份，但不能相互破坏本地状态。

### 10.1 MVP 处理方式

不引入 Daemon，先实现：

1. 共享持久设备身份。
2. 原子写入本地状态。
3. 跨进程锁，避免同时初始化或损坏密钥文件。
4. JWT 缓存管理。
5. JWT 过期前的安全刷新。
6. 认证失败后的有限重试。
7. 同时刷新时避免重复请求风暴。

如果多个进程生成不同的 Session ID，Gateway 应能分别审计这些运行会话。

### 10.2 后续可选 Daemon

仅当出现以下情况时考虑：

- 多窗口冷启动明显缓慢。
- Token 刷新与连接管理成本较高。
- 大量 MCP 会话需要统一维护连接。
- 需要更强的本地签名隔离。
- 需要长期订阅服务端的动态策略更新。

Daemon 不是此次 MVP 优化的前置条件。

---

## 十一、DPoP 与安全设计

保留当前 ES256 DPoP 方案，但要验证实现符合 RFC 9449 的要求。

至少包括：

- 签名算法校验。
- 设备公钥绑定。
- JWT `cnf.jkt` 校验。
- HTTP Method `htm` 校验。
- HTTP URI `htu` 校验。
- 签发时间 `iat` 校验。
- 唯一请求标识 `jti` 防重放。
- 访问令牌哈希 `ath` 校验（适用时）。
- DPoP nonce 处理（服务端启用时）。
- JWT 发行者、受众及有效期校验。

### 11.1 设备撤销

管理员撤销 Installation 后：

- 新的 Token 申请必须失败。
- 后续 Gateway 请求必须被拒绝。
- 不能仅依赖 Access Token 的过期时间完成撤销。
- 必须具备服务端撤销状态检查机制。

### 11.2 服务端资源授权

上游长期凭据不暴露给 Agent，并不意味着 Agent 可以执行任意操作。

必须继续实施：

- 资源级 RBAC / ABAC。
- 工具级权限控制。
- 高风险操作审批。
- SSH 命令权限控制或隔离。
- 数据库最小权限和查询约束。
- 输出脱敏及必要的审计。

### 11.3 本地密钥保护

应该认识到：

拥有本机用户权限的恶意进程，可能读取普通文件中的密钥，或者调用本地签名服务。

因此不要把 DPoP 描述成能够完全防止本地 Agent 滥用身份。

优先考虑系统安全存储、最小权限和网关实时授权。

---

## 十二、npm 发布与跨平台分发

### 12.1 默认分发方式

使用 npm 公共 Registry 发布：

`@veilway/agent`

用户通过以下命令运行：

```bash
npx -y @veilway/agent
```

需要拥有 `@veilway` npm 命名空间的发布权限。

首次公开发布 scoped package：

```bash
npm publish --access public
```

发布前检查：

```bash
npm pack --dry-run
```

注意：

- GitHub 仓库可以保持私有。
- npm 公共包中的文件可被下载查看。
- 不能在 npm 包中包含服务端密钥。
- 必须避免把本地 `.env` 或敏感状态打入发布包。

### 12.2 Node.js 版本

选择处于维护期的 Node.js LTS 版本作为正式支持范围。

通过 `package.json` 的 `engines` 字段声明支持版本，实际最低版本以依赖兼容性和 CI 测试结果为准。

### 12.3 可执行入口

推荐设置单一、明确的 npm bin 入口：

```json
{
  "name": "@veilway/agent",
  "version": "2.0.0",
  "type": "module",
  "bin": {
    "veilway": "./bin/cli.mjs"
  },
  "files": [
    "bin",
    "src"
  ]
}
```

CLI 负责解析 `login`、`connect`、`status` 等子命令。

需要验证 `npx -y @veilway/agent` 可以正确选择可执行入口。

### 12.4 跨平台要求

支持：

- Windows
- macOS Intel
- macOS Apple Silicon
- Linux

重点检查：

1. 文件系统路径。
2. 密钥存储。
3. 进程启动与命令解析。
4. 标准输入输出。
5. 终端与非交互式 Host 的区别。
6. 网络代理配置。
7. 证书和 HTTPS 校验。
8. `SIGTERM` 等退出行为的平台差异。

对于纯 JavaScript / Node.js 客户端，通常可以使用同一 npm 包支持多个平台。

如未来使用 native modules，必须另外考虑各平台构建和发布。

### 12.5 发布策略

建议：

- 先发布 prerelease 验证。
- CI 自动构建与测试。
- 正式版本遵循 SemVer。
- 避免默认接入依赖未经验证的最新版本。
- 生产配置可固定经过验证的包版本。
- 支持回滚与旧客户端兼容。

npx 初次运行需要网络获取包，不能承诺离线环境一定可用。

---

## 十三、Web 控制台 UX 调整

当前入口：

```text
创建 Agent Connection
    ↓
选择资源
    ↓
生成一次性安装码
    ↓
复制配置
    ↓
启动 Agent
```

新入口：

```text
连接 Coding Agent
    ↓
选择 Claude Code / Codex / Cursor
    ↓
复制固定 MCP 配置
    ↓
首次启动 Agent
    ↓
浏览器完成授权
    ↓
自动产生 Installation
```

### 13.1 新增页面

**连接 Coding Agent**

展示：

- 支持的 Coding Agent 类型。
- MCP 配置。
- 复制按钮。
- 登录与授权说明。
- 连接状态。
- 常见接入故障说明。

**设备管理**

展示：

- Installation ID。
- 设备名称。
- 所属用户。
- Agent 类型及会话。
- 创建时间。
- 最后活跃时间。
- 当前状态。
- 授权资源。
- 撤销入口。

### 13.2 资源授权

浏览器首次授权时：

1. 识别用户有权使用的 Workspace。
2. 展示可选择的应用和 Access Profile。
3. 不允许越过资源所有者的授权边界。
4. 企业工作区可要求管理员审批。
5. 后续资源变化不要求重新生成 MCP 配置。

### 13.3 状态与错误信息

需要明确定义：

```text
NOT_ENROLLED
ENROLLMENT_PENDING
ENROLLMENT_EXPIRED
ENROLLMENT_REJECTED
AUTH_REQUIRED
INSTALLATION_REVOKED
TOKEN_EXPIRED
PERMISSION_DENIED
RESOURCE_NOT_FOUND
GATEWAY_UNAVAILABLE
```

不要将所有认证失败都返回 `VALIDATION_FAILED`。

例如：

```text
Device authorization expired.

Run:
npx -y @veilway/agent login
```

错误信息必须可读、可操作，不包含私钥、Token 或其他敏感数据。

---

## 十四、CI/CD 与无人值守环境

开发者电脑和自动化工作负载采用不同的注册策略。

### 开发者电脑

默认：

**浏览器授权 + 独立设备身份**

### CI/CD

优先：

- GitHub Actions OIDC。
- 云平台 Workload Identity。
- Kubernetes Service Account 身份。
- 其他可信的工作负载身份机制。

没有可信联合身份能力时，才考虑短期、受限的自动注册 Token。

不允许把无限期、无限次数、拥有完整工作区访问权限的 Workspace Token 当成默认接入方式。

短期注册 Token 应限制：

- 有效期。
- 允许的工作区。
- 允许的 Access Profile。
- 最大注册次数。
- 可撤销状态。
- 可选的工作负载来源约束。

容器应明确区分临时运行实例和持久开发环境；不能默认假设容器每次启动都保留身份文件。

---

## 十五、旧版本迁移策略

必须保证现有用户可继续使用。

### 迁移要求

1. 现有 Active Agent Connection 不应立即失效。
2. 已绑定的密钥和 JWT 验证机制保持兼容。
3. 旧 `vwe_xxxx` Redeem API 暂时保留。
4. 新注册默认使用 Enrollment + Browser Authorization。
5. 已激活的旧设备可以转换或映射为 Installation。
6. 原 Access 权限必须完整保留。
7. 旧审计记录仍然能够查询。
8. 旧功能废弃应经过明确版本策略和通知。

不要强行要求所有现有用户立即重新登录。

如果要改变旧 Agent Connection 的数据结构，优先采用可回滚的数据库迁移方案。

---

## 十六、推荐实施顺序

### P0：必须优先完成

目标：解决最核心的接入体验问题。

任务：

1. 分析现有 `@veilway/agent` 和 Gateway 代码。
2. 将设备认证逻辑从 MCP stdio 逻辑中模块化。
3. 增加客户端发起的 Enrollment Request。
4. 实现浏览器设备配对与审批页面。
5. 完成设备公钥绑定。
6. 实现 `login`、`connect`、`status` 命令。
7. MCP 配置移除一次性安装码。
8. 实现本地身份复用与基本失败恢复。
9. 保留原有 DPoP 和 Tool 执行流程。
10. 增加 Windows、macOS、Linux 基础测试。
11. 发布可通过 npx 启动的 npm 包。
12. 保留旧接入机制的兼容能力。

P0 不需要：

- 常驻 Daemon。
- 完整企业 SSO。
- 复杂的自动授权策略引擎。
- 完整重构所有 MCP 工具。

### P1：增强可靠性与管理能力

任务：

1. 完整拆分 Enrollment / Installation / Session。
2. 增加设备管理页面。
3. 增加设备撤销。
4. 增加动态权限刷新。
5. 完善 JWT 并发刷新。
6. 增加跨进程锁。
7. 改进本地密钥保护。
8. 实现设备离线及失效状态管理。
9. 增加完整操作审计。
10. 增加安全测试与异常恢复测试。

### P2：企业级与高级能力

任务：

1. 企业 SSO。
2. 自动化 OIDC Workload Identity。
3. 更细粒度的授权审批。
4. 安全策略管理。
5. 可选本地 Daemon。
6. 远程 MCP HTTP 接入。
7. 更多平台和宿主 Agent 集成。
8. 企业级运维与审计增强。

---

## 十七、关键验收标准

至少完成以下端到端测试。

| 测试场景 | 预期行为 |
|---|---|
| 全新电脑安装 | 可以发起设备注册并完成授权 |
| 第二台电脑使用相同 MCP 配置 | 可建立独立身份 |
| MCP 配置不包含安装码 | 能正常连接 |
| 已登录设备再次启动 | 无需再次授权 |
| 多个 Claude Code 窗口 | 可以正常并发使用 |
| 同时使用 Claude Code 和 Codex | 身份不冲突，会话可追踪 |
| JWT 过期 | 自动获取新令牌 |
| Enrollment 过期 | 可重新发起注册 |
| 用户拒绝授权 | 无法访问受保护工具 |
| 安装设备被撤销 | 后续受保护请求失败 |
| 本地私钥丢失 | 必须重新安全注册 |
| 资源权限被移除 | 后续工具调用被拒绝 |
| Windows 使用 npx | 可运行与认证 |
| macOS 使用 npx | 可运行与认证 |
| Linux 使用 npx | 可运行与认证 |
| stdio 输出 | 只包含合法 MCP 协议消息 |
| 旧版已激活设备 | 保持兼容 |
| 新设备未完成授权 | 无法获得默认资源访问权 |
| 设备配对码遭暴力尝试 | 触发限制与过期处理 |
| 两个进程同时首次启动 | 不损坏本地身份状态 |

另外增加一个安全专项：

**验证 Agent 无法仅凭 Workspace ID、公开 MCP 配置或其他设备的 Installation ID 获得受保护资源权限。**

---

## 十八、开发 AI 的执行要求

请作为资深后端架构师、Node.js 工程师和安全工程师，对现有 Veilway 项目进行渐进式升级。

请遵守以下原则：

1. **先审查现有代码，不要直接重写项目。**
2. 找出 Agent Connection、Redeem、DPoP、JWT、MCP stdio、设备身份等模块的当前实现。
3. 先输出实际代码架构分析和需要修改的文件清单。
4. 确认哪些能力可以直接复用，哪些需要新增。
5. 优先完成 P0。
6. 尽量保持现有 API 和数据兼容。
7. 不要随意改变现有 MCP Tools 的名称和参数。
8. 不要删除已经实现的安全校验。
9. 不要默认自动授权全部应用。
10. 不要为了 DX 把长期凭据放回 MCP 配置。
11. 每完成一个模块，编写必要的单元与集成测试。
12. 重点验证 Windows、macOS 和 Linux 兼容性。
13. 对 npm 发布结构进行可运行性检查。
14. 明确区分已经实现的功能与后续设计。
15. 如果需要变更数据库，提供迁移和回滚方案。

### 第一轮需要交付的内容

请先输出：

- 当前代码架构分析。
- 当前接入流程和身份数据流。
- 目标架构与现有架构的差异。
- 建议新增和修改的模块。
- Gateway API 设计及兼容方案。
- 数据库需要调整的部分。
- Web 前端交互需要调整的部分。
- P0 实施步骤及依赖关系。
- 主要安全风险与测试方案。

完成代码审查后再按 P0 优先级实施，不要在不了解现有实现的情况下凭空创建另一套认证系统。

## 十九、最终产品目标

**用户只需要一份可长期使用的 MCP 配置。**

第一次连接时，Veilway 自动建立设备注册请求，用户通过浏览器完成授权。

后续所有连接复用当前设备身份，不需要再次操作。

换电脑时，配置不需要变化，只需为新电脑建立新的设备身份。

管理员仍然可以独立审计和撤销每台设备，并动态控制它们能访问的应用及工具。

最终达到：

**配置可以共享，设备身份独立，授权由网关控制，上游敏感凭据始终留在可信服务端。**

这应当成为 Veilway Agent V2.0 接入架构的核心设计目标。