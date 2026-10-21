# Veilway 应用插件架构

2026-10-09：面向开发者的统一应用配置与 SSH/MySQL/Redis 类型插件目标设计见 [新架构提案](50-application-plugin-design.md)。提案尚未实施；本文保留既有插件机制与实现基线。

版本：v0.3（2026-09-29）  
状态：架构基线 + 第一阶段实现说明；side-by-side 升级/回滚、OCI Distribution puller、受控 broker continuation、Vault KV-v2 provider 和运行时失败 quarantine 已落地，Infisical 和真实容器集成验证仍待后续阶段

## 1. 设计结论

应用接入必须插件化。Veilway 核心只包含通用的 session、policy、MCP、credential broker、audit 和插件生命周期；GitHub、Slack、MySQL、Redis、内部 SaaS 等应用接入以独立插件发布，用户按 workspace/agent 需要安装、启用和授权。

```text
Veilway Core（小而稳定）
  ├─ Session / Policy / MCP Gateway
  ├─ Credential Broker / Sanitizer / Audit
  ├─ Plugin Catalog / Registry / Lifecycle
  └─ Plugin Host（版本化 RPC seam）
          │
          ├─ github plugin
          ├─ mysql plugin
          ├─ redis plugin
          └─ company-internal plugin
```

插件默认不安装、不启动、不出现在 `tools/list`。只有当管理员完成安装、校验、启用、workspace binding 和 capability 授予后，插件的 Direct tools 或 Discovery surface 才能被 agent 看见。

## 2. 为什么不用编译进 Rust 二进制

- 核心二进制不会随应用数量线性膨胀，也不必为每个 provider 引入 SDK 和依赖。
- 应用插件可独立发布、升级、回滚和修复，不需要重新发布 gateway core。
- 第三方或内部团队可以用 Rust、Go、TypeScript 等语言实现插件，只依赖稳定的 plugin protocol。
- 插件崩溃、依赖冲突或上游 SDK 问题不会直接拖垮核心进程。
- 每个插件可以拥有独立的网络 egress、凭据 scope、资源限制和审计 namespace。

不建议第一版使用 Rust `cdylib` 动态加载：Rust ABI、依赖树和升级兼容性难以稳定。MVP 使用 out-of-process plugin；可信的少数内建能力可以作为 core 内部 adapter，不属于第三方插件接口。

## 3. 插件包和运行时

### 3.1 MVP 包格式

推荐使用 OCI image + signed manifest：

```text
oci://registry.example.com/veilway/plugin-github@sha256:...
  ├─ plugin manifest（签名、digest、api compatibility）
  ├─ plugin runtime（独立进程/容器）
  ├─ action/resource/prompt schemas（detached attestation referrer）
  └─ optional migrations/config schema
```

本地开发可以提供 `exec` adapter 运行工作区中的插件进程，但生产只允许经过 digest/signature 校验的 registry artifact。WASM/WASI 可以作为未来的纯计算插件模式，不作为第一版的通用 connector runtime。

当前实现已经包含 OCI Distribution puller 和本地目录 admission seam：puller 把不可变包物化到 `<root>/<plugin-id>/<artifact-digest-hex>/`，其中包含 `package.json`、`plugin` 和 `sbom.json`。OCI 主 manifest 只携带 runtime/SBOM；`package.json` 作为指向主 manifest digest 的 detached OCI referrer attestation，避免把被签名的 artifact digest 放进同一个 manifest layer 造成循环依赖。Core 从服务端固定根目录解析这些文件，校验：

- OCI reference 必须带 `@sha256:`，且与目录和 descriptor digest 一致；
- Manifest、runtime 和 CycloneDX/SPDX SBOM 的 SHA-256；
- 由服务端信任根配置的 Ed25519 publisher signature；
- runtime 大小、可执行权限、路径 containment，并在每次启动时再次校验 runtime digest；OCI puller 还校验每个 manifest/blob digest、禁止重定向、限制响应大小和 tar 路径/符号链接。

Manifest-only 登记状态为 `unverified`，不能 enable；验证成功后为 `verified`；签名、digest、SBOM 或 admission policy 失败的包进入持久化 `quarantined` 状态。当前 policy 支持按组件、漏洞 ID 和严重级别阈值拒绝，配置来自受信服务端环境变量，不由 Agent 或插件 manifest 自己放宽。

当前管理 API 已支持 `POST /api/v1/plugins/:id/upgrade` 和
`POST /api/v1/plugins/:id/rollback`：升级包必须使用不同的 immutable artifact digest，候选
runtime 先启动并健康检查，绑定的 pack/action 若被移除则拒绝切换；成功后旧 verified revision
写入 `plugin_revisions`，服务重启后仍可回滚。升级失败不会 quarantine 当前 active revision。
切换时新调用立刻使用候选 runtime；旧 runtime 保留到其已接收的调用全部完成后再异步停止。
回滚采用相同排空路径。停用先撤销内存中的 Agent 可见面，再等待已接收的调用结束并停止进程。

升级前可调用 `POST /api/v1/plugins/:id/upgrade/preview` 获取无 secret 的
`PluginManifestDiff`，其中包含 action schema/risk/connector、pack 和 egress/credential
permission 变化。若 diff 非空，真正的 upgrade 请求必须携带
`acknowledge_manifest_changes=true`；这样新增 egress、credential scope 或 Agent-facing
action 不会因为换了一个 digest 就静默生效。

### 3.2 Plugin Host seam

Core 只依赖小的、版本化的 plugin host interface：

```text
PluginHost.install(package_ref) -> InstalledPlugin
PluginHost.activate(binding) -> PluginHandle
PluginHost.invoke(handle, action_ref, input, context) -> PluginResult
PluginHost.health(handle) -> PluginHealth
PluginHost.deactivate(handle) -> void
```

插件 runtime 通过内部 Plugin RPC 提供：

```text
describe_manifest()
list_contracts()
invoke(action_ref, normalized_input, invocation_context)
health()
shutdown()
```

HTTP、Unix socket、stdio 或未来的 mTLS transport 都是 Plugin RPC adapter；MCP transport 永远由 Core 掌控，插件不能自行绕过 Core 对外暴露 MCP endpoint。

### 3.3 插件不会拿到任意 secret

插件拿到的是 `CredentialReference`、workspace/run context 和已授权的 egress/operation scope，不是 Vault token 或长期 credential 字节。插件访问上游时通过 Core 的 Credential Broker/connector runtime 执行受约束操作；如果确实需要 provider-specific auth，secret 只存在于该插件的 connector trust domain，不会返回给 Agent、其他插件或 Core API response。

Core 仍然会对插件结果重新执行 schema validation、Result Projection、secret/PII scrub、大小限制和错误映射；不能因为插件声明了 output schema 就信任插件返回值。

## 4. Plugin Manifest

Manifest 是插件的公开 contract，不保存 secret：

当前 HTTP broker 使用规范化 path-only target：仅接受 ASCII unreserved 路径段，拒绝
query/fragment、百分号编码、空段、`.`/`..` 和 URL/authority。准入、ProcessPluginHost
权限检查与 Core URL 构建使用同一校验，避免 URL parser 改写导致越过签名路径权限。
`/repos` 允许自身及 `/repos/...`，不允许 `/repos-other`；根 `/` 保留原有仅匹配根路径
语义，不隐式扩大权限。支持查询参数需增加单独的类型化 contract，不能改成任意 `call_url`。

```yaml
id: com.veilway.github
version: 1.2.0
plugin_api: '^1.0'
namespace: github
display_name: GitHub
publisher: veilway
artifact:
  image: oci://registry.example.com/veilway/plugin-github@sha256:...
  digest: sha256:...
  signature: cosign:...
permissions:
  network_hosts: [api.github.com]
  network_path_prefixes: [/repos, /issues]
  network_methods: [GET]
  credential_types: [oauth2]
  broker_operations: [http]
  max_concurrency: 8
credentials:
  - id: github-account
    type: oauth2
    scopes: [repo:status, issues:write]
packs:
  - id: observer
    surface: direct
    tools: [github.issue.read, github.pull_request.read]
  - id: maintainer
    surface: direct
    tools: [github.issue.read, github.issue.create]
  - id: broad
    surface: discovery
    discovery_tools: [search_actions, get_action_guide, execute_action]
actions:
  - id: issue.read
    contract_version: 1
    risk: read
    input_schema: ...
    output_schema: ...
    connector: github-api
  - id: issue.create
    contract_version: 1
    risk: write
    approval: required
    idempotency: required
    input_schema: ...
    output_schema: ...
    connector: github-api
ui:
  config_schema: ...
  icon: github
```

Core 必须校验：`id/namespace` 唯一性、plugin API 兼容性、action/tool name 冲突、schema、风险字段、network hosts、credential scopes、pack 引用完整性和签名 digest。插件不能通过 manifest 自己扩大 workspace capability。

## 5. 安装、启用和 Agent 暴露流程

```text
1. Catalog 只展示插件元数据、版本、权限、来源和安全状态
2. Admin install：下载 artifact → 校验签名/digest/SBOM → quarantine scan
3. Admin enable：启动 Plugin Host，执行 manifest/schema/health checks
4. Workspace bind：选择 workspace、credential reference、egress policy 和 capability pack
5. Publish policy：选择 Direct 或 Discovery surface、资源范围、quota、approval
6. Agent session：只拿到绑定 pack 的工具/资源；未绑定插件完全不可见
7. Upgrade：side-by-side contract test → switch → drain old runtime → 可回滚
8. Disable/uninstall：阻止新 invocation，回收租约，保留 audit history 和版本引用
```

“安装”不等于“对所有 agent 开放”。至少需要三层状态：

- **Installed**：artifact 在本地可用，但没有运行权限。
- **Enabled**：插件 runtime 可以启动，但没有 workspace capability。
- **Bound**：某个 workspace 选择了插件、连接身份和 capability pack，才可能出现在 Agent surface。

## 6. 隔离和安全策略

插件运行时默认：

- 非 root、只读 filesystem、独立 user/process namespace、CPU/memory/pid 限制。
- `no-new-privileges`、seccomp/AppArmor 或等价 sandbox；不能访问 Core DB、管理 socket、Vault socket 或其他插件目录。
- 仅允许 manifest + workspace policy 合并后的 egress host/port/method；默认 deny 任意出站。
- 凭据不放环境变量，不写日志，不写 plugin workspace；通过 broker/connector handle 使用。
- 插件崩溃只影响该插件；Core 记录 health、circuit-breaker、失败次数和恢复状态。
- 插件返回值视为不可信输入；Core 做二次 schema、脱敏和 audit。
- 升级不得静默新增高风险 action、扩大 scopes 或改变 output profile；需要显示 manifest diff 和重新批准。

当前 ProcessPluginHost 已实现：RPC 超时/流失步时杀死子进程、下一次 invocation 使用同一 verified artifact 重新校验 digest 并重启；连续三次通信/崩溃失败后打开 30 秒 circuit breaker，调用返回 `RETRY_LATER`，health 显示 unhealthy。默认本地进程还会启用平台可用的 CPU、内存、进程数、`no-new-privileges` 和独立 session 约束；生产可通过 `VEILWAY_PLUGIN_SANDBOX_MODE=container` 切换到受信任 Docker/Podman launcher，其参数包含非 root、只读 rootfs、`network=none`、`cap-drop=ALL`、bounded `/tmp`、memory/pid/cpu、seccomp/AppArmor 和只读 executable mount。容器 runtime/image/profile 只来自服务端配置，不能由 manifest 或 Agent 改写。

2026-09-30 已实跑容器内的内核约束与五种生命周期验收；修复 launcher 资源限制、
tmpfs 参数、非 root 数值校验及取消后遗留容器问题。CLI 子进程与 daemon 容器分别拥有
清理责任。随后已完成持久 owner、Core SIGKILL 重启回收和后台补偿，见
[崩溃恢复验收](15-container-recovery-verification.md)。2026-10-08 增加可选 rootless
预检及 Podman 名称格式兼容，见 [预检验收](16-rootless-runtime-verification.md)；
真实 rootless daemon、自定义 profile 和断电等未验证边界仍保留。

如果已验证插件在启用或服务恢复时无法启动/通过健康检查，Registry 会自动撤销其 lifecycle 和 Agent surface，停止 runtime，并将 security 标记为 `quarantined`。原有 immutable provenance 会保留用于审计，但不再被视为可运行凭证；管理员必须重新对同一 artifact 完成 package admission 后才能再次启用。

凭据后端默认仍可使用开发用的环境变量 provider；生产可设置
`VEILWAY_VAULT_ADDR`、`VEILWAY_VAULT_TOKEN`、`VEILWAY_VAULT_MOUNT` 和
`VEILWAY_VAULT_PATH_PREFIX` 切换到 Vault KV-v2。Vault provider 每次操作按受限的
`credential_ref` 读取单个 `value` 字段，不建立长期 secret cache，HTTPS 和无重定向是默认值，
响应采用流式大小限制。插件、代理和 Core protocol adapter 共享同一个 provider seam；插件
broker 只允许 Manifest 声明并由 Core 实现的 `http`、`redis.get` 或 `mysql.read`，
内部 `resolve_secret` 不会穿过 Plugin RPC。

也可选择 Infisical Universal Auth provider；固定项目/环境/目录，每次读取 shared secret，
身份 token 缓存上限 300 秒。Vault/Infisical 配置互斥，任何远程后端失败都不回退环境凭据。
认证、撤权、轮换、Agent 回归和真实部署待验收范围见
[Infisical 验收](17-infisical-verification.md)。共享 HTTP provider 在响应编码前拒绝
已知凭据的明文、JSON 字符串及 Content-Type 回显，插件仍需遵守业务输出投影。

插件出站凭据采用 RPC continuation，而不是向插件暴露 `get_secret()` 或独立的万能 socket：

```text
plugin invoke
  → broker_request(alias, operation, relative_target, params)
  → Core 校验 manifest operation/host/path/method + workspace binding
  → CredentialProvider 在信任域内执行
  → Core 拒绝 secret-shaped response
  → plugin resume(broker_response)
```

`credential_alias` 必须同时出现在已签名 Manifest 与 workspace binding 中；`operation`、egress host、path prefix 和 HTTP method 必须来自已签名 Manifest。响应在返回插件前执行大小和 secret-shaped 字段检查，并限制最多 8 轮 continuation。这样插件可以复用受控 connector，但不能把 Agent 输入升级为任意 URL、任意凭据读取或 shell 能力。

## 7. 插件与 MCP 的关系

插件不是 MCP server 的平行安全边界，而是 ToolContract/Resource/Prompt 的来源之一：

```text
Plugin Manifest
  → Core Catalog validation
  → WorkspacePluginBinding
  → CapabilityResolver
  → MCP tools/list or Discovery tools
  → call-time authorization
  → PluginHost.invoke
  → Core ResultProjector + Audit
```

插件可以声明 tools、resources、prompts，但 Core 统一决定：

- 是否发布给当前 workspace/agent；
- Direct 还是 Discovery；
- resource URI 是否可读；
- prompt 是否允许被列出；
- action 是否命中 Capability 的 `approval_required` 静态拒绝门禁；Manifest 的幂等字段只作声明，当前不做审批流或网关去重（[ADR-0016](adr/0016-no-unified-approval-idempotency.md)）；
- 结果字段和错误如何脱敏。

插件 namespace 只用于稳定命名和冲突检测，不等于授权。`github.issue.create` 仍必须经过当前 session policy；卸载/禁用插件后，旧的工具缓存也不能绕过 call-time check。
长连接的 `tools/list_changed` 在 workspace 绑定和 capability 授予事件上先按 workspace 过滤，再按该 session 的 Direct/Discovery catalog 指纹过滤；无关 workspace 的变更不触发目录重算，未授权工具变化不会发送通知。全局插件变更仍对各 session 校验指纹。事件流每 30 秒复核会话，撤销/过期后关闭；通知仍只是缓存提示，调用时授权不依赖它。
同步插件 action 的 Manifest `timeout_ms` 对启动及整次多轮 Broker RPC 生效，上限 120 秒；超时后终止进程实例以防下一次调用读到旧响应。运行时间更长的工作应由插件返回运行 ID，另以固定业务 action 查询进度。

## 8. 控制面和前端

新增通用插件管理能力，不为每个应用写一套核心页面：

- Plugin Catalog：搜索、版本、publisher、权限、依赖、签名和安全状态。

当前实现提供 `PluginCatalogSource` seam、本地 JSON index 和签名 HTTPS index adapter。管理 UI 通过
`GET /api/v1/plugin-catalog?q=...` 搜索，并以
`POST /api/v1/plugin-catalog/{plugin_id}/install` 选择插件；该动作最多登记 manifest，若
配置了受信任 package source 则同时按 catalog 的 immutable digest 走 package admission。
它永远不会自动 enable、workspace bind 或 grant capability。安装请求包含用户选择的 digest，
若刷新后的目录条目发生变化则拒绝安装，避免安装用户未选择的版本。
HTTPS index 使用独立的 catalog Ed25519 信任根，签名覆盖带 domain prefix 的原始 JSON 字节，
`expires_at` 限定最多 30 天有效期；启动验证、五分钟按需刷新、2 MiB 流式上限、禁止重定向，
失败时不使用刷新期限已到的缓存。后续 OCI registry index 可实现同一 source；Agent 不直接查询或修改 catalog。
- Plugin Details：actions/packs、required scopes、egress hosts、风险和 manifest diff。
- Workspace Binding：选择 credential reference、pack、Direct/Discovery、资源范围、quota 和 approval。

当前管理 UI 的 binding 表单允许管理员提交受限的 `alias -> opaque reference` JSON 映射；Core
限制 alias、长度和控制字符，插件进程只拿到 alias/context，实际 reference 仍由 Core broker
解析。表单不会接受或回显 API key、密码或 token 字节。
- Runtime Health：版本、启动状态、延迟、失败率、最后健康检查和回滚。
- Generic Config Form：由 plugin `config_schema` 生成；密钥字段只产生 Credential Reference，不回填明文。

应用特有 UI 不进入 core bundle。第一版只支持 schema-driven generic UI；真正需要复杂交互时再作为可选 frontend extension 独立加载，不能影响核心后台启动。

建议管理 API：

```text
GET    /api/v1/plugin-catalog?q=...
POST   /api/v1/plugin-catalog/:id/install
POST   /api/admin/plugins/:id/enable
POST   /api/admin/plugins/:id/disable
POST   /api/admin/plugins/:id/upgrade
POST   /api/admin/workspaces/:id/plugin-bindings
PATCH  /api/admin/workspaces/:id/plugin-bindings/:binding_id
DELETE /api/admin/workspaces/:id/plugin-bindings/:binding_id
GET    /api/admin/plugins/:id/health
```

## 9. 版本、兼容和发布

- `plugin_api` 是 Core ↔ Plugin RPC 的兼容版本；只允许在兼容范围内升级。
- `plugin version` 是应用实现版本；`ToolContract contract_version` 是 Agent-facing schema 版本，三者不能混为一个数字。
- breaking action schema 必须注册新 contract version，旧 binding 可以继续运行到 deprecation deadline。
- catalog entry 使用 immutable digest；tag 只是人类别名，生产 binding 固定 digest。
- 安装前生成 SBOM、签名验证和 vulnerability policy 结果；未通过时只能进入 quarantine。
- 升级采用 side-by-side：旧 runtime 继续服务已有 invocation，新 runtime 通过 contract/health/security tests 后接管。
- 审计保存 plugin id/version/digest/contract version，确保未来可以解释一次调用使用了哪份实现。

## 10. 插件开发者体验

当前已提供最小 Rust `veilway-plugin-sdk` 和 conformance test seam；后续继续补 Go/TypeScript runtime 与更完整的安全测试套件：

```text
veilway plugin init github --language rust
veilway plugin validate ./plugin.yaml
veilway plugin test ./plugin.yaml
veilway plugin package --sign
veilway plugin publish oci://...
```

仓库中的 [`plugins/github`](../plugins/github) 是第一个独立参考插件。它不被
`veilway-server` 链接，只通过 Plugin RPC 请求 `GET /repos/{owner}/{repo}`，并在
`plugins/github/tests/runtime.rs` 中用真实 out-of-process runtime 验证 broker continuation、
opaque credential reference 和结果投影。

SDK 负责 manifest、schema、health、typed invocation context、broker client 和 result envelope；开发者不需要实现 MCP transport、OAuth audience 校验、policy、audit 或前端管理页面。

插件必须通过：manifest lint、schema compatibility、secret leak、egress、timeout/cancel、crash recovery、workspace isolation 和 result redaction conformance tests。

## 11. 需要 wayfinder 决定的插件问题

| 决策 ID | 问题 | 当前建议 |
|---|---|---|
| PLUG-D-001 | 包格式 | 生产 OCI image + signed manifest/digest；本地开发允许 exec adapter |
| PLUG-D-002 | 运行时隔离 | out-of-process Plugin Host；不做 Rust cdylib ABI；WASM 后置 |
| PLUG-D-003 | Plugin RPC | Core 统一 interface，MVP 使用本地 Unix socket/stdio adapter，远程 runtime 预留 mTLS adapter |
| PLUG-D-004 | secret access | Plugin 只持 Credential Reference，通过 broker/connector 执行；禁止 Core API 返回 secret |
| PLUG-D-005 | 启用粒度 | installed → enabled → workspace bound → capability granted，默认全部关闭 |
| PLUG-D-006 | UI 扩展 | MVP schema-driven generic UI；应用特有 UI 后置且独立加载 |
| PLUG-D-007 | 升级策略 | immutable digest + side-by-side health/contract tests + rollback |
| PLUG-D-008 | 插件来源 | 首发只允许官方/组织签名 catalog；第三方 marketplace 后置 |

## 12. 插件实施 tickets

| Ticket | 结果 | Blocking edges |
|---|---|---|
| PLUG-001 | Plugin Manifest schema、namespace/action collision 和 conformance lint | PLUG-D-001、PLUG-D-002 |
| PLUG-002 | Versioned Plugin RPC + in-memory/mock adapter | PLUG-001、PLUG-D-003 |
| PLUG-003 | OCI catalog、signature/digest/SBOM verification、quarantine | PLUG-001、PLUG-D-001、PLUG-D-008 |
| PLUG-004 | Out-of-process Plugin Host、health、limits、crash recovery | PLUG-002、PLUG-D-002 |
| PLUG-005 | Credential Reference、egress policy 和 broker client | PLUG-004、PLUG-D-004 |
| PLUG-006 | Installed/enabled/bound lifecycle + workspace binding | PLUG-003、PLUG-004、PLUG-D-005 |
| PLUG-007 | Plugin actions → MCP Direct/Discovery catalog exposure | PLUG-006、MCP-001、MCP-003 |
| PLUG-008 | Generic admin API/UI、config schema form、health and manifest diff | PLUG-006、PLUG-D-006 |
| PLUG-009 | Side-by-side upgrade/rollback and audit version provenance | PLUG-004、PLUG-006、PLUG-D-007 |
| PLUG-010 | Example GitHub or internal HTTP plugin + full conformance suite | PLUG-005、PLUG-007、PLUG-009 |
