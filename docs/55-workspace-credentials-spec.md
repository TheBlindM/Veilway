> **V1 更新（2026-10-28）**：团队托管凭证 V1 已关闭“查看/导出已保存明文”的浏览器路径；`/reveal` 固定拒绝，轮换是更新材料的唯一方式。本文中关于 Reveal & Copy 的历史设计保留作背景，当前规则以 [团队托管凭证 V1](72-team-hosted-credentials-v1.md) 为准。

> PostgreSQL 控制面存储相关段落已过时，见 [ADR-0023](adr/0023-sqlite-storage-and-proxy-boundary.md)。当前只维护 SQLite；旧 PostgreSQL 迁移、测试和部署记录不是当前支持承诺或待办。上游 PostgreSQL 应用代理不受影响。

>
> **2026-11-03 产品模型调整**：默认个人作用域，共享空间仅为共享而建；本文的“工作区”在协作场景中指共享空间，默认个人作用域不显示为空间。资源所有权与空间共享分离，同一凭证可随应用共享到多个空间，不复制秘密。见 [默认个人作用域与共享空间模型](77-personal-scope-and-shared-spaces.md)。

# 55. 工作区独立凭证管理与 Agent 托管规范 (Workspace Credentials Spec)

状态：实现已落地，最终验证汇总见 [56](56-workspace-credentials-verification.md)
标签：`ready-for-agent`, `domain:credentials`, `security:vault`

## Problem Statement

当前 Veilway 中，SSH 目标与各上游应用的认证凭据（密码、私钥、Token）是以散装引用的形式与具体连接配置紧耦合的。这在实际生产和研发中引发了两个严重痛点：

1. **多节点凭据冗余与轮换困难**：在集群部署或多服务器环境中，多台主机虽然 IP/域名不同，但管理员配置的 SSH 用户名、密码或公私钥完全相同。用户被迫为每个 SSH Target 重复录入；当需要更新密码或轮换密钥时，必须逐个修改所有 Target，极易遗漏引发连通故障。
2. **AI 时代的“应用密码遗忘症”**：随着开发者使用 AI Agent 自动化搭建服务（例如初始化 MySQL 数据库、启动 Redis 缓存、生成 API Key），Agent 生成的凭据往往只短暂存在于 LLM 对话上下文。一旦会话结束或时间推移，开发者根本无法回忆起密码；若硬编码到代码库又造成严重泄露风险。

## Solution

1. **抽离 Workspace 级独立凭证实体**：将凭证（Credential）提升为工作区一等公民，提供 4 大协议无关通用认证原语（`password`、`keypair`、`token`、`certificate`），支持 1:N 挂载到多个 SSH Target、数据库应用或跳板路由。凭据更新只需改动一处，所有关联节点即刻生效。
2. **Agent 受控只写盲存（Write-only Blind Vault）**：为 Agent 赋予 `credentials.create` 工具，Agent 部署服务后可将生成的账密托管封存并换取稳定标识 `credential_id`，但 Agent 绝无权限读取任何已存凭据明文，彻底封死 Prompt Injection 拖库信道；同时提供 `credentials.list`（仅暴露无密文的摘要元数据），支持 Agent 在创建新节点时主动发现并复用已有集群凭据。
3. **人类控制台全生命周期管理与密码找回**：在 Web 控制台集中展示工作区凭证库，默认脱敏掩码显示；管理员可按需发起明文查看或复制（Reveal & Copy），每次显式解密必须记录不可篡改的 Audit Event；删除被引用的凭据时实施强校验拦截。

## User Stories

1. As a workspace administrator, I want to create a reusable SSH keypair credential once in my workspace, so that I can bind it to multiple SSH targets across different IP addresses without re-entering the private key.
2. As a workspace administrator, I want to rotate an SSH credential in one place, so that all SSH targets referencing that credential automatically use the new authentication material.
3. As a workspace administrator, I want to see a centralized list of all credentials registered in my workspace, so that I have complete visibility into what authentication materials exist and which applications depend on them.
4. As a workspace administrator, I want to view or copy the plaintext of a forgotten credential on demand with an explicit confirmation step, so that I can regain access to services created earlier by AI agents.
5. As a security auditor, I want every plaintext credential reveal operation to emit an immutable Audit Event, so that credential disclosures can be audited and traced back to the acting administrator.
6. As a workspace administrator, I want the system to reject the deletion of any credential currently referenced by active SSH targets or applications, so that I do not accidentally break live connections.
7. As a coding agent, I want to invoke `credentials.create` to store newly generated database credentials or tokens, so that the secrets are durably preserved in the gateway without keeping them in plain text in chat history or codebase files.
8. As a coding agent, I want `credentials.create` to return a stable `credential_id` upon successful creation, so that I can immediately bind the new credential to a newly created application.
9. As a coding agent, I want `credentials.create` to fail fast with a 409 Conflict if a credential with the specified name already exists, so that I do not accidentally overwrite an existing service's credentials.
10. As a coding agent, I want to invoke `credentials.list` to discover existing credential summaries (ID, name, kind, description) without accessing plaintext secrets, so that I can intelligently propose reusing existing cluster keys when configuring a new server node.
11. As a security engineer, I want agents to be strictly prevented from retrieving plaintext secrets of any existing credentials, so that untrusted LLM prompt injections cannot exfiltrate stored credentials.
12. As a system operator, I want all sensitive secret materials stored in the database to be encrypted at rest using AES-256-GCM via a master key, so that raw database dumps do not expose user credentials.
13. As a developer running Veilway locally, I want the gateway to automatically derive and persist a private master key file if no master key environment variable is configured, so that local development remains zero-config and out of the box.

## Implementation Decisions

### 1. 领域模型与原语 (veilway-domain)
- 新增 `CredentialId` 类型。
- `CredentialKind` 为不携带秘密的分类枚举；材料单独放在仅供 Core 创建、轮换和显式查看使用的 `CredentialData` 中：
  - `Password`：包含可选 `username` 与必填 `password`。
  - `Keypair`：包含必填 `private_key`、可选 `passphrase` 与可选 `public_key`。
  - `Token`：包含必填 `secret` 字符串。
  - `Certificate`：包含必填 `client_cert`（PEM）、必填 `private_key` 与可选 `ca_cert`。
- 实体结构：
  - `Credential`：包含 `id: CredentialId`、`workspace_id: WorkspaceId`、`name: String`、`kind: CredentialKind`、`description: Option<String>`、`created_by: String`（由已验证主体生成的 `user:<subject>` / `agent:<id>`）、`created_at: OffsetDateTime`、`updated_at: OffsetDateTime`。
  - `CredentialSummary`：公开的安全摘要，不含任何密文材料，包含 `id`、`name`、`kind`、`description`、`referenced_count: usize`、`created_by`、`created_at`。

### 2. 加密与持久化存储 (veilway-persistence)
- 数据表迁移（SQLite & PostgreSQL）：
  - 表 `credentials`：包含 `id`, `workspace_id`, `name`, `kind`, `encrypted_payload` (BYTEA / BLOB), `nonce` (12 bytes), `description`, `created_by`, `created_at`, `updated_at`。
  - 唯一索引：`UNIQUE(workspace_id, name)`。
- 加密引擎：
  - 核心采用 AES-256-GCM（96 位随机 Nonce），主密钥来源优先读取 `VEILWAY_MASTER_KEY`；若未配置且处于开发环境，从数据目录 `.veilway/master.key`（权限 0600）读取或自动生成。
- 引用完整性检查：
  - 在执行 `delete_credential` 时，检查 `ssh_targets`、`applications` 中是否有匹配 `credential_ref == cred.id` 的记录；若存在引用，返回 `DomainError::PreconditionFailed("credential is in use by N applications")`。

### 3. 管理端 REST API (veilway-transport)
- `GET /admin/workspaces/{slug}/credentials`：返回凭证摘要列表（`CredentialSummary`）。
- `POST /admin/workspaces/{slug}/credentials`：创建新凭证（校验名称唯一性，加密存储密文）。
- `GET /admin/workspaces/{slug}/credentials/{id}`：获取单个凭证详情（掩码处理，不返密文）。
- `PUT /admin/workspaces/{slug}/credentials/{id}`：更新凭证元数据或轮换密文。
- `DELETE /admin/workspaces/{slug}/credentials/{id}`：删除凭证（被引用时返回 409 Conflict）。
- `POST /admin/workspaces/{slug}/credentials/{id}/reveal`：管理员显式请求解密并返回明文材料，同时强制发射 `action: "credential.reveal"` 的 `AuditEvent`。

### 4. Agent MCP 表面契约 (veilway-mcp)
- `credentials.list`：
  - 输入：空参数（自动受当前主体关联的 WorkspaceId 约束）。
  - 输出：`credentials: [ { id, name, kind, description } ]`。
- `credentials.create`：
  - 输入：`name`, `kind`, `data` (各类型对应的明文字段), `description` (可选)。
  - 行为：服务端加密入库，若重名返回错误，成功返回 `{ credential_id, name, kind }`。
- **安全红线**：严禁向 MCP 协议注册任何 `credentials.get_secret` 或 `credentials.reveal` 工具。

### 5. 凭证解析与协议适配 (veilway-credential)
- 在协议执行器（SSH/MySQL/Redis）解析 `credential_ref` 时：
  - 若 `credential_ref` 为本地凭据格式（如 `cred_xxx`），通过内部持有的加密存储解密出真实材料，仅在 Core 信任域内注入协议客户端；
  - 保持对外部引用的兼容回退（如 `env:...`, `vault:...`, `infisical:...`）。

### 6. 控制台界面 (web)
- 在 Workspace 详情页新增 `CredentialsCard.vue` 凭据管理面板；
- 列表展示凭证名称、类型、创建主体、创建时间、关联应用数；
- 提供“Reveal & Copy”模态框：带有“此操作将被安全审计”提示，解密后允许一键复制；
- 在新建/编辑 SSH Target 与 Application 时，表单的 `credential_ref` 支持下拉选择已有凭证或快捷录入。

## Testing Decisions

- **测试设计原则**：严格基于外部公开行为（External Behavior）进行黑盒与灰盒测试，严禁直接测试私有加解密内部辅助函数。
- **首要高层测试 Seam**：
  - **`veilway-server` 统一集成测试层**（参考现有 `applications_unified.rs` 与 `deploy_image_pull.rs`）。
  - 编写 `crates/veilway-server/tests/credentials_unified.rs`，在统一的 Test Server 实例上驱动完整流程：
    1. Admin 创建 Keypair 凭证 -> 验证落库与列表接口；
    2. Admin 调用 Reveal 接口 -> 验证成功返回明文，并断言数据库中记录了对应的 `AuditEvent`；
    3. Agent 调用 `credentials.list` -> 验证仅能看到元数据，无法获取明文；
    4. Agent 调用 `credentials.create` -> 验证成功盲存并换取 `credential_id`；
    5. Agent 尝试创建同名凭证 -> 验证 409 Conflict 拒绝；
    6. 将凭证绑定到 SSH Target -> 尝试删除该凭证 -> 验证被引用拒绝；
    7. 删除该 SSH Target -> 再次删除凭证 -> 验证删除成功。
- **持久化双引擎合同测试 (veilway-persistence)**：
  - 针对 SQLite 和 PostgreSQL 双引擎，验证密文在数据库行中的 `encrypted_payload` 确实不可读（密文与明文不同），且使用错误主密钥解密时返回明确错误。

## Out of Scope

- 外部云厂商 KMS（AWS KMS, Google Cloud KMS, Vault Transit）的自动轮换与动态密钥生成（首期聚焦本地 AES-256-GCM 主密钥与开箱即用支持）。
- Agent 侧对已有凭证明文的任何读取（此为系统不可妥协的安全防线）。
- 跨 Workspace 的凭证借调与共享（始终严格遵循 Workspace 隔离边界）。

## Further Notes

- **渐进式升级策略**：现有外部 `credential_ref` 保留既有 Provider 解析路径。`cred_` 是本地凭证保留前缀，必须在调用主体工作区中找到对应实体；缺失、跨工作区或损坏时失败关闭，不回退到其他 Provider。
