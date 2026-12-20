# 工作区独立凭证管理与 Agent 托管登记

> **修订说明**：
> - 未配置 `VEILWAY_MASTER_KEY` 时在数据目录自动生成 `master.key` 私有文件的约定已被 [ADR-0025](0025-keyring-rotation-and-vault-ssh-ca.md) 废止；主密钥强制通过环境变量注入，绝不落盘到数据卷。
> - Agent 侧凭证创建/列举 MCP 工具、管理员明文查看接口（`/credentials/{id}/reveal`）以及 Infisical 提供方已随 [ADR-0029](0029-open-source-v0-1-native-gateway-boundary.md) 退役；应用内联凭据扩展见 [ADR-0027](0027-inline-application-credentials.md)。

日期：2026-10-10。状态：**accepted（已实现；后续修订见上文说明）**。

当前网关的 SSH 目标与应用配置将凭据引用作为散装字段内联维护，导致多节点（不同 IP）使用同一账号密钥时重复录入、无法统一轮换，且 Agent 自动化部署应用后生成的密码缺乏受控托管，容易随会话清空而遗忘。
我们将凭证（Credential）提升为工作区（Workspace）级的一等领域实体，采用协议无关的认证原语（`password`、`keypair`、`token`、`certificate`），支持 1:N 绑定到不同应用与主机，并在 Core 信任域内通过 AES-256-GCM 认证加密持久化。

## 权限矩阵与防线设计

- **Agent 严格非对称权限**：
  - **写入与盲存（Write-only / Blind Vault）**：Agent 可通过 `credentials.create` 托管新生成的账密或密钥对，服务端加密落库并返回稳定标识 `credential_id`，供 Agent 关联新建应用，但 Agent 绝无读取任何凭证明文的权限，杜绝 Prompt Injection 批量拖库。
  - **元数据只读发现（Metadata-only Discovery）**：Agent 可调用 `credentials.list` 查看已有凭证的摘要元数据（标识、名称、类型、用途描述，不含密文字节），用于在新节点上线时匹配并复用已有凭据。
  - **唯一性与强冲突检查**：工作区内凭证名称唯一；Agent 创建重名凭证直接拒绝并报错，严禁静默覆盖。
- **人类管理员可见性与审计**：
  - 控制台默认脱敏掩码显示；管理员可按需发起明文查看或复制（Reveal & Copy），每次显式解密必须记录不可篡改的 Audit Event，兼顾密码遗忘找回与企业合规。
- **引用完整性**：
  - 凭证被任何现存应用或 SSH 目标引用时，拒绝删除操作，必须先解除全部依赖。
- **存储与密钥管理**：
  - Core 内置加密存储作为默认开箱即用实现，生产环境通过 `VEILWAY_MASTER_KEY` 环境变量注入主密钥；本地开发环境若未配置则自动在数据目录派生私有密钥文件（权限 0600）。底层接口保持可插拔，支持对接到外部 HashiCorp Vault 或 Infisical。
