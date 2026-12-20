# ADR-0029 开源 v0.1.0 产品边界收束与遗留表面退役

日期 2026-12-20。状态：已接受（随开源 `v0.1.0` 收口实施）。关联决策：[ADR-0017](0017-browser-device-enrollment.md)、[ADR-0021](0021-account-bound-agent-access.md)、[ADR-0022](0022-native-connection-sessions.md)、[ADR-0023](0023-sqlite-storage-and-proxy-boundary.md)、[ADR-0025](0025-keyring-rotation-and-vault-ssh-ca.md)、[ADR-0026](0026-connection-session-audit-and-recording.md)、[ADR-0027](0027-inline-application-credentials.md)、[ADR-0028](0028-ssh-sftp-policy-and-live-activity-feed.md)。

本决策正式替代 [ADR-0001](0001-fixed-business-actions-for-mcp.md)、[ADR-0004](0004-client-key-lifecycle.md)、[ADR-0008](0008-capability-minute-quota.md)、[ADR-0009](0009-capability-revocation.md)（保留通用管理审计上下文）、[ADR-0010](0010-authorized-ssh-command-execution.md)、[ADR-0016](0016-no-unified-approval-idempotency.md)，并修订 [ADR-0005](0005-administrator-oidc.md) 与 [ADR-0012](0012-workspace-credentials-and-agent-enrollment.md) 中的早期过渡条款。

## 背景

Veilway 在演进为账号绑定的原生协议零凭据访问网关（MySQL、PostgreSQL、Redis、HTTP、SSH）过程中，代码库与文档仍残留了早期第一阶段验证期的双轨实现：命令式 MCP 业务动作（`deploy.image.pull`、`customer.summary.read`、Discovery 元工具）、独立 `ssh-targets` / `acr-credentials`、静态单令牌 `bootstrap` 管理员模式，以及未接入应用凭据模型的 `VEILWAY_SECRET__*` 与 Infisical 提供方。在对外发布开源 `v0.1.0` 前，继续保留这些未使用的遗留路径会模糊产品定位、扩大攻击面并增加外部贡献者的理解成本。

## 决策

1. **单一原生连接数据面边界**
   移除所有命令式业务 MCP 动作、Discovery 元工具、Agent 侧凭证写入 MCP 工具、独立 `ssh-targets` / `acr-credentials` / `ProxyRule` 以及外部未使用的 `/capabilities*`、`/client-keys*`、`/credentials/{id}/reveal`、`/session-policy` 接口与开发期前端原型、已退役 PostgreSQL 迁移目录。网关唯一的数据面是受控原生协议连接（MySQL、PostgreSQL、Redis、HTTP、SSH），MCP 仅承担应用目录发现与本地回环隧道生命周期管理。

2. **人类身份认证统一为 `local`（默认）与 `oidc`**
   修订 [ADR-0005](0005-administrator-oidc.md)，彻底移除无独立用户身份的静态单令牌 `bootstrap`（`VEILWAY_ADMIN_TOKEN`）模式。默认 `local` 模式在首次访问（或自动化调用初始化接口）时创建首个管理员用户，完整支持多用户、TOTP 两步验证、WebAuthn 通行密钥、个人作用域与共享空间；企业部署可选 `oidc` 模式。

3. **凭据与外部密钥后端收敛**
   修订 [ADR-0012](0012-workspace-credentials-and-agent-enrollment.md)，统一由主密钥（`VEILWAY_MASTER_KEY`）加密保存的可复用凭证、应用内联凭据以及平台管理员登记的 HashiCorp Vault / OpenBao 密钥后端（`secret://` 引用与动态 `ssh_ca` 签发）提供上游认证材料，移除未接入当前应用模型的 `VEILWAY_SECRET__*` 环境变量提供方、Infisical 提供方与旧版裸引用适配器。

4. **控制面存储坚守官方嵌入式 SQLite（`sqlx`）**
   延续 [ADR-0023](0023-sqlite-storage-and-proxy-boundary.md)，`v0.1.0` 继续使用经充分生产验证的官方嵌入式 SQLite（WAL 模式）作为零外部依赖控制面存储。评估过纯 Rust 重写的 `Turso Database`，鉴于其当前仍处 `pre-1.0`、多进程 WAL 尚属实验特性且 `sqlx` 桥接生态未成熟，而其底层完全兼容标准 SQLite `.db` 文件格式，故不在 `v0.1.0` 引入实验性存储依赖，保留未来无缝演进能力。

5. **开源交付标准（Apache-2.0 与自包含容器分发）**
   全仓以 `Apache-2.0` 许可证在 `https://github.com/TheBlindM/Veilway` 发布，所有组件版本号对齐为 `0.1.0`；通过 GitHub Actions 在版本标签上自动构建并推送 `linux/amd64` 与 `linux/arm64` 多架构镜像至 GHCR，默认 `compose.yaml` 直接拉取官方预构建镜像，Agent 接入端运行包继续由网关按 SHA-256 自托管下发，实现零外部包仓库依赖的开箱体验。
