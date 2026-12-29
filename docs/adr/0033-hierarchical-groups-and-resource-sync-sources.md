# ADR-0033 多层级应用分组与通用资源同步源（扁平标准应用模型）

日期：2026-12-28。状态：**accepted**。关联决策：[ADR-0018](0018-personal-scope-and-shared-spaces.md)、[ADR-0019](0019-simple-shared-space-permissions.md)、[ADR-0022](0022-native-connection-sessions.md)、[ADR-0029](0029-open-source-v0-1-native-gateway-boundary.md)、[ADR-0030](0030-zero-leakage-ssh-onboarding.md)、[ADR-0032](0032-universal-ssh-interactive-auth-and-totp.md)。

## 背景

企业开发者往往通过 JumpServer、Teleport、云堡垒机或云主机目录访问数百台按多级业务目录组织的服务器。若将“堡垒机本身”建模为一个特殊的巨型应用并在其内部维护独立的二级资产表、二级授权与专用 `veilway_assets_list` MCP 工具，不仅迫使 Agent 学习第二套发现与建连协议（破坏 [ADR-0029](0029-open-source-v0-1-native-gateway-boundary.md) 的极简 MCP 表面），还会导致共享空间、会话审计、录制回放和实时撤权全部出现双轨制。

## 决策

1. **多层级单主目录树应用分组（`Application Group`）**
   将现有单层 `application_groups` 升级为带 `parent_id` 的层级目录树（最多 8 层，同级同名唯一，无环），单条应用在所属作用域内归属至多一个主目录（上游存在多条节点路径时取首条规范路径建组，其余路径存入应用搜索标签元数据）。多级分组统一服务于手工创建应用、[ADR-0030](0030-zero-leakage-ssh-onboarding.md) 本机 SSH 收编及外部资源同步，控制台支持目录树浏览与按目录批量启停应用。

2. **通用资源同步源（`Resource Sync Source`）→ 扁平标准 `Application`**
   - 控制面引入厂商解耦的 `Resource Sync Source` 实体与 `ResourceSyncProvider` 扩展接口（首期内置 `jumpserver` Provider，后续可扩展 Teleport、云厂商 ECS 与 CMDB），同时新增通用 API 签名凭证类型 `access_key`（Access Key ID + Secret，支持 `secret://` 密钥后端引用）。
   - 同步源本身不是数据面应用；每次同步将上游获准目标直接物化或更新为标准的扁平 `Application`（例如 JumpServer KoKo 目标生成标准 `ssh-tunnel` 应用：目标为 `koko_host:koko_port`，SSH 用户名为 `平台账号#资产账号#资产UUID`，`ssh-tunnel` 用户名长度上限放宽至 128 字节，直接绑定可复用的主登录凭证与 [ADR-0032](0032-universal-ssh-interactive-auth-and-totp.md) 的通用 `totp` 凭证，数据面 `ssh.rs` 零厂商特判）。
   - **网关级单次验活**：同步源针对入口网关（如 KoKo SSH 端口）执行一次连接验活并固定 `host_key_sha256`，同步生成的标准应用直接继承已核验的主机指纹与连接就绪状态，禁止对数百台同步资产逐台拨号测活触发上游限流或 MFA 锁号。

3. **安全的增量同步与解绑生命周期**
   - **默认停用防误曝**：同步源可配置新发现应用的初始启停状态，默认为**停用（`enabled = false`）**，由用户在控制台按需或按多级文件夹一键批量启用。
   - **保留本地调整与失联自动撤权**：增量或后台定时同步（5–1440 分钟，持数据库租约互斥，关联凭证停用时自动暂停）保留用户本地的启停开关、共享空间关系以及手工移动过的分组（`group_overridden = true`）；从上游本次组织完整快照中消失的目标自动设为停用并标记 `upstream_unavailable = true`，立即触发 [ADR-0031](0031-sqlite-write-queue-revocation-and-recording-quota.md) 的提交后毫秒级断连且保留历史审计，后续上游恢复授权时仅清除不可用标记而不静默重新启用。
   - **删除同步源二选一**：删除同步源时支持选择“级联删除其同步的应用”或“解除同步绑定、保留为普通独立应用”。

4. **零新增 MCP 工具，向后兼容增强 `applications.list`**
   严守 [ADR-0029](0029-open-source-v0-1-native-gateway-boundary.md) 仅保留 `applications_list`、`applications_describe` 与 `veilway_tunnel_open/list/close` 的 MCP 表面，不新增 `veilway_assets_list` 或 `--asset` 隧道参数。`applications.list` 在输出中补充应用的 `group_path` 等安全摘要，并增加全部可选的筛选与分页参数（`query`、`group_prefix`、`type_id`、`limit`、`offset`），支撑 Agent 在百台级应用规模下按多级文件夹精准检索。
