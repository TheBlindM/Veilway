# 团队托管凭证 V1：共享空间归属、凭证状态与原子迁移

> PostgreSQL 控制面存储相关段落已过时，见 [ADR-0023](adr/0023-sqlite-storage-and-proxy-boundary.md)。当前只维护 SQLite；旧 PostgreSQL 迁移、测试和部署记录不是当前支持承诺或待办。上游 PostgreSQL 应用代理不受影响。

日期：2026-10-28。依据：V1 实施任务书、[共享工作区方案](62-multi-user-workspace-sharing-design.md)、[实现记录](63-workspace-sharing-implementation.md)、[ADR-0015](adr/0015-workspace-members-and-agent-operation-authority.md)。

> **2026-11-03 方向调整**：默认个人作用域，共享空间仅为共享而建；注册不再创建默认个人
> Workspace，首位账号不再接管已有 Workspace。所有权与空间共享分离：同一条应用/凭证可以同时
> 共享到多个共享空间，不复制资源或秘密；本文的“同空间绑定、停用/启停、应用原子转移、单归属”
> 需要按新模型重新解释，“注册即个人 Workspace”是 V1 历史行为。
> 见 [ADR-0018](adr/0018-personal-scope-and-shared-spaces.md) 和
> [默认个人作用域与共享空间模型](77-personal-scope-and-shared-spaces.md)。

本记录说明在现有 Workspace/Member/Credential/Application 机制上落实“团队共同托管凭证”的最小增量：**归属容器不变、同空间绑定、凭证可停用但不可在引用时删除、应用可原子转移归属**。没有引入跨空间共享、个人凭证临时授权、个人覆盖凭证、凭证级共享开关或审批流。V1 的“跨空间共享不引入”已被 2026-11-03 方向调整取代：共享关系成为一等模型，详见 docs/77。

## 1. 现状与差异（2026-10-28 审计）

| 领域事实 | 审计结论 | V1 处理 |
| --- | --- | --- |
| 个人区 | V1（2026-10-28）：注册即创建个人 Workspace，首位账号接管既有工作区。2026-11-03 起改为默认个人作用域，不创建/接管共享空间 | 按新模型迁移；见 [docs/77](77-personal-scope-and-shared-spaces.md) |
| 应用/凭据归属 | V1：二者各有单一非空 `workspace_id` | 新模型改为所有者 + 资源共享关系；同一应用可共享到多个空间，不复制 |
| 同空间绑定 | 插件应用的创建/换绑会解析目标空间的凭证；旧 SSH/Redis/MySQL 目标在写入时校验 `validate_local_references` | 改为所有者绑定 + 空间共享；共享空间不拥有凭证，运行时仍不向成员泄露秘密 |
| `Editor` 权限 | 可维护自己封存且未被引用的凭证、创建使用自己材料的草稿、改名称/说明；连接目标、检测、换绑、凭证状态由 Owner | 不放宽；凭证启用/停用和跨空间转移显式 Owner |
| 凭证明文导出 | 存在 Owner 可调用的 `/reveal` 接口 | **V1 关闭**：任何浏览器/Agent 都不再返回已保存秘密，改用轮换 |
| 引用保护 | 只统计旧目标表、部署凭证、proxy 和插件绑定，**漏掉 `application_credential_bindings`** | 统一引用视图，插件绑定计入并去重 |
| 凭证状态 | 无启用/停用字段 | 新增 `credentials.enabled`，停用不解除绑定 |
| 应用跨空间移动 | 不存在 | V1 新增原子归属转移；新模型另有“共享/取消共享”，不改变所有权 |
| 审计 | 控制面 `management.authorized` 记录请求；凭证揭示有专门事件 | 新增创建/更新/删除应用、凭证停用/启用/轮换/删除、双向归属转移事件 |

## 2. 服务端不变量

1. `application.workspace_id == credential.workspace_id`：创建、换绑、更新、移动、运行时解析全部重新校验，不能只在创建时检查。
2. 凭证被任一有效应用或服务端绑定引用时，删除返回 `CREDENTIAL_IN_USE`，并附带**本空间可见**的依赖应用列表；不可见资源不出现在错误里。
3. 停用凭证保留全部绑定，但新的认证解析返回 `CREDENTIAL_DISABLED`。已建立的 SSH/数据库会话不会被自动终止，也不声称上游密码已被轮换。
4. 应用操作授权、设备/Agent 授权、成员角色与空间归属分别生效；拥有应用使用权不会获得维护连接或读取秘密的能力。
5. 凭证的 `created_by`/`material_owner_id` 只用于审计与编辑边界，不产生独占删除或读取权；创建者离开空间不改变团队凭证归属。
6. 应用归属转移与全部绑定变更在同一事务提交；失败回滚，不允许“团队应用仍引用个人凭证”的中间状态。
7. 引用计数与依赖查询把“同一应用的原生目标投影 + 通用绑定”按应用去重，宁可阻止删除，也不产生悬空引用。

## 3. 权限映射

现有角色不新增。产品语义与仓库既有权限的对应关系：

- **空间管理**：Owner（邀请、角色、所有权转让、空间设置）。
- **连接维护**：Owner。创建应用、改目标/端口/协议、连接检测、换绑凭证、替换秘密、启用/停用凭证、跨空间转移均要求 Owner。`Editor` 的既有边界（自己的未引用凭证、名称/说明、草稿、连接变更提案）保持不变。
- **应用使用**：成员显式 `member_application_grants` ∩ 设备/Agent 范围 ∩ Capability/配额。Owner 身份不自动获得应用使用授权；空间管理员没有操作授权时不能经应用连接。
- **秘密读取**：任何角色都不提供。轮换是唯一恢复路径，`/reveal` 固定返回 403 且不产生成功披露审计。

`POST /workspaces/{slug}/credentials/{id}/disable|enable` 在路径授权层对 Editor/Viewer 直接拒绝，并在存储事务内再次校验 Owner；应用转移在两个工作区都要求 Owner。

## 4. API 与界面

新增：

- `GET /api/v1/workspaces/{slug}/credentials/{id}/usage`：`{ applications: [{id,name,type_id}], other_reference_count, total_references }`，任何成员可读，但只包含当前空间应用。
- `POST /api/v1/workspaces/{slug}/credentials/{id}/disable|enable`：返回更新后的摘要，含 `enabled`。
- `POST /api/v1/workspaces/{slug}/applications/{id}/move`：`{ target_workspace, credential_bindings, expected_config_version? }`，返回迁移后的应用详情。
- 删除凭证的 409 错误体新增 `details.applications` 与 `details.other_reference_count`，消息不包含秘密或不可见资源名。
- 凭证摘要新增 `enabled`；`Viewer` 列表只保留被可见应用引用的凭证，直接读取未引用凭证返回 404，避免仅靠前端隐藏。

界面：

- 凭证卡片显示“有效/已停用”，Owner 可停用/启用；停用确认明确“已有绑定保留、新认证拒绝、既有会话不自动断开”。
- 删除对话框在删除前读取 `usage`，列出依赖应用；即使弹窗信息读取失败，服务端仍会拒绝并返回依赖详情。
- 应用卡片新增 Owner 可见的“移至工作区”，弹窗强制选择目标空间中已启用的同类型凭证，并提示这是归属转移、旧授权不随应用迁移。
- 移除查看明文入口。

## 5. 兼容与迁移

- SQLite `0036_credential_status.sql`、PostgreSQL `0026_credential_status.sql` 仅新增 `enabled BIGINT NOT NULL DEFAULT 1`；存量凭证在升级后保持可用。
- 不复制、不删除、不迁移已有个人秘密；不改变既有 `workspace_id`、绑定或授权。
- 同时修复了工作区中未提交的 PostgreSQL 迁移版本重复：`0020`、`0021`、`0022` 各有两个文件，导致任何全新 PostgreSQL 数据库在 `_sqlx_migrations_pkey` 上失败。现按 SQLite 顺序重排为 `0020`–`0025`，`credential_status` 为 `0026`。该重复状态本身无法被 sqlx 成功应用，因此不需要为已成功迁移的旧库保留旧编号；若本地库曾被手工改动，请重置后重跑迁移。
- 兼容应用（`plugin_revision = legacy:*`）暂不允许跨空间移动：其原生目标表、策略表和运行入口尚不能与该事务一起安全搬迁。界面只对插件应用显示入口，API 返回可解释的 400。
- 历史异常数据（跨空间引用、悬空引用）不会被自动删除。可用只读脚本 [`scripts/audit-credential-scope.sql`](../scripts/audit-credential-scope.sql) 检测；核心查询如下：

```sql
SELECT b.application_id, b.credential_ref, a.workspace_id AS app_workspace
FROM application_credential_bindings b
JOIN applications a ON a.id = b.application_id
LEFT JOIN credentials c ON c.id = replace(b.credential_ref, 'cred_', '')
WHERE c.id IS NULL OR c.workspace_id <> a.workspace_id;
```

修复方式：先在应用所在空间创建/选择正确凭证并换绑，再处理旧凭证；不要直接改 `application_credential_bindings`。

- 回滚：旧版本不认识 `enabled` 列，但忽略它不会破坏读取；回滚前应停止新迁移产生的移动操作。若需回退数据库，恢复升级前备份，避免手工删列。应用转移不可自动反向，需按新归属重新执行一次受控转移。

## 6. 验收对照

| 编号 | 证据 |
| --- | --- |
| AC-01 | `register_open_user` 同一事务创建个人工作区；Web 首次账号用例 `first-account.test.ts`；应用创建页直接使用当前工作区 |
| AC-02/03/06/13/16 | 既有成员/授权用例 `local_members.rs`（应用操作交集、Editor 边界、连接变更 Owner 审批）；新增状态/转移用例验证 Editor/Viewer 403 |
| AC-04 | `plugin_application_api::rebinding_updates_only_the_selected_application_and_releases_the_old_reference`；原凭证保留且可删除，其他绑定不变 |
| AC-05 | Owner 维护与创建人无关：`application_move_contract` 中操作者即两个空间 Owner，非创建人逻辑无分支 |
| AC-07/12 | `plugin_application_api::rejects_unknown_types_foreign_credentials_and_unapproved_targets`；迁移时目标空间重新解析（`WorkspaceMismatch`） |
| AC-08 | 删除返回 `CREDENTIAL_IN_USE` + `details.applications`；`credential_contract` 与 HTTP 用例 |
| AC-09 | `credential_status...` 用例：停用后 `resolve_credential_by_id`/`application_secret_material` 拒绝，绑定与计数保留 |
| AC-10 | 成员移除沿用既有撤销路径；凭证/应用归属不随创建人变化（无按创建人删除逻辑） |
| AC-11 | 转移请求若仍引用源空间凭证返回 `WORKSPACE_MISMATCH`，应用仍在源空间，无半迁移 |
| AC-14 | 转移与凭证变更都持有工作区锁（`lock_workspace`）并复检；引用计数/删除在同一事务 |
| AC-15 | 凭证摘要、错误、审计不含秘密；`/reveal` 403；Web/HTTP 断言响应无固定 secret 值 |
| AC-17 | 停用只影响新认证；界面与文档明确不承诺终止既有会话 |
| AC-18 | 迁移默认 `enabled=1`，不新建个人空间、不改既有归属；`sqlite_credential_persistence...` 与成员契约回归 |

验证命令与结果：

- `cargo test -p veilway-domain -p veilway-persistence -p veilway-mcp -p veilway-app-host -p veilway-transport --locked`：248 通过，0 失败，67 个环境专项默认忽略。
- `cargo test -p veilway-server --test plugin_application_api`：4 通过；`--test credentials_unified`：10 通过。
- PostgreSQL 专项（Docker）：凭证契约与账号初始化/材料归属契约各 1 项通过；迁移编号重排后 `_sqlx_migrations` 正常推进。
- `cargo clippy --workspace --all-targets --locked -- -D warnings`、`cargo fmt --all -- --check`：通过。
- Web：`npm test` 118 通过；`npm run typecheck`、`npm run lint`、`npm run format:check`、`npm run build` 通过。
- 全量 `cargo test --workspace` 仍可能命中与本变更无关的环境用例：macOS 上 redis 插件的自定义 TLS 用例因 egress 无法解析 `localhost` 而失败；mysql agent 与 plugin 容器用例在整机高并发下偶发端口/时序失败，单独运行对应包时通过。未将其计为本次通过证据。

## 7. V1 明确不做

- 应用/凭证同时归属多个空间；
- 个人凭证借给团队应用并单独撤销；
- 每人覆盖凭证、凭证级“共享给空间”开关；
- 审批引擎或新 RBAC；
- 浏览器/Agent 导出已保存秘密；
- 兼容应用、部署凭证（ACR）与 proxy 规则的跨空间转移。

## 8. 已知限制

- 具有连接维护权限的 Owner 仍可通过修改目标地址间接使用已绑定凭证；V1 依靠 Owner 边界、目标校验、上游最小权限和审计降低风险，不声称杜绝。
- 停用不会自动轮换上游密码或撤销上游令牌，也不会终止既有会话；需要独立的上游操作。
- 依赖列表按当前空间权限裁剪；未来若引入不可见引用，只返回计数提示。
- 兼容应用迁移到插件后仍保留原生投影；引用统计按应用去重，但 `legacy_kind` 数据在彻底退役前继续存在。


## 2026-11-02：应用与凭证一起转移

> **2026-11-03 说明**：本节是 V1 的归属转移。新模型下“共享到空间”不改变所有权，也不移动/复制
> 凭证；转移只用于改变所有者。见 [docs/77](77-personal-scope-and-shared-spaces.md)。

按产品交互调整，跨工作区移动默认启用“随应用一起移动凭证”。本节取代上文“凭证必须预先在目标空间存在”的默认界面规则；原来的显式换绑方式仍可使用。

- API 新增 `carry_credentials: true`，此时不得同时提交替代绑定；服务端从应用当前绑定读取凭证，不接受客户端指定源秘密或第三方凭证。
- 独占凭证在同一事务中转移归属；若还被其他应用或规则引用，则在目标空间创建独立副本，保留源连接。重复别名指向同一凭证时只复制一次。
- 同名目标凭证不会被覆盖或自动复用，新凭证名称添加序号并保持 80 字节上限。
- 应用、绑定、凭证和旧授权清理整体提交或回滚；事务内复查双工作区 Owner、配置版本及凭证启用状态。
- 秘密始终保存在服务端，复制使用已加密的材料；响应及审计不返回密码、私钥或密文。双工作区记录凭证转移事件。
- 验证覆盖空目标工作区、共用凭证、多别名去重、中文长名称冲突、停用凭证、权限、版本冲突及回滚。

本次验证：`application_move_contract` 8 项、`plugin_application_api` 5 项、前端 `applications.test.ts` 与 `plugin-applications.test.ts` 31 项全部通过；`cargo check -p veilway-transport`、前端 ESLint、类型检查及生产构建通过。浏览器以模拟空目标工作区检查桌面与手机布局，确认默认携带凭证时移动按钮可用；未对用户的真实应用执行转移。
