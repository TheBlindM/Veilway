# 所有权与共享数据模型（SS-02）

> PostgreSQL 控制面存储相关段落已过时，见 [ADR-0023](adr/0023-sqlite-storage-and-proxy-boundary.md)。当前只维护 SQLite；旧 PostgreSQL 迁移、测试和部署记录不是当前支持承诺或待办。上游 PostgreSQL 应用代理不受影响。

> 2026-11-06：本文保留为历史设计。现行权限与共享模型以 [ADR-0019](adr/0019-simple-shared-space-permissions.md) 为准：成员使用整个应用，编辑者直接维护连接，无逐操作授权、操作子集或 SSH 审批兼容路径。

日期：2026-11-03。状态：**数据模型方向已定；SS-02 schema/迁移、共享仓库、share API 与控制台共享 UI 已落地；共享执行、浏览器 E2E 与最终迁移待完成**。

本文件落实 [默认个人作用域与共享空间模型](77-personal-scope-and-shared-spaces.md) 的 SS-02：
应用、凭证等资源由用户拥有；共享空间通过**独立共享关系**引用资源；同一条资源可以同时共享到
多个共享空间，不复制资源或秘密。决策背景见 [ADR-0018](adr/0018-personal-scope-and-shared-spaces.md)。

## 1. 已定决策

1. **资源所有者是 User，不是 Workspace。** 不创建隐藏个人 Workspace，也不复用 `workspace_id`
   表示个人归属。
2. **共享空间保留现有 workspace/成员表作为内部实现**，但语义是共享空间；它不拥有应用/凭证。
3. **共享是一等关系。** 同一应用/凭证可以同时共享到多个共享空间；共享不复制资源、不转移所有权。
4. **凭证默认随应用生效，不独立复制。** 应用所有者绑定凭据；空间成员通过应用使用凭据，
   看不到、也不能改绑。独立共享凭证留给后续扩展。
5. **共享空间角色不等于资源管理权。** 空间 Owner 管理成员/邀请和该空间的共享关系；应用/凭证的
   配置、凭据、删除仍由资源所有者控制。空间 Owner 可以移除共享，但不能编辑资源或读取秘密。
6. **共享关系可以限定操作集合。** 应用共享到空间时，资源所有者选择暴露的 operation 子集；
   空间成员的 `member_application_grants` 再在该子集内授权，执行仍需设备/Capability/配额。
7. **分组、设备、审计、Capability 都要区分所有者与空间上下文。** 不是单归属迁移。

## 1.1 WeKnora 对照

WeKnora 的三层模型是 **User → Tenant（资源归属工作空间）→ Organization（跨工作空间共享层）**：

- 知识库/Agent 的 `TenantID` 是来源归属；分享记录保存 `SourceTenantID`、
  `OrganizationID`、`SharedByUserID`、`Permission`，资源本身不复制、不迁移。
- 接收方通过组织看到同一资源；有效权限按
  `min(share.Permission, 接收方 Tenant 的 org 角色, 调用者 Tenant 角色上限)` 计算。
- 同一资源可经多个组织共享；列表计算取各路径最高值，但每次执行仍按来源资源和实际授权解析。
- 分享管理：来源 Tenant 的 Owner/Admin 或原分享人可管理；接收方组织管理员可撤销或降低权限，
  不能提高到超过来源分享；来源 Tenant 退出组织后，分享失效，读取路径仍复核来源成员关系。
- `Caller`（认证身份与角色）与 `ExecutionTenant`（资源执行空间）分离；切换执行空间不授予权限，
  KB grant 不能把一次读解析铸成写授权。
- 组织成员是 **Tenant 级**，不是 User 级；组织有固定 owning tenant，避免 owner 用户切换空间后
  组织失去归属。

对 Veilway 的取舍：

- **采用**：资源所有者 + 独立 share 记录；共享不复制；来源所有者控制分享；接收空间管理员只能
  撤销/降级、不能越权提升；执行时重新校验来源成员与 share；Caller 与资源所有者/执行上下文分离。
- **采用**：同一资源可同时进入多个共享空间；每个空间是独立授权路径。
- **不采用**：WeKnora 默认给每个用户一个 Tenant/工作空间。Veilway 默认是个人作用域，不显示空间。
- **不采用**：Organization 成员按整个 Tenant 计算。Veilway 的共享空间成员直接是 User，权限按
  当前用户计算，不引入“代表空间”。
- **调整**：WeKnora 列表跨多路径取最高权限；Veilway 的一次执行必须绑定一个明确的个人或共享空间
  上下文，不隐式合并多个空间；UI 可以展示“在哪些空间可用/最高权限”，但执行授权按所选空间计算。
- **调整**：WeKnora 使用 viewer/editor/admin 资源权限；Veilway 应用以 operation 暴露，share 使用
  operation 子集，空间角色和成员授权继续封顶。需要时可加粗粒度 permission，但不能替代 operation。

## 2. 核心表结构

以下是语义草稿，列名和迁移文件名在实施时可以调整，但关系必须保持。

### 2.1 资源所有权

```sql
-- 应用：不再有 workspace_id
applications (
  id, owner_user_id REFERENCES local_users(id),
  name, plugin_id, type_id, plugin_revision,
  config_schema_version, config, operations, policy,
  config_version, connection_state, legacy_kind,
  created_by, created_at, updated_at,
  UNIQUE(owner_user_id, name)
)

-- 凭证：不再有 workspace_id
credentials (
  id, owner_user_id REFERENCES local_users(id),
  name, kind, encrypted_payload, nonce, description,
  created_by, created_at, updated_at, material_owner_id, enabled,
  UNIQUE(owner_user_id, name)
)
```

规则：

- 应用只能绑定同一 `owner_user_id` 的凭证；创建、换绑、转移和运行时都重新校验。
- 资源所有者可以同时拥有个人应用和共享到多个空间的应用。
- 应用名称只在所有者范围内唯一；不同所有者可以在同一空间展示同名应用，UI 必须能区分。

### 2.2 应用共享关系

```sql
application_shares (
  id,
  application_id REFERENCES applications(id) ON DELETE CASCADE,
  workspace_id REFERENCES workspaces(id) ON DELETE CASCADE,
  shared_by REFERENCES local_users(id),
  operations TEXT NOT NULL,       -- JSON: 暴露给该空间的 operation 子集
  created_at,
  UNIQUE(application_id, workspace_id)
)
```

规则：

- 只有应用所有者可以创建/撤销共享；共享到新空间时默认暴露当前应用 operations，可收窄。
- 应用所有者必须是目标共享空间的有效成员（至少 Editor；Owner 也可），不能把应用强行塞入
  自己不属于的空间。执行时重新校验来源所有者仍是该空间有效成员；所有者被移除/离开后，
  该空间中的共享失效，不能继续凭旧 share 行访问。
- 空间 Owner 可以移除该空间中的共享（撤销空间访问），也可以在不超出原 share 的前提下降低
  operation 子集；不能提高、不能编辑应用或读取凭证。
- 删除应用或空间时，相关共享行级联删除；删除一个共享不影响其他空间。
- 空间内成员授权必须引用共享关系及其 operation 子集；不能授权未共享的 operation。
- 一次执行必须绑定一个明确的个人/共享空间上下文和一条有效 share；不把同一应用在多个空间的
  授权隐式合并。列表可以展示“在哪些空间可用”，执行按所选空间计算。
- 应用所有者变更（所有权转移）时，已有 share 必须重新校验新所有者是否为目标空间成员；
  新所有者不是成员时 share 失效，不能静默继承。

### 2.3 凭证与共享

第一版不建独立的 `credential_shares` 表：

- 凭证属于应用所有者；共享应用时，空间成员只通过应用使用绑定的凭证。
- 凭证轮换对所有共享空间同时生效。
- 空间 Owner/成员不能查看、改绑或删除凭证。
- 若后续需要独立共享凭证，再增加 `credential_shares(credential_id, workspace_id, ...)`，
  并明确“共享凭证能否被空间成员绑定到其他应用”的边界；不在本切片偷跑。

### 2.4 成员授权与 Capability

```sql
member_application_grants (
  workspace_id REFERENCES workspaces(id),
  user_id REFERENCES local_users(id),
  application_id REFERENCES applications(id),
  operations TEXT NOT NULL,
  PRIMARY KEY(workspace_id, user_id, application_id)
)
```

规则：

- 默认按角色授权：Owner/Editor 默认可使用该空间内应用已共享的 operation；Viewer 默认只读，
  并继续禁止 `ssh.exec`。`member_application_grants` 不再是执行前置，只作为可选收窄限制。
- 授权只对“该应用已共享到该空间”成立；显式授权的 operation 必须是 `application_shares.operations` 的子集。
- Agent 接入（设备配对）选择可访问应用时，Core 自动创建对应的 Capability；用户不需要在空间设置里
  再手工配置一遍能力授权。Capability 仍是执行准入的一层，但不是业务配置项。
- Agent Capability 增加所有者/空间上下文：个人执行 `space_id IS NULL`；空间执行 `space_id` 非空，
  且应用必须已共享到该空间，operating device 属于当前用户并在空间范围有效。
- 执行交集：空间成员与角色默认范围 ∩ 共享 operation 子集 ∩ 可选成员收窄 ∩ 设备/Agent 范围
  ∩ 应用策略 ∩ Capability/配额。

### 2.4a 访问解析（Caller 与资源所有者分离）

每次应用访问先固定不可被请求覆盖的认证主体，再解析资源所有者/共享空间：

```text
Caller = 已认证用户 + 设备/Agent + 当前个人或共享空间上下文
Resource = 应用（owner_user_id，可能有多个 shares）
Grant = 选定的 share.operations
      ∩ member_application_grants.operations（共享空间）
      ∩ 空间角色上限
      ∩ 应用 policy/operations
      ∩ 设备/Agent 范围
      ∩ Capability/配额
```

规则：

- 切换“当前共享空间”只改变浏览/执行上下文，不改变 Caller 的身份、角色或资源所有权。
- 资源所有者执行自己的应用时走个人上下文；同一应用通过共享空间执行时走该空间的 share 和授权，
  不能复用个人 owner 权限绕过空间角色/成员授权。
- 访问共享应用时必须重新确认：share 存在、来源所有者仍是空间有效成员、空间成员有效、
  成员授权包含 operation、设备/Agent 范围和 Capability 有效；任一项失效即拒绝，不依赖旧缓存。
- 一次读授权不能生成写授权；一次空间 A 的授权不能用于空间 B。共享应用的执行必须携带明确的
  `space_id`（个人执行为空）和 `application_id`。

### 2.5 设备与审计

```sql
agent_installations (
  id, owner_user_id REFERENCES local_users(id),
  workspace_id NULL,              -- 兼容/默认空间，不作为唯一归属
  record, ...
)
installation_space_access (      -- 设备可在哪些共享空间使用；可按需简化
  installation_id, workspace_id, allowed, created_at
)
audit_events (
  id, owner_user_id NULL, space_id NULL, workspace_id NULL, ...
)
```

规则：

- 设备属于用户；共享空间访问由用户成员关系 + 设备空间授权共同决定。
- 审计同时记录资源所有者、执行用户、设备、空间上下文（个人使用为空）和应用/操作。
- 同一条应用在 A/B 空间被使用，审计必须能按空间筛选并区分；不得把空间上下文写入秘密字段。
- 旧 `workspace_id` 列保留为兼容/历史字段，不能继续当作资源唯一归属。

### 2.6 分组、原生目标与插件绑定

- `application_groups` 改为用户拥有（`owner_user_id`），个人分组不自动共享到空间；共享空间视图
  默认按应用列表呈现，是否支持空间级分组留给 SS-08。
- 旧 `ssh_targets`/`mysql_targets`/`redis_targets` 与插件应用一样，增加 `owner_user_id` 和
  对应共享表；在统一应用模型完成前，它们通过兼容投影参与共享，不得复制凭证。
- `workspace_plugin_bindings` 需要区分“用户个人插件绑定”和“共享空间插件绑定”；共享空间绑定
  只影响该空间的资源可见性，不改变应用所有权。

## 3. 授权与生命周期

| 动作 | 允许者 | 结果 |
|---|---|---|
| 创建应用/凭证 | 已认证用户 | `owner_user_id` = 当前用户 |
| 共享应用到空间 | 应用所有者且为目标空间成员 | 新增 `application_shares`；不复制 |
| 取消共享 | 应用所有者；空间 Owner 可从空间移除 | 删除对应共享；其他空间不受影响 |
| 降低共享操作 | 应用所有者；空间 Owner 可在原 share 内降低 | 不能提高到超过来源 share；不能编辑应用/读取凭证 |
| 修改应用/凭证 | 应用/凭证所有者 | 所有空间共享同时看到新配置/轮换 |
| 授予成员操作 | 空间 Owner/Editor（受角色规则） | 仅在共享 operation 子集内授权 |
| 移除成员 | 空间 Owner | 撤销该空间授权、设备/会话/Capability，不影响其他空间 |
| 应用所有者离开/被移出空间 | 空间 Owner 或用户自己离开 | 该空间中的 share 失效/撤销；应用仍在个人作用域和其他空间 |
| 转移所有权 | 应用所有者与接收方规则 | 改 `owner_user_id`；新所有者必须是目标空间成员，否则 share 失效 |
| 删除应用 | 应用所有者 | 删除应用、绑定和全部共享 |
| 删除空间 | 空间 Owner | 删除空间、成员、共享；不删除应用 |

## 3.1 首版 schema 落地（2026-11-03）

- SQLite：`0038_ownership_and_application_shares.sql`
- PostgreSQL：`0028_ownership_and_application_shares.sql`
- 已新增 `applications/credentials/ssh_targets/mysql_targets/redis_targets/application_groups.owner_user_id`
  （nullable，回填为当前 workspace 的 active owner；无 owner 保持 NULL，等待显式处理）
- 已新增 `application_shares`，同应用同空间唯一，删除应用/空间级联删除共享
- 旧 `workspace_id` 和旧唯一约束暂时保留，避免与尚未切换的仓库/API 冲突；后续 SS-03/05/09
  切换读写后再移除旧列、增加 `UNIQUE(owner_user_id, name)` 等最终约束
- 已通过 SQLite 契约测试：`ownership_shares_contract`（owner 列、share 唯一性、删除应用级联）
- 2026-11-05 已在运行中的 `.scratch/dev/veilway.db` 应用 0038：13/13 应用、9/9 凭证回填 owner，
  `application_shares` 创建成功；8088 已用包含 owner/share API 与控制台共享 UI 的新二进制重启
- PostgreSQL 迁移文件与 SQLite 并行维护；本地无 Docker，尚未执行真实 PG 迁移验收

## 3.2 仓库/API 首版接线（2026-11-04）

- `Application` 增加 `owner_user_id`；创建应用时从当前用户写入，旧兼容投影使用创建人
- `create_credential` 写入 `owner_user_id`；应用转移复制凭证时保留 owner
- 仓库新增：
  - `application_owner`
  - `create_application_share`：校验应用所有者、目标空间 Editor+、operations 非空且是应用
    operations 的子集；同应用/空间唯一
  - `list_application_shares` / `list_application_shares_in_workspace`
  - `delete_application_share`：校验路径中的 application/workspace 与 share 一致，应用所有者或
    目标空间 Owner 可删除
- `list_applications` 和 `get_application` 现在也会解析通过 share 进入当前空间的同一应用；
  应用仍保留来源 `workspace_id` 用于凭证解析；目标空间只看到 share 暴露的 operation 子集
- 新增 `visible_application_operations`/内部 helper；成员授权、设备授权、Agent 执行和
  `applications.list/describe` 都以 share operation 子集封顶，目标空间不能授权或执行未暴露的 operation
- 默认授权改为按角色：Owner/Editor 默认可使用空间内应用已共享的 operation；Viewer 默认只读并
  禁止 `ssh.exec`；`member_application_grants` 仅保留为可选收窄。设备配对选择应用时自动创建
  Capability，用户不再需要手工配置能力授权
- 空间 Owner 可完整编辑共享应用；Editor 可创建、改名、改 policy、删除，但不能修改共享应用的
  `config`、`credential_bindings` 或 `network_bindings`。非应用所有者的敏感连接/凭据变更仍拒绝，
  避免把原所有者凭据重定向到新的上游
- 共享应用更新使用来源 `workspace_id` 解析凭据，而不是目标空间；`set_policy` / delete 也使用来源归属
- share 管理走单独路径
- HTTP：
  - `GET/POST /api/v1/workspaces/{slug}/applications/{id}/shares`
  - `DELETE /api/v1/workspaces/{slug}/applications/{id}/shares/{share}`
  - `POST` body `{"operations": ["..."]}`；共享列表按应用所有者或目标空间 Owner 过滤
- 前端 API client 增加 `ApplicationShare`、`listApplicationShares`、`createApplicationShare`、
  `deleteApplicationShare`
- 控制台在应用卡片上为应用所有者显示“Share”：`ApplicationShareModal` 列出已有共享空间，
  选择目标空间与 operation 子集创建共享，也支持移除；目标空间只显示当前用户为 Owner/Editor
  且尚未共享的空间
- 布局调整（2026-11-05）：
  - 移除左上角全局工作区切换器；内部仍用个人 workspace 作为兼容作用域
  - 应用页增加作用域筛选：`个人` + 其他共享空间；默认个人
  - 导航 `Workspaces` 改为 `Shared spaces`
  - 凭证页保持个人作用域（进入时切回内部个人 space），不提供空间筛选
  - 每张凭证新增 `Usage`：显示依赖应用、每个应用已共享到的空间，以及其他服务端引用；
    `credential_usage` 的应用条目增加 `shared_spaces`
  - 访问记录页增加 `个人 / 共享空间` 作用域筛选

验证：

- `application_share_contract`：所有者控制、Editor 目标空间、operation 子集、重复冲突、
  应用所有者/空间 Owner 删除、非所有者拒绝、共享应用在目标空间列表/get 可见、列表只显示
  share 子集、超出子集的成员授权被拒绝
- `device_enrollment_contract` 10 项通过：Owner/Editor 角色默认 operation、Viewer 默认只读并
  排除 `ssh.exec`、显式成员 grant 仅作收窄、设备配对/撤销仍实时生效
- `application_move_contract` 8 项通过
- `ownership_shares_contract`、`database_contract`、`repository_contract`、domain lib 通过
- `veilway-transport --test http_api` 100 passed / 7 ignored
- Web `typecheck` / `lint` / `format:check` / `build` 通过，127 项单测通过（含共享弹窗列表/移除）
- HTTP 插件 e2e 新增 `a_shared_application_executes_for_an_agent_in_the_target_space`：
  应用共享到目标空间后，通过真实设备配对（start/approve/poll）取得安装记录、Capability 和
  成员授权，再经 MCP gateway 的 `applications.invoke` 调用真实 HTTP 插件执行 `http.request`；
  上游收到源空间凭据，结果不含 secret。这覆盖了 MCP gateway + 真实设备配对 + application backend
  + 插件执行的共享应用链路。
- Capability 表单已从共享空间详情移出，迁到 Agent 连接页（`/agents`）的“Capabilities”卡片，
  定位为设备配对/角色默认访问之外的可选收窄与配额；空间详情只保留设备入口、凭证和代理规则。
  对应 20 项单测与 2 项浏览器用例（配额、撤销/历史）已改挂新组件并通过；浏览器运行使用本机
  缓存 Chromium，Playwright 期望的 1243 版本尚未安装
- `shared_application_space_editor_can_rename_and_set_policy_but_not_connection_or_credentials`
  已覆盖共享应用编辑的 HTTP 端点：应用所有者通过 share API 将官方插件应用共享到目标空间后，
  目标空间 Editor 可在列表/详情中看到同一应用，改名和改 policy 成功；改 `config`、
  `credential_bindings`、`network_bindings` 均返回 403；Editor 访问来源空间被拒绝
- 尚未运行：真实 HTTP share 端点端到端（完整登录/共享/执行/撤销链路）、控制台真实浏览器 E2E、PG 迁移

## 4. 迁移轮廓（SS-09）

迁移不以“成本最低”为目标，以归属正确为准：

1. 为资源增加 `owner_user_id`；旧 Workspace 的 Owner 作为该 Workspace 内资源的所有者候选。
2. 多成员 Workspace：转为共享空间；为其中资源创建 `application_shares`/兼容共享，保留原成员
   和授权；应用/凭证不再挂 `workspace_id`。
3. 单成员 Workspace：按产品决定转换为个人资源（不保留可见空间）或保留为共享空间；不能静默
   变成默认个人空间。
4. 旧设备、Capability、审计、分组、插件绑定补充所有者/空间上下文；历史记录保留原 `workspace_id`
   作为历史字段，不伪造归属。
5. 无 Owner 的旧 Workspace、找不到所有者的资源，由平台管理员显式指定；禁止自动分给首位注册者。
6. 迁移不得复制秘密；凭证所有者与应用所有者不一致时阻止迁移并报告，由管理员解决。

## 5. 验收

- 同一应用共享到 A/B 两个空间；取消 A 后 B 和个人使用仍正常。
- 应用/凭证只有一份记录；数据库无资源副本，轮换一次对所有空间生效。
- 空间 Owner 不能编辑非自己拥有的应用或读取其凭证；只能移除共享/成员。
- 成员授权不能超出共享 operation 子集；A 空间的授权不泄漏到 B。
- 应用所有者必须是目标空间成员；非成员不能把应用共享进空间；所有者被移出空间后 share 失效。
- 空间 Owner 可以移除/降低 share，但不能把它提高到超过来源 share，也不能读取凭证。
- 同一应用在 A/B 两个空间同时可用；A 空间授权/执行上下文不能用于 B 空间。
- 删除应用/空间/共享/成员后，相关授权、设备、Capability 和会话按规则失效。
- 旧数据升级后所有资源有明确所有者，共享关系可重建，秘密不复制、不丢失。

## 6. 未决

- 共享空间本身是否可以作为资源所有者（团队所有资源）；第一版建议只允许 User。
- 是否支持独立共享凭证，以及共享后能否被其他成员绑定。
- 共享空间是否支持自己的应用分组；第一版建议个人分组 + 空间平铺列表。
- 设备访问多个空间时是否需要逐设备逐空间授权，还是只依赖用户成员关系。
- 应用所有者离开空间或账号停用时，已共享应用是自动撤销、保留只读还是转移。
