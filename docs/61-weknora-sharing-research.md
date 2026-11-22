# WeKnora 多用户、工作空间与共享空间调研

调研日期：2026-10-14。范围：腾讯官方开源仓库 `Tencent/WeKnora` 的身份、工作空间、组织共享、成员邀请与授权实现，用于 Veilway 多用户/共享工作区设计参考。本文没有修改或运行 WeKnora，也没有安装其依赖；结论来自官方文档和固定版本源码的静态阅读，不等同于端到端安全测试。

> **2026-11-03 采用情况**：Veilway 采用 WeKnora 的“资源保留来源归属 + 独立 share 记录 + 接收方只可撤销/降级”
> 共享模式，但不采用其“每个用户默认一个 Tenant/工作空间”。WeKnora 的 Organization 对应 Veilway 的
> 共享空间，Tenant 的来源归属对应 Veilway 的用户所有权。逐项对照见
> [所有权与共享数据模型](78-ownership-and-sharing-data-model.md#11-weknora-对照)。

## 1. 版本与依据

读取官方 GitHub `main` 时，HEAD 为 **`6c3730a6adfd9e77e3472c3f0e3d10fcd805bda6`**，提交时间 **2026-10-14 08:13:44 UTC / 16:13:44 中国时间**，提交说明为文档锚点导航修复。后文所有 WeKnora 源码链接固定到这个 SHA，避免后续主分支修改导致结论漂移。[官方提交](https://github.com/Tencent/WeKnora/commit/6c3730a6adfd9e77e3472c3f0e3d10fcd805bda6)、[官方提交 API](https://api.github.com/repos/Tencent/WeKnora/commits/6c3730a6adfd9e77e3472c3f0e3d10fcd805bda6)

搜索结果中出现的旧 `docs/RBAC说明.md`、`docs/api/organization.md` **在该 HEAD 中已不存在**，因此没有把历史版本的 API 文档当成当前合同。当前官方参考主要位于 [website-docs/03-features/01-tenant-auth.md](https://github.com/Tencent/WeKnora/blob/6c3730a6adfd9e77e3472c3f0e3d10fcd805bda6/website-docs/03-features/01-tenant-auth.md)，API 以路由、handler、service 和类型交叉核对。可查看 [当前 docs 目录](https://github.com/Tencent/WeKnora/tree/6c3730a6adfd9e77e3472c3f0e3d10fcd805bda6/docs)。

下文标记：**已实现**指当前源码有相应路径；**说明**指文档或注释表达的设计意图；**静态风险**指阅读中发现的不一致，未通过运行外部项目验证；**建议**是针对 Veilway 的设计选择，不能归因于 WeKnora。

## 2. 三层模型：User、Tenant、Organization

**已实现：Tenant 就是工作空间，Organization 是跨工作空间共享层。** 用户通过 `TenantMember(user_id, tenant_id, role, status)` 属于一个或多个工作空间，每个成员关系有自己的角色。`User.TenantID` 是兼容性的默认/首空间指针，不是用户全部工作空间的集合；请求的激活空间另由 JWT、`X-Tenant-ID` 和成员关系解析。[成员模型](https://github.com/Tencent/WeKnora/blob/6c3730a6adfd9e77e3472c3f0e3d10fcd805bda6/internal/types/tenant_member.go#L80-L121)、[激活空间解析](https://github.com/Tencent/WeKnora/blob/6c3730a6adfd9e77e3472c3f0e3d10fcd805bda6/internal/middleware/auth.go#L269-L337)

**已实现：组织成员是整个工作空间。** `OrganizationTenantMember` 以 `(organization_id, tenant_id)` 唯一定位，`representative_user_id` 只用于展示/审计，不参与权限判断。用户接受团队空间邀请与团队空间加入组织是不同操作；加入组织后，同空间其他用户也能消费组织共享，但仍受自己空间角色限制。[组织成员模型](https://github.com/Tencent/WeKnora/blob/6c3730a6adfd9e77e3472c3f0e3d10fcd805bda6/internal/types/organization.go#L109-L131)、[共享权限计算](https://github.com/Tencent/WeKnora/blob/6c3730a6adfd9e77e3472c3f0e3d10fcd805bda6/internal/application/service/kbshare.go#L481-L514)

```mermaid
flowchart LR
    U[User] -->|TenantMember: 用户的空间角色| T1[Tenant A / 工作空间]
    U -->|独立成员关系| T2[Tenant B / 工作空间]
    T1 -->|OrganizationTenantMember| O[Organization / 共享空间]
    T2 -->|OrganizationTenantMember| O
    KB[KB 或 Agent: 来源 Tenant 拥有] -->|Share: 授权记录| O
```

**已实现：这是一次从用户共享到工作空间共享的迁移。** `000043` 创建 `tenant_members`，为旧用户回填角色和 KB 创建者；`000045` 把组织成员从 `(org,user)` 收敛为 `(org,tenant)`，相同空间旧组织角色冲突时取最高角色、最早加入者为代表用户，并保留旧表用于回退。这不是可以无影响复制的数据迁移：取最高角色可能扩大原有可见性。`000046` 又固定 `owner_tenant_id`，避免 owner 用户切换默认空间后改变组织所有者。[RBAC 迁移](https://github.com/Tencent/WeKnora/blob/6c3730a6adfd9e77e3472c3f0e3d10fcd805bda6/migrations/versioned/000043_tenant_rbac.up.sql)、[组织成员迁移](https://github.com/Tencent/WeKnora/blob/6c3730a6adfd9e77e3472c3f0e3d10fcd805bda6/migrations/versioned/000045_org_tenant_members.up.sql)、[组织所有者迁移](https://github.com/Tencent/WeKnora/blob/6c3730a6adfd9e77e3472c3f0e3d10fcd805bda6/migrations/versioned/000046_org_owner_tenant_id.up.sql)

## 3. 两套成员角色，另加资源共享权限

### 工作空间成员角色

| 角色 | 当前设计含义 | 关键限制 |
| --- | --- | --- |
| `owner` | 最高空间角色 | 管理 API Key、删除空间、调整成员/Owner |
| `admin` | 基础设施和空间资源管理 | 当前成员增删、改角色、发邀请路由仍要求 Owner |
| `contributor` | 创建 KB/Agent，管理自己创建的资源 | 不能仅凭该角色修改他人的资源 |
| `viewer` | 浏览、提问；可运行允许 Viewer 使用的 Agent | 不能创建 KB/Agent；只读意图存在下文静态风险 |

角色等级为 Owner 40 / Admin 30 / Contributor 20 / Viewer 10。成员只有 `active` 才参与正常认证；`invited`、`suspended` 不等价于 active。[角色与状态](https://github.com/Tencent/WeKnora/blob/6c3730a6adfd9e77e3472c3f0e3d10fcd805bda6/internal/types/tenant_member.go#L9-L78)、[认证读取当前成员关系](https://github.com/Tencent/WeKnora/blob/6c3730a6adfd9e77e3472c3f0e3d10fcd805bda6/internal/middleware/auth.go#L752-L767)

**已实现：成员列表 Viewer+，成员写操作和邀请写操作 Owner+，自行离开 Viewer+。** 这比类型注释中的“Admin manages users”更严格。必须从实际路由推导 UI 权限，不能只从角色名字推导。[空间成员与邀请路由](https://github.com/Tencent/WeKnora/blob/6c3730a6adfd9e77e3472c3f0e3d10fcd805bda6/internal/router/routes_auth_tenant.go#L105-L137)

### 组织成员角色与共享权限

组织角色 `admin > editor > viewer` 属于 **Tenant 在 Organization 中的角色**：admin 治理组织，editor 可分享并编辑允许编辑的 KB 内容，viewer 浏览/检索。共享记录 `Permission` 也使用这个枚举，但它是来源空间授予整个组织的资源权限上限，不能与用户空间角色混为一谈。[组织角色](https://github.com/Tencent/WeKnora/blob/6c3730a6adfd9e77e3472c3f0e3d10fcd805bda6/internal/types/organization.go#L9-L58)、[分享字段](https://github.com/Tencent/WeKnora/blob/6c3730a6adfd9e77e3472c3f0e3d10fcd805bda6/internal/types/organization.go#L196-L253)

**已实现：KB 的后端允许 viewer/editor/admin；前端主要展示“只读/可编辑”两档。** `permission.IsValid()` 接受三档；KB 分享设置的可选项为 viewer/editor。admin 共享仍有实质作用：接收空间改 KB 设置需要 admin 级共享，editor 只编辑内容，且任何跨空间接收方都不能变更来源 KB 的存储绑定。[KB 分享校验](https://github.com/Tencent/WeKnora/blob/6c3730a6adfd9e77e3472c3f0e3d10fcd805bda6/internal/application/service/kbshare.go#L79-L120)、[两档 UI](https://github.com/Tencent/WeKnora/blob/6c3730a6adfd9e77e3472c3f0e3d10fcd805bda6/frontend/src/views/knowledge/settings/KBShareSettings.vue#L103-L114)、[设置与内容区分](https://github.com/Tencent/WeKnora/blob/6c3730a6adfd9e77e3472c3f0e3d10fcd805bda6/internal/handler/initialization.go#L459-L473)、[存储绑定限制](https://github.com/Tencent/WeKnora/blob/6c3730a6adfd9e77e3472c3f0e3d10fcd805bda6/internal/handler/initialization.go#L376-L386)

**已实现：Agent 当前只能只读共享。** 类型虽同样使用 `OrgMemberRole`，但 `ShareAgent` 无条件将传入 permission 改为 viewer，重复分享也强制写 viewer；前端只有只读标签，没有编辑权限选择。不能因为 DTO 同形就宣称已有 Agent 可编辑共享。[Agent 强制 viewer](https://github.com/Tencent/WeKnora/blob/6c3730a6adfd9e77e3472c3f0e3d10fcd805bda6/internal/application/service/agent_share.go#L238-L264)、[Agent 只读标签](https://github.com/Tencent/WeKnora/blob/6c3730a6adfd9e77e3472c3f0e3d10fcd805bda6/frontend/src/components/AgentShareSettings.vue#L97-L101)

## 4. 三条邀请链路不能混用

### A. 工作空间定向邀请：加入既有用户

Owner 向现有用户发邀请，记录绑定 `invitee_user_id`、目标 tenant 和待授予角色。接受时 service 验证调用者正是 invitee、状态 pending、未过期；之后创建 active `tenant_members`。接口 `/me/invitations/:inv_id/accept` 与 decline 位于本人收件箱。邀请状态转换和成员创建不是同一个事务，源码明确说明了失败/重试和重复成员处理，不能描述成一次完全原子开户。[定向邀请创建/接受](https://github.com/Tencent/WeKnora/blob/6c3730a6adfd9e77e3472c3f0e3d10fcd805bda6/internal/application/service/tenant_invitation.go#L143-L268)、[收件箱路由](https://github.com/Tencent/WeKnora/blob/6c3730a6adfd9e77e3472c3f0e3d10fcd805bda6/internal/router/routes_auth_tenant.go#L164-L175)

**说明/已实现入口：** `tenant.auto_accept_invitation` 默认 false 时等待确认，true 时现有用户可直接加入。前端根据能力提示选择确认流程；这不是未登录匿名访问。[官方说明](https://github.com/Tencent/WeKnora/blob/6c3730a6adfd9e77e3472c3f0e3d10fcd805bda6/website-docs/03-features/01-tenant-auth.md#L138-L142)、[前端流程](https://github.com/Tencent/WeKnora/blob/6c3730a6adfd9e77e3472c3f0e3d10fcd805bda6/frontend/src/views/settings/TenantMembers.vue#L1294-L1339)

### B. 工作空间共享邀请链接：持 token 的人加入

Owner 创建 `POST /tenants/:id/invite-links`；同样使用 `tenant_invitations`，但 `InviteeUserID` 为空。token 来自 32 字节随机数，默认有效期 7 天（TTL 可配置）。链接可多人使用：成功接受不会将链接转成 accepted，仅累计 `AcceptedCount`；已有成员再次接受返回既有关系，不覆盖原角色。过期/撤销后不能继续加入。**撤销邀请链接阻止后续加入，不会自动移除已经接受的人。** 后者由链接接受只创建独立成员关系、撤销仅更改邀请状态可直接推导。[随机 token 与链接创建](https://github.com/Tencent/WeKnora/blob/6c3730a6adfd9e77e3472c3f0e3d10fcd805bda6/internal/application/service/tenant_invitation.go#L485-L547)、[多人接受与幂等](https://github.com/Tencent/WeKnora/blob/6c3730a6adfd9e77e3472c3f0e3d10fcd805bda6/internal/application/service/tenant_invitation.go#L549-L631)、[撤销实现](https://github.com/Tencent/WeKnora/blob/6c3730a6adfd9e77e3472c3f0e3d10fcd805bda6/internal/application/service/tenant_invitation.go#L371-L403)、[TTL](https://github.com/Tencent/WeKnora/blob/6c3730a6adfd9e77e3472c3f0e3d10fcd805bda6/internal/application/service/tenant_invitation.go#L64-L84)

链接注册的邮箱由注册者填写，**不与 token 预绑定**。`POST /auth/register-by-invite` 先验证注册模式与 token，再以 tenantless 创建用户、将邀请空间设为默认空间、接受 token 创建成员关系；已有邮箱返回 409，引导登录后调用 `POST /me/invitations/accept-by-token`。lookup 使用 POST body 避免在 lookup URL 中出现 token，公共入口有 IP 限流；但实际复制给用户的邀请 URL 仍为 `/register?token=…`，不能宣称整个流程没有 URL token。[注册绑定过程](https://github.com/Tencent/WeKnora/blob/6c3730a6adfd9e77e3472c3f0e3d10fcd805bda6/internal/handler/auth_register_by_invite.go#L18-L49)、[注册实现](https://github.com/Tencent/WeKnora/blob/6c3730a6adfd9e77e3472c3f0e3d10fcd805bda6/internal/handler/auth_register_by_invite.go#L124-L223)、[公共入口限流](https://github.com/Tencent/WeKnora/blob/6c3730a6adfd9e77e3472c3f0e3d10fcd805bda6/internal/router/routes_auth_tenant.go#L205-L215)、[前端复制链接](https://github.com/Tencent/WeKnora/blob/6c3730a6adfd9e77e3472c3f0e3d10fcd805bda6/frontend/src/views/settings/TenantMembers.vue#L1253-L1277)

当前 `self_serve` 与 `invite_register` 允许有效链接注册；旧配置名 `invite_only` 禁止密码注册，包括邀请注册。已有账号仍可接受邀请；OIDC 首次登录另由 IdP 控制。token 在数据库 **明文保存**，以便管理界面再次显示链接；这属于该项目明确选择，并非摘要存储。[注册模式判断](https://github.com/Tencent/WeKnora/blob/6c3730a6adfd9e77e3472c3f0e3d10fcd805bda6/internal/handler/auth_register_by_invite.go#L124-L131)、[模式说明](https://github.com/Tencent/WeKnora/blob/6c3730a6adfd9e77e3472c3f0e3d10fcd805bda6/website-docs/03-features/01-tenant-auth.md#L96-L108)、[明文 token 字段](https://github.com/Tencent/WeKnora/blob/6c3730a6adfd9e77e3472c3f0e3d10fcd805bda6/internal/types/tenant_invitation.go#L70-L88)

### C. 组织邀请码/加入申请：让整个工作空间加入

组织创建时生成邀请码，有效期可选 0（永久）、1、7、30 天，默认 7；免审批加入固定以 org viewer 加入。开启 RequireApproval 时走 join request，管理员批准可使用申请角色或覆盖角色。加入、退出、申请升权等路由要求调用者在自身工作空间为 Admin+，因为操作影响整个团队。可发现组织也能按 ID 申请加入。[创建与有效期](https://github.com/Tencent/WeKnora/blob/6c3730a6adfd9e77e3472c3f0e3d10fcd805bda6/internal/application/service/organization.go#L19-L38)、[免审批 viewer 加入](https://github.com/Tencent/WeKnora/blob/6c3730a6adfd9e77e3472c3f0e3d10fcd805bda6/internal/application/service/organization.go#L519-L566)、[审批角色](https://github.com/Tencent/WeKnora/blob/6c3730a6adfd9e77e3472c3f0e3d10fcd805bda6/internal/application/service/organization.go#L703-L759)、[组织路由权限](https://github.com/Tencent/WeKnora/blob/6c3730a6adfd9e77e3472c3f0e3d10fcd805bda6/internal/router/routes_agent.go#L103-L167)

另一入口 `POST /organizations/:id/invite` 是管理员**直接添加空间**，并无目标空间接受步骤；优先传 tenant_id，兼容旧 user_id 时反查用户默认空间，传来的 representative_user_id 被忽略。搜索候选只精确解析空间 ID，避免按名称跨空间枚举。前端也以选中 tenant_id 提交。[直接添加 handler](https://github.com/Tencent/WeKnora/blob/6c3730a6adfd9e77e3472c3f0e3d10fcd805bda6/internal/handler/organization.go#L1991-L2059)、[候选查找](https://github.com/Tencent/WeKnora/blob/6c3730a6adfd9e77e3472c3f0e3d10fcd805bda6/internal/handler/organization.go#L1905-L1964)、[前端空间身份](https://github.com/Tencent/WeKnora/blob/6c3730a6adfd9e77e3472c3f0e3d10fcd805bda6/frontend/src/views/organization/OrganizationSettingsModal.vue#L1580-L1595)

## 5. 所有者、离开、删除和共享归属

**工作空间已实现：** 可以有多个 Owner。授予另一个成员 owner 后再降级/移除旧 owner 即可完成控制权交接；这不是独立的原子 transfer API。最后一名 active Owner 不允许降级或移除，service 通过 repository 原子 helper 防止并发清空 Owner。成员自行离开与管理移除复用 `RemoveMember`，移除后清除默认/最近空间指针，并尽力撤销该用户全部会话 token；认证还会重新查 active membership。[Owner 变更](https://github.com/Tencent/WeKnora/blob/6c3730a6adfd9e77e3472c3f0e3d10fcd805bda6/internal/application/service/tenant_member.go#L309-L353)、[移除与会话清理](https://github.com/Tencent/WeKnora/blob/6c3730a6adfd9e77e3472c3f0e3d10fcd805bda6/internal/application/service/tenant_member.go#L400-L468)、[实际角色编辑 UI](https://github.com/Tencent/WeKnora/blob/6c3730a6adfd9e77e3472c3f0e3d10fcd805bda6/frontend/src/views/settings/TenantMembers.vue#L1369-L1405)

**组织已实现：** 创建者 user_id 作为历史归属信息保存，但决定不可移除/不可降级成员的是固定 `owner_tenant_id`。该空间自动成为 org admin；owner tenant 不能离开组织或更改 org 角色。删除组织需要属于 owner tenant，HTTP 路由另要求本空间 Admin+，因此不是只允许原创建者个人，也不是只允许空间 Owner。当前没有组织所有权转移接口，`UpdateOrganization` 的可写字段不含 owner。[创建固定 owner tenant](https://github.com/Tencent/WeKnora/blob/6c3730a6adfd9e77e3472c3f0e3d10fcd805bda6/internal/application/service/organization.go#L98-L142)、[删除/移除/降级限制](https://github.com/Tencent/WeKnora/blob/6c3730a6adfd9e77e3472c3f0e3d10fcd805bda6/internal/application/service/organization.go#L333-L464)、[组织更新白名单](https://github.com/Tencent/WeKnora/blob/6c3730a6adfd9e77e3472c3f0e3d10fcd805bda6/internal/application/repository/organization.go#L104-L114)

**资源已实现：** 分享不复制、不改变 KB/Agent 的 Tenant 归属。Share 保存 `SourceTenantID`、`SharedByUserID` 和 organization_id；KB 分享创建要求来源 Tenant 拥有 KB，并在目标组织具 editor+。原分享人离开后来源空间 Admin+ 仍能管理分享。组织 admin 空间的 Admin+ 用户可治理性撤销或降低权限，不能提高到超过来源空间当前授予值；更改/删除分享时还核对路径资源和 share_id 绑定。[分享前提](https://github.com/Tencent/WeKnora/blob/6c3730a6adfd9e77e3472c3f0e3d10fcd805bda6/internal/application/service/kbshare.go#L76-L139)、[管理分享规则](https://github.com/Tencent/WeKnora/blob/6c3730a6adfd9e77e3472c3f0e3d10fcd805bda6/internal/application/service/kbshare.go#L221-L263)、[路径绑定](https://github.com/Tencent/WeKnora/blob/6c3730a6adfd9e77e3472c3f0e3d10fcd805bda6/internal/handler/organization.go#L1200-L1234)

**撤权已实现：** 来源空间退出/被移除组织时，撤销它在该组织的 KB 和 Agent 分享。即使删除分享失败，读取仍验证来源空间的组织成员关系，遗留分享不能继续生效；接收空间退出后也不再匹配组织成员 JOIN。组织软删除时分享被撤销，查询另排除软删除组织/KB。[离开后的撤销](https://github.com/Tencent/WeKnora/blob/6c3730a6adfd9e77e3472c3f0e3d10fcd805bda6/internal/application/service/organization.go#L421-L438)、[查询过滤](https://github.com/Tencent/WeKnora/blob/6c3730a6adfd9e77e3472c3f0e3d10fcd805bda6/internal/application/repository/kbshare.go#L106-L180)

**空间删除已实现，但边界应谨慎理解：** `DELETE /tenants/:id` 的普通用户路径为 Owner；repository 在事务内软删除 Tenant 和 TenantMember，不立即物理清理知识库、Agent 等业务资源，也没有在此事务内删除 `organization_tenant_members`。因此不要把“删除工作空间”推导成所有跨组织资源与正在运行 Agent 的全链路原子撤销；借鉴时必须为删除来源空间单独设计共享、密钥、会话和任务的失效策略。[删除路由](https://github.com/Tencent/WeKnora/blob/6c3730a6adfd9e77e3472c3f0e3d10fcd805bda6/internal/router/routes_auth_tenant.go#L88-L103)、[删除事务实际范围](https://github.com/Tencent/WeKnora/blob/6c3730a6adfd9e77e3472c3f0e3d10fcd805bda6/internal/application/repository/tenant.go#L125-L135)

## 6. 有效权限与后端执行位置

**直接 KB 分享已实现的计算：** 对每条仍有效的共享路径，先取 `min(share.Permission, receiverTenant.orgRole)`，再将本空间 Viewer 用户封顶到 viewer；Contributor/Admin/Owner 不额外降档。同一 KB 通过多个组织可达时，service 取各路径有效权限的**最高值**，不是把所有组织关系再求交。一次组织撤权可能仍留下另一条合法共享路径。[Viewer cap](https://github.com/Tencent/WeKnora/blob/6c3730a6adfd9e77e3472c3f0e3d10fcd805bda6/internal/application/service/kbshare.go#L65-L74)、[路径取低、路径间取高](https://github.com/Tencent/WeKnora/blob/6c3730a6adfd9e77e3472c3f0e3d10fcd805bda6/internal/application/service/kbshare.go#L481-L514)

**资源访问已实现为公共 resolver。** `access.ResolveKB` 按服务端加载 KB 的真实 Tenant 解析：自有 KB、直接 org share、经 shared agent 可见。Agent 兜底只支持 viewer 读，不能生成 editor 写授权；它还校验 API Key 的 KB allow-list。`KBAccess` 保存原始 Caller、资源执行 Tenant、资源权限和本次操作权限，不允许一次读解析铸成写 grant。`RequireKBWrite` 消费特定 KB 的 editor grant，而不是仅凭当前 execution tenant 放行。[KB resolver 与绑定](https://github.com/Tencent/WeKnora/blob/6c3730a6adfd9e77e3472c3f0e3d10fcd805bda6/internal/application/access/knowledgebase.go#L22-L155)、[写授权消费](https://github.com/Tencent/WeKnora/blob/6c3730a6adfd9e77e3472c3f0e3d10fcd805bda6/internal/application/access/kb_write.go#L9-L44)

**不要把切换 execution tenant 当成切换身份。** `Caller` 明确与资源执行空间分离；`WithExecutionTenant` 改变仓储/模型作用域而保留原认证 Caller，并明确不授予目标空间访问权。这是当前源码比某些旧注释“改写 tenant context”更完整的设计。[Caller 与执行上下文](https://github.com/Tencent/WeKnora/blob/6c3730a6adfd9e77e3472c3f0e3d10fcd805bda6/internal/types/caller.go#L5-L43)

**HTTP 与 service 共同执行，但不是每个 service 独立验证全套成员角色。** 路由使用 Role、OwnedResource、KBAccess 等组合守卫；分享 service 再验证来源 Tenant、org membership、权限上限和撤销规则。例如组织 ReviewJoinRequest 的 org admin 判断依赖 handler，service 主要校验请求资源/状态并写成员关系。复用 service 到任务/MCP/其他入口时，不能假定单独调用即具备完整 HTTP 授权。[组织/分享路由](https://github.com/Tencent/WeKnora/blob/6c3730a6adfd9e77e3472c3f0e3d10fcd805bda6/internal/router/routes_agent.go#L98-L209)、[审批 service](https://github.com/Tencent/WeKnora/blob/6c3730a6adfd9e77e3472c3f0e3d10fcd805bda6/internal/application/service/organization.go#L703-L759)

**RBAC 强制默认开启，但存在灰度放行模式。** `EnableRBAC=nil/true` 为强制，false 仅记录空间角色/ownership 拒绝，不阻断；跨空间资源访问 resolver 并非同样默认放行。Veilway 的只读模式应使用强制拒绝合同，不引入这种兼容期旁路。[默认配置](https://github.com/Tencent/WeKnora/blob/6c3730a6adfd9e77e3472c3f0e3d10fcd805bda6/internal/config/config.go#L243-L252)、[ownership 灰度路径](https://github.com/Tencent/WeKnora/blob/6c3730a6adfd9e77e3472c3f0e3d10fcd805bda6/internal/application/access/ownership.go#L36-L68)

## 7. API Key、跨空间用户与平台管理

**API Key 是独立机器主体，不能用用户角色阶梯理解其权限。** 当前 key 同表支持 tenant scope 与 platform scope；实际授权取 route policy、full_access、capabilities 和 KB allow-list。人类角色/ownership guard 会短路机器主体，因此统一 `APIKeyRouteAuthorizer` 对未声明路由默认拒绝十分重要；full-access 也不能进入未声明路由。分享管理只给 full-access tenant key，`manage_spaces` 不包含分享管理，scoped key 无法通过该能力扩大资源公开范围。[Key 类型](https://github.com/Tencent/WeKnora/blob/6c3730a6adfd9e77e3472c3f0e3d10fcd805bda6/internal/types/tenant_api_key.go#L14-L44)、[默认拒绝 gate](https://github.com/Tencent/WeKnora/blob/6c3730a6adfd9e77e3472c3f0e3d10fcd805bda6/internal/middleware/api_key_gate.go#L107-L161)、[分享 API Key 限制](https://github.com/Tencent/WeKnora/blob/6c3730a6adfd9e77e3472c3f0e3d10fcd805bda6/internal/router/routes_agent.go#L178-L209)

**普通 tenant API Key 不能用 X-Tenant-ID 切到别的空间。** 当前 platform API Key 则可显式选择目标空间，并受 platform capability 路由策略控制；不能写成“所有 API Key 都不能跨空间”。tenant full-access 的兼容 role context 为 Owner、scoped 为 Viewer，但源码明确它们的实际 authority 是 scope，不是这个 role。API Key 的成员写能力也不能创建/授予 Owner，`rejectAPIKeyOwnerAssignment` 专门拒绝。[两类 Key 的空间解析](https://github.com/Tencent/WeKnora/blob/6c3730a6adfd9e77e3472c3f0e3d10fcd805bda6/internal/middleware/auth.go#L371-L439)、[兼容 role context](https://github.com/Tencent/WeKnora/blob/6c3730a6adfd9e77e3472c3f0e3d10fcd805bda6/internal/middleware/auth.go#L535-L558)、[拒绝 Key 授 Owner](https://github.com/Tencent/WeKnora/blob/6c3730a6adfd9e77e3472c3f0e3d10fcd805bda6/internal/application/service/tenant_member.go#L143-L154)

**两个特殊用户标志正交：** `CanAccessAllTenants` 是跨空间访问，正常入口同时检查部署级 `EnableCrossTenantAccess`；`IsSystemAdmin` 是平台设置等管理身份，不能直接等同空间 Owner。跨空间切入没有 active membership 时可获得临时 Admin context，不写持久 Owner；路由还用 `PathTenantMatch` 防止路径 tenant 与激活上下文不同。[跨空间双开关](https://github.com/Tencent/WeKnora/blob/6c3730a6adfd9e77e3472c3f0e3d10fcd805bda6/internal/middleware/access.go#L51-L100)、[临时 Admin](https://github.com/Tencent/WeKnora/blob/6c3730a6adfd9e77e3472c3f0e3d10fcd805bda6/internal/middleware/auth.go#L785-L793)、[路径匹配](https://github.com/Tencent/WeKnora/blob/6c3730a6adfd9e77e3472c3f0e3d10fcd805bda6/internal/middleware/access.go#L145-L198)、[SystemAdmin 路由](https://github.com/Tencent/WeKnora/blob/6c3730a6adfd9e77e3472c3f0e3d10fcd805bda6/internal/router/routes_auth_tenant.go#L265-L289)

**静态风险：** `resolveTenantRole` 的临时 Admin 分支直接检查 `crossTenantSwitch && user.CanAccessAllTenants`，没有在这一分支重复部署开关；正常 header 访问前有双开关，但 JWT 目标选择与会员兜底属于不同路径。本文不宣称已经验证绕过，只提醒移植时集中使用一个带部署政策的判定函数，不把注释里的“双开关”误当每个 helper 的内建条件。[具体分支](https://github.com/Tencent/WeKnora/blob/6c3730a6adfd9e77e3472c3f0e3d10fcd805bda6/internal/middleware/auth.go#L269-L337)、[临时角色判定](https://github.com/Tencent/WeKnora/blob/6c3730a6adfd9e77e3472c3f0e3d10fcd805bda6/internal/middleware/auth.go#L785-L793)

## 8. Agent 只读共享与凭证边界

**已实现：只读共享包括运行借来的 Agent。** 运行时按实际共享关系加载来源 Agent，不让客户端任意覆盖来源空间；未指明来源时优先选本空间同 ID Agent，内置 Agent 不能共享。来源 Agent 的模型/KB/MCP 在 source execution tenant 下解析，认证 Caller 仍保留。接收方配置视图会隐藏系统提示词及创建者 user_id，并非把整份 Agent 配置直接交给接收方编辑。[来源 Agent 解析](https://github.com/Tencent/WeKnora/blob/6c3730a6adfd9e77e3472c3f0e3d10fcd805bda6/internal/handler/session/qa.go#L610-L652)、[执行空间](https://github.com/Tencent/WeKnora/blob/6c3730a6adfd9e77e3472c3f0e3d10fcd805bda6/internal/handler/session/qa.go#L723-L744)、[接收者脱敏视图](https://github.com/Tencent/WeKnora/blob/6c3730a6adfd9e77e3472c3f0e3d10fcd805bda6/internal/application/service/agent_share.go#L66-L96)

**已实现：Agent 分享隐含只读开放其 KB 范围。** 分享人必须有权直接分享范围中的 KB（KB 创建者或空间 Admin+），`all` 包含未来新建 KB，只有 Admin+ 可以如此分享；已分享 Agent 扩大 KB 范围时同样检查新增项。范围内 KB 通过 shared-agent resolver 只获得 viewer grant。[分享范围校验](https://github.com/Tencent/WeKnora/blob/6c3730a6adfd9e77e3472c3f0e3d10fcd805bda6/internal/application/service/agent_share_scope.go#L18-L75)、[Agent 只读 KB 兜底](https://github.com/Tencent/WeKnora/blob/6c3730a6adfd9e77e3472c3f0e3d10fcd805bda6/internal/application/access/knowledgebase.go#L127-L155)

**已实现且官方明确提示的风险：** 带技能的共享 Agent 会在来源工作空间的沙箱使用管理员配置的环境值，成员可以要求模型打印这些值。前端仅警告，分享仍允许。不能把只读 Agent 分享解释成只看模型结果且无法接触 secrets；它可能是能力与凭据使用的委托。Veilway 应明确拒绝把资源只读/编辑授权自动变成 exec、secret reveal 或外部系统写权限。[前端实际警告条件与语义](https://github.com/Tencent/WeKnora/blob/6c3730a6adfd9e77e3472c3f0e3d10fcd805bda6/frontend/src/components/AgentShareSettings.vue#L147-L155)、[警告显示](https://github.com/Tencent/WeKnora/blob/6c3730a6adfd9e77e3472c3f0e3d10fcd805bda6/frontend/src/components/AgentShareSettings.vue#L23-L25)、[来源沙箱测试意图](https://github.com/Tencent/WeKnora/blob/6c3730a6adfd9e77e3472c3f0e3d10fcd805bda6/internal/application/service/shared_agent_sandbox_tenant_test.go#L16-L27)

**另一条独立边界已经实现：** 读取共享 KB 配置时，接收者即使是自己空间 Admin，也只能看到凭证是否配置；不能读取来源模型 URL 等集成细节。自身空间的集成细节读取由 Admin+ 或具相应能力的 API Key 决定。这说明“可编辑共享内容”与“可查看凭据材料”本来就不是同一个授权维度。[共享 KB 配置脱敏](https://github.com/Tencent/WeKnora/blob/6c3730a6adfd9e77e3472c3f0e3d10fcd805bda6/internal/handler/initialization.go#L1557-L1592)、[集成 secrets 角色判定](https://github.com/Tencent/WeKnora/blob/6c3730a6adfd9e77e3472c3f0e3d10fcd805bda6/internal/handler/dto/role.go#L14-L36)

## 9. 当前文档、类型与实现不一致处

| 项目 | 文档/类型容易给出的印象 | 当前源码结论 |
| --- | --- | --- |
| 旧 RBAC/API 文档路径 | 可作为当前合同直接引用 | HEAD 已无这两份文件，应使用 website-docs 和实际路由 |
| Admin 管理用户 | 角色注释称 Admin manages users | 成员角色调整与邀请实际要求 Owner |
| KB 与 Agent Share 同形 | 都用 OrgMemberRole，似乎均可 viewer/editor/admin | KB 三档后端、两档 UI；Agent service 强制 viewer |
| 空间所有权转移 | 角色说明称可 transfer | 当前由多个 Owner 的角色调整实现；无单独原子 transfer 路由 |
| 组织成员默认上限 | 类型和 request 注释写 50 | service `DefaultMemberLimit=200`；创建未传值使用 200 |
| invite-only 链接注册 | 页面旧段落称打通 invite-only 开户 | 实际只允许 self_serve/invite_register；invite_only 拒绝所有密码注册 |
| API Key 均属单空间 | TenantAPIKey 名称易误导 | 当前同表已支持 platform scope 与显式目标空间 |
| Viewer 永远只读 | 成员角色说明与矩阵如此描述 | 共享 KB cap 是只读，但自有资源 ownership 守卫存在下述静态风险 |

对应依据： [类型角色](https://github.com/Tencent/WeKnora/blob/6c3730a6adfd9e77e3472c3f0e3d10fcd805bda6/internal/types/tenant_member.go#L19-L32)、[Owner 路由](https://github.com/Tencent/WeKnora/blob/6c3730a6adfd9e77e3472c3f0e3d10fcd805bda6/internal/router/routes_auth_tenant.go#L111-L137)、[Agent permission 强制](https://github.com/Tencent/WeKnora/blob/6c3730a6adfd9e77e3472c3f0e3d10fcd805bda6/internal/application/service/agent_share.go#L238-L264)、[组织类型默认](https://github.com/Tencent/WeKnora/blob/6c3730a6adfd9e77e3472c3f0e3d10fcd805bda6/internal/types/organization.go#L89-L90)、[组织 service 默认](https://github.com/Tencent/WeKnora/blob/6c3730a6adfd9e77e3472c3f0e3d10fcd805bda6/internal/application/service/organization.go#L19-L22)、[链接注册旧段落](https://github.com/Tencent/WeKnora/blob/6c3730a6adfd9e77e3472c3f0e3d10fcd805bda6/website-docs/03-features/01-tenant-auth.md#L164-L171)、[实际注册限制](https://github.com/Tencent/WeKnora/blob/6c3730a6adfd9e77e3472c3f0e3d10fcd805bda6/internal/handler/auth_register_by_invite.go#L124-L131)。

**静态风险：自有资源的所有权判断没有用户角色下限。** 当前 `CheckOwnershipOrRole` 在低于 Admin 的情况下，若 creator 与 user_id 相同仍放行，没有要求 Contributor+；`OwnedKBOrAdmin` 直接调用该 helper，KB 分享 service 只校验来源 Tenant 与 org editor+。因此“曾创建资源、之后被降级为 Viewer”的用户可能仍能通过部分自有资源写入/分享入口。本文未执行项目实测，不把它写成已确认可利用漏洞；但借鉴时不能认为通用 ownership guard 已实现 Viewer 封顶。[实际 ownership 判定](https://github.com/Tencent/WeKnora/blob/6c3730a6adfd9e77e3472c3f0e3d10fcd805bda6/internal/application/access/ownership.go#L36-L68)、[OwnedKBOrAdmin](https://github.com/Tencent/WeKnora/blob/6c3730a6adfd9e77e3472c3f0e3d10fcd805bda6/internal/router/rbac.go#L445-L449)、[分享 service 条件](https://github.com/Tencent/WeKnora/blob/6c3730a6adfd9e77e3472c3f0e3d10fcd805bda6/internal/application/service/kbshare.go#L79-L112)

## 10. 对 Veilway 的适配建议

以下是**建议**，不是 WeKnora 已有功能，也不是本次对 Veilway 的实现变更。

1. **第一阶段用 User ↔ Workspace membership 即可。** 一个用户多个工作区，每个成员关系独立角色；前端区分“当前工作区”和“我的所有工作区”。只有明确需要工作区之间共享资源时才引入 Organization/SharedSpace 联盟层，不把多人团队空间和跨团队共享层都叫“共享空间”。
2. **管理权限先清楚表达 Owner/Admin/Editor/Viewer。** 产品可把 Editor/Viewer 显示为可编辑/只读；成员、共享授权、凭证材料、应用授权扩大等属于单独治理操作。所有权只能细化可写范围，不能绕过 Viewer 只读封顶。共享资源必须保留来源工作区，不靠复制凭证或改 workspace_id 实现访问。
3. **拆开四项授权：管理读写、Agent 执行、凭证使用、凭证明文查看。** “可编辑工作区/应用”不默认获得 `ssh.exec` 或其他 Agent 操作，不默认可看明文凭证，也不默认可扩大 Agent 授权、替换有权限的连接目标、共享到更多主体。显式能力 grant 与运行时 policy 继续决定执行。
4. **编辑会扩大能力时按授权变更处理。** 更换 host/账号、引用更强凭据、增加操作、绑定新应用/Agent，不能仅作为普通 metadata edit。保留 Veilway 已有应用实例、工作区、操作与凭证引用边界，在提交时重新计算授权并记录审计。现有相关合同见 [原生连接运行说明](84-native-connection-operations.md)、[原生连接运行说明](84-native-connection-operations.md)、[工作区凭证规范](55-workspace-credentials-spec.md)。
5. **借鉴 Caller 与 execution scope 分离。** 后端保存不可由请求覆盖的认证 user/workspace，单独解析资源来源与本次 read/write grant；MCP、Agent、任务和管理 API 共用授权内核，执行空间切换不能产生新的身份或权限。
6. **邀请要明确目标主体和消费规则。** 定向邀请绑定用户/经验证邮箱；链接邀请短 TTL、可撤销、默认低权限，最好摘要存储并只展示一次。撤销链接与撤销已加入成员分开说明；首次注册/加入不要顺便获得个人工作区 Owner 或额外执行能力。向整个其他工作区共享/加入联盟宜要求双方管理员接受，避免照搬单方面直接添加空间。
7. **删除/离开/降级要在所有入口实时失效。** 保留最后 Owner 不变量与审计；重新授权现有会话、API Key、Agent grant、共享路径和后台任务。共享计算按“每条路径取上限交集、多路径取合法最高值”，撤权时向管理员显示是否仍有其他有效路径。

对本项目最重要的原则是：**只读/可编辑是管理与资源内容权限；Agent exec 是独立能力。编辑不默认可看明文凭证，也不默认扩大授权。** WeKnora 的组织成员模型和 Caller 分离值得参考，其只读 Agent 携带来源技能 secrets 的委托方式不宜直接用于 Veilway。
