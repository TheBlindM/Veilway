# Veilway Agent Access Context

本 glossary 定义 Veilway 中 agent、MCP capability gateway 与上游系统之间的通用语言。它只记录领域概念，不记录具体实现方式。

## Actors and access

**Agent**：代表用户执行开发或运维任务、并请求受控业务能力的 coding-agent runtime。Agent 不拥有上游长期凭据。
_Avoid_: Client（过于宽泛）、User（与实际发起调用的 runtime 混淆）

**Agent 接入端（Agent Integration）**：代表 Agent 与 Veilway 建立并使用受授权访问的客户端侧集成。它不拥有上游长期凭据，也不能自行扩大授权范围。
_Avoid_: Agent（执行任务的主体，不等同于接入组件）

以下设备概念采用已确认的首版目标，见 [ADR-0021](docs/adr/0021-account-bound-agent-access.md)。

**设备登记申请（Device Enrollment）**：客户端为某个网关账号提交、绑定设备公钥并等待浏览器批准的限时申请。批准后，原客户端证明持有对应私钥并消费申请，获得设备身份。
_Avoid_: Installation（申请不等于已登记设备）、Agent Connection（开发期旧接入模型已移除）、Approval（不同于单次业务操作放行）

**设备身份（Installation）**：客户端完成登记后绑定网关与用户账号的持久签名身份，有效期持续至撤销或到期。Agent 用它代表该账号访问当前获准使用的个人应用和共享应用。
_Avoid_: 硬件身份（私钥可复制，不证明不可克隆的物理机器）、在线状态（身份有效不代表进程在线）

**配对凭据（Device Credential）**：用于原客户端消费和恢复设备登记申请的短期、高熵、发送方绑定凭据。浏览器展示的公开配对码仅定位申请，不具有此凭据的签名和消费能力。完成登记后不再保存配对凭据。
_Avoid_: Client Key（新接入不发长期 client key）、上游凭证（SSH 密码等只在网关）、公开配对码（不能换设备身份）

**设备批准人（Device Approver）**：在浏览器中以目标账号确认设备登记申请的已认证用户。
_Avoid_: 空间所有者（空间管理角色）、本机用户（客户端展示名不可信）

**Agent 运行会话（Agent Runtime Session）**：某个设备身份下的一次独立客户端进程使用周期。运行会话关联短期 JWT 授权上下文，续期不会改变运行会话；进程正常退出可结束自己的会话，设备撤销结束该设备的全部会话。
_Avoid_: Agent Session（短期授权上下文）、MCP Session（协议状态）、在线状态（last-seen 不是心跳在线证明）

**连接会话（Connection Session）**：通过网关为一次应用访问建立的一条上游连接，从准入到关闭的一等有状态记录。会话关联发起用户、设备、应用、协议类型、授权来源、流量统计，以及可选关联的会话活动记录与终端录制索引。
_Avoid_: Agent Session（授权上下文）、MCP Session（协议状态）、Invocation（一次工具调用）、多行拼装日志（不再用多条 `audit_events` 拼接连接）

**会话活动记录（Session Activity）**：单条连接会话内部经过协议观察器或协议引擎提取的结构化操作时间线（如 MySQL/PostgreSQL SQL 与预编译语句、Redis 脱敏命令、HTTP 脱敏请求、SSH exec/子系统/转发事件），采用独立主密钥加密流文件存放，受作用域保留期与最低查看角色约束。
_Avoid_: 原始抓包（不存未脱敏全量正文）、连接元数据（活动记录是连接内部的操作明细）

**终端录制（Terminal Recording）**：针对 SSH 交互式 shell 通道生成的加密流式输出录像，仅记录经凭据遮蔽后的下行输出与终端尺寸变化，绝不录制客户端上行原始击键（防止记录 `sudo` 等无回显密码），支持控制台回放与 asciicast v2 导出。
_Avoid_: 键盘记录器（不采集上行击键流）、SSH 命令审计（单次 exec 与交互 shell 录像分开建模）

**协议帧观察器（Wire Observer）**：挂载在 TCP 稳态双向转发层上的只读旁路帧解析器，使用定长前缀缓冲提取协议摘要并在失步时自动熔断降级，绝不修改或拦截原生协议字节流。
_Avoid_: 协议状态机拦截器（不充当改包/拒包代理）

**个人作用域（Personal Scope）**：用户个人应用、凭证、策略和审计的默认归属。用户登录后可以直接在此配置个人应用。
_Avoid_: 个人工作区（默认产品不展示为空间）、组织（不是组织层）、当前空间（个人作用域不是共享空间）

**共享空间（Shared Space）**：用户为协作显式创建的空间；只有共享空间有成员、所有者/编辑者/成员角色、邀请码、加入审批和共享审计。默认不创建，空间只为共享而存在；共享空间不拥有资源，应用/凭证通过共享关系进入空间，不复制上游秘密；共享整个应用，不配置空间或成员的操作子集。
_Avoid_: Workspace（实现术语可保留，但产品对用户称共享空间）、Tenant（除非明确讨论平台级租户）、个人区（个人作用域不是共享空间）

**资源共享（Resource Share）**：把用户拥有的应用或凭证显式共享到一个或多个共享空间的关系；同一条资源可同时共享到多个空间，取消一个空间的共享不影响其他空间或个人使用，不复制资源或秘密。
_Avoid_: 归属转移（改变所有者，不是共享）、资源副本（共享不复制）、跨空间授权（空间成员权限不等于资源所有权）

**用户（User）**：独立登录并承担操作责任的人类身份，拥有个人作用域并可参加多个共享空间；用户身份不等同于其 Agent 或设备身份。
_Avoid_: Agent（代用户执行的 runtime）、设备（持久安装实例）、共享管理员令牌（无法区分操作人）

**共享空间成员（Workspace Member）**：用户参与特定共享空间的授权关系。所有有效成员都可以使用空间中的应用，包括写数据库和执行 SSH；成员、编辑者、所有者区分的是应用配置和空间管理权限。编辑者可以新增、绑定和编辑应用；所有者额外管理成员与空间。个人作用域不使用成员关系。
_Avoid_: 平台管理员（平台级治理身份）、设备授权（具体应用操作许可）、当前共享空间（仅浏览范围）

**通行密钥（Passkey）**：绑定本地人类账户的 WebAuthn 公钥凭据，由设备上的认证器保存私钥并执行用户验证；网关只保存公钥、凭据标识和签名计数器。Passkey 登录同时证明设备持有与用户在场，因此本身满足第二因素。
_Avoid_: 密码（无需密码不等同于无认证）、设备身份（Agent 安装实例与人类账户凭据不同）、指纹（仅为一种用户验证方式）

**两步验证（Two-Step Verification）**：本地账户在密码之外要求的短期一次性验证码，当前由 TOTP 实现；启用不等于所有登录路径都必须再次输入验证码，Passkey 登录以自身因素替代。
_Avoid_: 双因素认证（本版本只有 TOTP 一种第二因素）、登录验证码（恢复代码不是 TOTP）

**恢复代码（Recovery Code）**：当本地账户无法使用认证器时，可一次性替代 TOTP 验证码的高熵备用代码；只保存哈希，使用或重新生成后旧代码失效。
_Avoid_: 密码重置链接（不是自助重置密码）、邀请码（用于加入共享空间）、备份密钥（不产生新的 TOTP 种子）

**共享空间加入（Workspace Join）**：接受邀请码或申请获批后建立成员关系。成员可用自己已登记的设备访问空间里的应用。
_Avoid_: 设备配对码（用于登记安装实例）、设备凭据（成员资格不替代设备登记）、邮箱邀请（本版本不收集邮箱、不发送邮件）

**共享空间管理权限（Workspace Management Permission）**：成员可以使用共享空间中的应用，编辑者可以维护应用与连接配置，所有者额外管理成员及空间。设备登记和应用的连接校验继续约束实际调用，不再另设成员逐操作授权。
_Avoid_: Agent Capability（实际操作授予）、凭证明文权限（秘密披露须独立控制）

**当前共享空间（Current Workspace）**：用户正在控制台浏览或管理的共享空间。Agent 可访问的应用由其账号的当前权限决定。
_Avoid_: Agent Workspace（接入绑定账号）、全局授权（浏览空间是控制台操作）

**Agent Session**：绑定调用主体、Run、Audience、入口 Scope 和有效期的一次短期授权上下文。设备会话的应用访问由账号当前权限决定。
_Avoid_: Token（凭证载体，不是授权上下文）、MCP Session（协议会话）

**Audience**：由运营配置固定的 Veilway 资源标识；签发和消费 Agent Session 时都必须精确匹配。
_Avoid_: Host（请求路由字段，不能决定受信任的接收方）

**入口 Scope**：允许 Agent Session 进入 MCP 或代理表面的有限权限，不替代逐次业务 Capability 校验。
_Avoid_: Read-only（MCP 入口本身不表示业务只读）、Tool Pattern（工具匹配规则不等于入口权限集合）

**Run**：Agent 为完成一个可追踪任务而发起的一组相关 Invocation；它不是 transport session，也不是永久身份。
_Avoid_: Job（可能指上游异步任务）、Request（单次 transport 消息）

**Capability**：允许某个主体在限定资源、动作、时间、配额和审批条件下执行能力的授权授予。
_Avoid_: Permission（粒度过泛）、Role（可能包含多项 capability 的管理抽象）

**Capability Pack**：围绕一个工作目标、可绑定到 Agent Session 的有限 Tool/Resource 集合。
_Avoid_: Tool Group（容易被误解为只做 UI 分组）、All Tools（违反最小可见面）

**Principal**：经过身份验证、可交给策略求值的调用主体及其授权上下文。
_Avoid_: Account（同时可能指上游账号或管理员账号）

## MCP surface

**Tool**：Agent 可以调用的、具有稳定输入输出契约的受控操作。
_Avoid_: Command（SSH 命令是操作输入，不等同于 Tool 契约）、Function（容易把内部实现暴露给 Agent）

**Tool Contract**：Tool 的名称、版本、描述、输入输出 schema、风险、副作用、幂等和资源绑定等公开契约。
_Avoid_: Tool Config（容易包含内部 connector 或 credential 配置）

**Resource**：通过受控 URI 读取的、可复用的业务上下文或状态快照；读取 Resource 本身也需要授权。
_Avoid_: URL（Veilway Resource URI 不是任意网络地址）、File（不等同于作用域文件）

**Prompt**：可选的参数化工作流模板，用于帮助 Agent 组织任务；Prompt 不授予 Capability，也不承载 secret。
_Avoid_: Instruction（容易与系统指令或 policy 混淆）

**Invocation**：一次从输入校验、授权、执行到结果投影和审计均完成关联的 Tool 或 Resource 请求。
_Avoid_: Request（只描述 transport 层消息，缺少授权和执行语义）

**Result Projection**：将内部执行结果转换成 Tool Contract 声明的最小、结构化、脱敏 MCP 结果的过程。
_Avoid_: Passthrough（原生应用流量的转发是独立路径）

## Upstream and governance

**应用（Application）**：原生连接类型的配置实例，例如“开发 MySQL”。由用户拥有，具有独立身份、上游连接、凭据绑定和访问授权，可共享到零个或多个共享空间。
_Avoid_: Upstream（上游系统本身）

**应用类型（Application Type）**：内建的可复用定义，描述连接信息、凭据角色和连接检测。每种类型使用统一的连接准入、路由和访问记录。
_Avoid_: 应用实例（具有独立连接与授权的配置对象）

**应用凭据绑定（Application Credential Binding）**：将同一作用域内的凭据关联到某个应用所需身份角色的关系，例如将数据库账号凭据绑定到“生产 PostgreSQL”。该关系限定应用实现可使用哪些凭据，不授予 Agent 读取凭据的权限。
_Avoid_: 凭据所有权转移（凭据仍可独立管理和复用）、Agent 授权（允许调用应用不等于读取秘密）

**应用草稿（Application Draft）**：已保存连接配置、尚未完成首次可用性检测的应用；首次检测失败后仍可修正并重试，通过前不可授予 Agent 访问。草稿不是未保存的表单，也不代表已有应用暂时无法连接。
_Avoid_: 已连接（保存不证明连接可用）、已授权（检测通过不等于授予 Agent 访问）、离线应用（运行时不可达不等于草稿）

**应用访问策略（Application Access Policy）**：用户为某个应用设定的可访问资源与允许操作的规则。Agent 通过该应用执行操作时仍须具备相应授权，且不能超出上游账号的实际权限。
_Avoid_: Approval（单次 Invocation 的额外放行，不是应用的常设访问配置）、入口 Scope（只允许进入某类网关入口）

**SSH 目标（SSH Target）**：由用户登记、可授予 Agent 访问的远端主机与账号组合，可共享到零个或多个共享空间。它确定网关连接的身份和位置，实际操作权限受该远端账号约束。
_Avoid_: Deploy Target（误将主机限定为部署用途）、SSH Jump Host（连接途经的跳板，不等同于获准执行命令的目标）

**SSH 主机信任（SSH Host Trust）**：将特定 SSH 连接目标与获信任的服务器公钥身份固定关联的关系；首次记录后的连接必须匹配该身份，身份更换须由管理员明确更新信任。首次信任不等于主机身份已获独立验证，也不表示账号认证成功或 Agent 已获访问授权。
_Avoid_: 登录凭证（用于证明账号身份）、连接成功（不等于建立主机信任）、自动验证（首次记录不能独立证明服务器真实性）

**Connector**：代表某类上游系统或协议、并在 Capability 约束下执行受控操作的适配器。
_Avoid_: Provider（可能指凭据提供方或 SaaS 厂商）、Proxy（Connector 不一定是网络代理）

**凭证（Credential）**：由用户拥有、由用户配置、由应用内联凭据提升或由 Agent 封存登记的可复用身份凭据实体，可被多个应用或目标复用绑定，并可随应用或独立共享到共享空间。凭据由 Veilway 受控保存，其明文由网关用于该应用的上游认证，但不向 Agent 披露。
_Avoid_: Secret（密文字节本身，而非凭据实体）、Password（仅为具体凭证类型之一，不能概括整体）、应用内联凭据（未提升前仅归属单个应用，不进入可复用凭证目录）

**应用内联凭据（Inline Application Credential）**：用户在配置单个应用或连接跳板时直接录入、与所属应用一对一绑定的专属上游认证材料。它由网关受控保存且不向 Agent 披露，但不进入可复用凭证目录，随所属应用或槽位绑定的替换与删除自动销毁；可原地命名为**凭证（Credential）**以供跨应用复用，无需重新录入秘密。
_Avoid_: 明文配置项（秘密不写入普通应用配置）、全局凭证（未提升前不可被其他应用绑定）

**Credential Reference**：指向受控凭证实体的内部引用；应用配置、连接定义与策略仅持有此引用，不持有敏感密文字节。
_Avoid_: Secret、Credential（在代码和配置中混淆引用与实体时）

**密钥后端（Secret Backend）**：由平台管理员登记、供网关实时解析 `secret://` 字段引用或请求签发短期 SSH 证书的外部 Vault / OpenBao 服务实例。后端连接凭据与允许路径前缀受控制面约束，不对 Agent 或普通工作区成员公开。
_Avoid_: 凭证（工作区内的身份凭据实体）、上游（业务目标系统）

**动态 SSH 证书凭证（SSH CA Credential）**：绑定特定密钥后端 SSH 签名角色的零私钥凭证类型。网关每次建立 SSH 会话时在内存生成一次性密钥对并请求短期（5 分钟）用户证书，经本地核验主体、有效期与关键选项后用于上游认证，不落盘长期私钥。
_Avoid_: 静态证书包（持久保存私钥与已签发证书）、SSH 主机信任（校验目标服务器公钥而非客户端身份）

**凭证状态（Credential Status）**：凭证启用或停用的管理状态。停用保留全部绑定与引用，但拒绝新的认证解析；原生连接发现凭据停用后会结束会话。上游密码和令牌由上游系统管理。
_Avoid_: 已删除（绑定仍在）、已撤销授权（凭证状态不撤销应用使用授权）、连接失败（上游网络错误与行政状态不同）

**Approval**：对已授权但有额外风险或副作用的 Invocation 进行的、带过期时间的显式放行。Veilway 当前不实现统一审批工作流，`approval_required` 只表示静态拒绝（[ADR-0016](docs/adr/0016-no-unified-approval-idempotency.md)）。
_Avoid_: Confirmation（UI 交互词，不能表达策略状态）

**Audit Event**：记录一次决策和执行结果所需的最小可追踪事实，不包含上游 secret 或未脱敏正文。
_Avoid_: Access Log（过于窄，遗漏 policy decision 和 connector outcome）
