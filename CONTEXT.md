# Veilway Agent Access Context

本 glossary 定义 Veilway 中 agent、MCP capability gateway 与上游系统之间的通用语言。它只记录领域概念，不记录具体实现方式。

## Actors and access

**Agent**：代表用户执行开发或运维任务、并请求受控业务能力的 coding-agent runtime。Agent 不拥有上游长期凭据。
_Avoid_: Client（过于宽泛）、User（与实际发起调用的 runtime 混淆）

**Agent 接入端（Agent Integration）**：代表 Agent 与 Veilway 建立并使用受授权访问的客户端侧集成。它不拥有上游长期凭据，也不能自行扩大授权范围。
_Avoid_: Plugin（不加限定时专指 Veilway 服务端应用扩展）、Agent（执行任务的主体，不等同于接入组件）

**设备登记申请（Device Enrollment）**：由客户端发起、等待浏览器批准的限时申请。它绑定该网关和工作区中的设备公钥及登记事务，没有默认资源权限；批准后须由原客户端证明私钥持有并消费，才能成为正式设备身份。
_Avoid_: Installation（申请不等于已登记设备）、Agent Connection（开发期旧接入模型已移除）、Approval（不同于单次业务操作放行）

**设备身份（Installation）**：客户端在某个 Gateway 与 Workspace 中完成登记后的持久签名身份及显式资源授权。它有独立公钥和批准人，可持续有效直到撤销或明确到期；多个 Agent 窗口复用同一设备身份，各自建立运行会话。
_Avoid_: 硬件身份（私钥可复制，不证明不可克隆的物理机器）、在线状态（身份有效不代表进程在线）、Plugin Installation（服务端扩展安装）

**配对凭据（Device Credential）**：用于原客户端消费和恢复设备登记申请的短期、高熵、发送方绑定凭据。浏览器展示的公开配对码仅定位申请，不具有此凭据的签名和消费能力。完成登记后不再保存配对凭据。
_Avoid_: Client Key（新接入不发长期 client key）、上游凭证（SSH 密码等只在网关）、公开配对码（不能换设备身份）

**设备批准人（Device Approver）**：在浏览器中明确批准设备及资源范围的已认证管理员。P0 使用现有平台管理员，不表示已建立工作区成员角色，也不认证设备 hostname 所称的本机操作者。
_Avoid_: 设备所有者（P0 未证明成员归属）、本机用户（客户端展示名不可信）

**Agent 运行会话（Agent Runtime Session）**：某个设备身份下的一次独立客户端进程使用周期。运行会话关联短期 JWT 授权上下文，续期不会改变运行会话；进程正常退出可结束自己的会话，设备撤销结束该设备的全部会话。
_Avoid_: Agent Session（短期授权上下文）、MCP Session（协议状态）、在线状态（last-seen 不是心跳在线证明）

**Workspace**：资源、策略和审计归属的隔离项目范围。
_Avoid_: Tenant（除非明确讨论平台级租户）、Project（在业务 action 中可能只是某种资源）

**用户（User）**：独立登录并承担工作区操作责任的人类身份，可参加多个工作区；用户身份不等同于其 Agent 或设备身份。
_Avoid_: Agent（代用户执行的 runtime）、设备（持久安装实例）、共享管理员令牌（无法区分操作人）

**工作区成员（Workspace Member）**：用户参与特定工作区的授权关系，确定其在该工作区中的管理权限上限；同一用户在不同工作区可有不同权限。
_Avoid_: 平台管理员（平台级治理身份）、设备授权（具体应用操作许可）、当前工作区（仅浏览范围）

**共享工作区（Shared Workspace）**：多个获邀成员共同使用的同一个工作区；分享成员访问不改变其中应用和凭证的归属，也不复制上游秘密。
_Avoid_: 新建副本（没有复制资源）、跨工作区资源共享（不同归属间的另一种关系）、公开空间（共享不等于匿名开放）

**工作区邀请（Workspace Invitation）**：由有权管理成员的用户发出、用于接受指定工作区及权限的限时邀请；接受邀请建立成员关系，不直接授予设备或全部应用操作权限。
_Avoid_: 设备配对码（用于登记安装实例）、应用访问凭据（邀请不能调用应用）

**工作区管理权限（Workspace Management Permission）**：成员查看或维护工作区及应用配置的权限。它与通过 Agent 实际调用上游的操作授权分别决定，不能用可编辑配置推导出可执行任意命令。
_Avoid_: Agent Capability（实际操作授予）、凭证明文权限（秘密披露须独立控制）

**当前工作区（Current Workspace）**：管理员当前浏览与管理应用、凭证、Agent 接入及访问记录的工作区范围。切换该范围不改变资源归属，也不改变任何 Agent 已获得的授权。
_Avoid_: Agent Workspace（Agent 已授权的工作区不是管理员当前选择）、全局授权（选择管理范围不授予访问权）

**Agent Session**：绑定 Agent、Workspace、Run、Audience、入口 Scope 和有效期的一次短期授权上下文。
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

**Principal**：经过身份验证、可交给策略求值的调用主体及其 workspace/run 上下文。
_Avoid_: Account（同时可能指上游账号或管理员账号）

## MCP surface

**Tool**：Agent 可以调用的、具有稳定输入输出契约的受控操作。
_Avoid_: Command（SSH 命令是操作输入，不等同于 Tool 契约）、Function（容易把内部实现暴露给 Agent）

**Tool Contract**：Tool 的名称、版本、描述、输入输出 schema、风险、副作用、幂等和资源绑定等公开契约。
_Avoid_: Tool Config（容易包含内部 connector 或 credential 配置）

**Resource**：通过受控 URI 读取的、可复用的业务上下文或状态快照；读取 Resource 本身也需要授权。
_Avoid_: URL（Veilway Resource URI 不是任意网络地址）、File（不等同于工作区文件）

**Prompt**：可选的参数化工作流模板，用于帮助 Agent 组织任务；Prompt 不授予 Capability，也不承载 secret。
_Avoid_: Instruction（容易与系统指令或 policy 混淆）

**Invocation**：一次从输入校验、授权、执行到结果投影和审计均完成关联的 Tool 或 Resource 请求。
_Avoid_: Request（只描述 transport 层消息，缺少授权和执行语义）

**Result Projection**：将内部执行结果转换成 Tool Contract 声明的最小、结构化、脱敏 MCP 结果的过程。
_Avoid_: Passthrough（Veilway 不透传上游结果）

## Upstream and governance

**应用（Application）**：由用户命名、关联具体上游连接及访问策略的访问入口，例如“开发 MySQL”或“生产 Redis”。应用是用户管理和授权访问的对象，不等同于提供接入能力的 Plugin。
_Avoid_: Plugin（可复用的服务端扩展）、Upstream（上游系统本身，不包含 Veilway 中的访问配置）

**应用草稿（Application Draft）**：已保存连接配置、尚未完成首次可用性检测的应用；首次检测失败后仍可修正并重试，通过前不可授予 Agent 访问。草稿不是未保存的表单，也不代表已有应用暂时无法连接。
_Avoid_: 已连接（保存不证明连接可用）、已授权（检测通过不等于授予 Agent 访问）、离线应用（运行时不可达不等于草稿）

**应用待复核（Application Review Pending）**：已建立访问关系的应用因更换主机或登录账号而暂停新调用的状态；连接检测通过后，须由管理员确认恢复仍有效的原有 Agent 访问。它不代表撤销 Agent 接入，也不等同于普通连接故障。
_Avoid_: 已撤销（暂停应用调用不终止接入关系）、连接失败（身份变化复核与网络故障不同）、自动恢复（检测通过本身不恢复访问）

**应用访问策略（Application Access Policy）**：用户为某个应用设定的可访问资源与允许操作的规则。Agent 通过该应用执行操作时仍须具备相应授权，且不能超出上游账号的实际权限。
_Avoid_: Approval（单次 Invocation 的额外放行，不是应用的常设访问配置）、入口 Scope（只允许进入某类网关入口）

**SSH 目标（SSH Target）**：在某个 Workspace 内登记、可授予 Agent 访问的远端主机与账号组合。它确定网关连接的身份和位置，实际操作权限受该远端账号约束。
_Avoid_: Deploy Target（误将主机限定为部署用途）、SSH Jump Host（连接途经的跳板，不等同于获准执行命令的目标）

**SSH 主机信任（SSH Host Trust）**：将特定 SSH 连接目标与获信任的服务器公钥身份固定关联的关系；首次记录后的连接必须匹配该身份，身份更换须由管理员明确更新信任。首次信任不等于主机身份已获独立验证，也不表示账号认证成功或 Agent 已获访问授权。
_Avoid_: 登录凭证（用于证明账号身份）、连接成功（不等于建立主机信任）、自动验证（首次记录不能独立证明服务器真实性）

**Connector**：代表某类上游系统或协议、并在 Capability 约束下执行受控操作的适配器。
_Avoid_: Provider（可能指凭据提供方或 SaaS 厂商）、Proxy（Connector 不一定是网络代理）

**Plugin**：可独立安装、启用、升级和停用，并向 Veilway 提供一组受控 Connector、Tool、Resource 或 Prompt 的服务端应用扩展。
_Avoid_: Application（用户创建的具体上游访问入口）、Module（Veilway 内部代码模块，不代表可部署扩展）、Agent 接入端（位于客户端侧，承担不同职责）

**Plugin Manifest**：描述 Plugin 身份、版本、权限、契约、资源、网络范围和 capability pack 的可验证公开清单；不包含 secret。
_Avoid_: Plugin Config（运行时配置，不是扩展身份和能力声明）

**Plugin Binding**：把已启用 Plugin 绑定到某个 Workspace、Credential Reference、egress policy 和 Capability Pack 的授权关系。
_Avoid_: Installation（安装不等于对 agent 开放）、Connection（只描述某个上游身份）

**凭证（Credential）**：在某个 Workspace 内登记、由用户配置或由 Agent 封存登记的独立身份凭据实体。它拥有稳定标识，可被多个应用或目标复用绑定；其真实敏感密文在 Core 信任域内安全加密存储，不向 Agent 暴露明文。
_Avoid_: Secret（密文字节本身，而非凭据实体）、Password（仅为具体凭证类型之一，不能概括整体）

**Credential Reference**：指向受控凭证实体的内部引用；应用配置、连接定义与策略仅持有此引用，不持有敏感密文字节。
_Avoid_: Secret、Credential（在代码和配置中混淆引用与实体时）

**Approval**：对已授权但有额外风险或副作用的 Invocation 进行的、带过期时间的显式放行。Veilway 当前不实现统一审批工作流，`approval_required` 只表示静态拒绝（[ADR-0016](docs/adr/0016-no-unified-approval-idempotency.md)）。
_Avoid_: Confirmation（UI 交互词，不能表达策略状态）

**Audit Event**：记录一次决策和执行结果所需的最小可追踪事实，不包含上游 secret 或未脱敏正文。
_Avoid_: Access Log（过于窄，遗漏 policy decision 和 connector outcome）
