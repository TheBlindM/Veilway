# 借鉴 T-Shell 的 SSH 工程优化与验收计划

日期为 2026-11-21。本文保留研究后的实施计划，并在下方记录当前交付范围。未标为交付的条目仍是候选要求。事实依据见 [源码调研](85-tshell-ssh-research.md)，用户操作方案见 [交互建议](86-tshell-ssh-interaction-proposals.md)。

实施进度更新。阶段一前两项已落实首次自动记录、应用表单原地创建凭证和搜索自动绑定，见 [首轮验收](88-ssh-setup-flow-verification.md)。后续已交付经代理/跳板的自动发现、控制面连接阶段诊断和保存后检测失败的原地修复，见 [路由与恢复验收](89-routed-ssh-setup-and-recovery.md)。应用列表的路线摘要与个人 SSH 跳板快照复用也已交付，见 [路线复用说明](91-connection-route-reuse.md)。Agent 代理连接诊断已交付。整份应用复制、跨应用主机信任、PTY/SFTP 和连接池仍为后续候选。

边界更新见 [ADR-0023](adr/0023-sqlite-storage-and-proxy-boundary.md)。当前控制面只维护 SQLite；Agent 诊断覆盖已有 TCP/HTTP 连接和隧道管理，禁止新增 SSH/SQL/HTTP 执行 MCP 或接受命令字符串的执行 API。

## 现有实现作为起点

Veilway 当前采用原生连接会话。上游 SSH 认证在网关，客户端用专用临时身份连接网关 SSH 接入。网关转发无 PTY 命令 channel，已有输入 EOF、stdout/stderr、退出状态和信号、输出限制、连接期限、撤权及连接审计。[ADR-0022](/Volumes/NewSSD/IdeaProjects/Veilway/docs/adr/0022-native-connection-sessions.md:5) · [SSH channel](/Volumes/NewSSD/IdeaProjects/Veilway/crates/veilway-transport/src/native_connection/ssh.rs:438) · [权限复核](/Volumes/NewSSD/IdeaProjects/Veilway/crates/veilway-transport/src/connection_lifecycle.rs:83)

T-Shell 的桌面连接、桌面 SFTP、MCP 独立命令分别有实现。后续采用其代码时，应从实际入口追踪到使用者与收尾路径。桌面连接池和 MCP 短连接执行器的行为分别评估。[桌面连接入口](/Volumes/NewSSD/IdeaProjects/t-shell-p-master/src-tauri/src/core/ssh.rs:694) · [桌面 SFTP](/Volumes/NewSSD/IdeaProjects/t-shell-p-master/src-tauri/src/tty/sftp_manager/sftp.rs:77) · [MCP 命令入口](/Volumes/NewSSD/IdeaProjects/t-shell-p-master/src-tauri/tshell-mcp-agent/src/ssh.rs:213)

## 阶段一，完成最常用的新建与修复路径

### 1. 对齐主机信任策略与现状

**当前交付**：首次信任自动记录和后续严格比对已实现。管理员可在指纹不匹配后对比并更新对应节点，失败位置在刷新后仍可读。具体流程见 [ADR-0013](adr/0013-ssh-first-use-host-trust.md)。

**依赖**为 ADR-0013 与当前强制首次确认交互的差异处理。建议以已有决策的管理员首次自动记录为默认方向，严格首次确认保留为独立候选策略。采用另一默认值时应明确替代原决策。[既有 ADR](/Volumes/NewSSD/IdeaProjects/Veilway/docs/adr/0013-ssh-first-use-host-trust.md:3) · [当前前端](/Volumes/NewSSD/IdeaProjects/Veilway/web/src/features/applications/ApplicationForm.vue:533)

**落点**为应用保存/检测入口、主机身份策略和 `ApplicationForm.vue`。Agent 运行连接继续只读取已经保存的信任。状态可借鉴 T-Shell 的未知、匹配、变更、拒绝、不可用、超时和存储失败，更新信任使用独立动作。[T-Shell 状态](/Volumes/NewSSD/IdeaProjects/t-shell-p-master/src-tauri/tshell-host-key/src/lib.rs:77) · [T-Shell 校验器](/Volumes/NewSSD/IdeaProjects/t-shell-p-master/src-tauri/tshell-host-key/src/lib.rs:184)

**完成条件**包括首次建应用一次完成登记与检测，后续 Agent 无需网页确认，已记录密钥不匹配时拒绝认证。换钥必须绑定所读配置版本，两个维护者并发操作时旧页面不能覆盖新决定。首次自动记录与独立验证的区别应在策略说明里明确。

### 2. 凭证原地新增、搜索与绑定

**依赖**为现有凭证创建/替换接口，和对公共凭证编辑组件的职责收敛。

**落点**为 `ApplicationForm.vue`、凭证编辑组件与凭证场景选择器。界面参考 T-Shell 原地创建入口，完成时使用服务端返回的凭证 ID 回填。当前 SSH 用户名继续允许单独设置，有明确账号元数据时再预填。[T-Shell 入口](/Volumes/NewSSD/IdeaProjects/t-shell-p-master/src/views/tshell/session/components/ssh.vue:911) · [Veilway 凭证编辑](/Volumes/NewSSD/IdeaProjects/Veilway/web/src/features/workspaces/CredentialsCard.vue:244) · [绑定选择](/Volumes/NewSSD/IdeaProjects/Veilway/web/src/features/applications/ApplicationForm.vue:646)

**完成条件**包括新增后自动选中，创建失败保留输入，取消返回原表单，已配置材料无需重填，凭证启用和类型限制在服务端校验。浏览器切换应用类型或作用域后，旧请求结果不能回填到新对象。

### 3. 结构化失败阶段与恢复动作

**交付范围**为控制面检测和表单。解析、拨号、代理、主机身份、握手、认证、转发通道、超时有稳定阶段字段，并可带跳板序号。检测失败保留已保存应用和输入，修复后更新同一 ID。Agent 原生数据通道的结束原因协议仍属于阶段三工作。

**依赖**为第 1 项的主机信任结果定义。

**落点**为拨号错误、SSH 检查结果、控制面 API 错误载荷、`useApplications.ts` 与中文诊断映射。失败阶段至少区分目标解析/拨号、代理、跳板、主机身份、认证和 channel 建立。公开错误只包含可向该用户披露的上下文，技术诊断与 request/connection ID 可关联。

T-Shell 的失败就地重连有借鉴价值，其中文错误子串判断适合改为稳定类型码。Veilway 当前部分建立失败统一转为 `ssh_upstream_authentication_failed`，应在保留内部原因与用户可见信息之间建立明确映射。[T-Shell 字符串判断](/Volumes/NewSSD/IdeaProjects/t-shell-p-master/src/views/tshell/terminal/components/view.vue:445) · [当前统一失败分支](/Volumes/NewSSD/IdeaProjects/Veilway/crates/veilway-transport/src/native_connection/ssh.rs:382) · [当前错误模型](/Volumes/NewSSD/IdeaProjects/Veilway/crates/veilway-domain/src/error.rs:12)

**完成条件**为失败后能直接修改对应配置并重试同一个应用，连接失败与保存失败分别呈现。Agent 收到的退出状态保持原生语义，网关错误不冒充远端业务退出码。

## 阶段二，统一探测、保存和正式连接

### 4. 路由一致的主机发现与连接检测

**交付范围**为原生 SSH 的管理员首次配置。发现和正式连接共用路由绑定检查、地址保护与拨号器。发现固定一次解析快照、逐跳补齐缺少的 pin，配置保存继续检查版本；检测结果提交在既有事务锁内比较配置和凭证版本。真实 HTTP 代理与两跳 OpenSSH 路线已验证，协议测试另覆盖 SOCKS/TLS 代理。

**依赖**为第 1、3 项。当前发现接口接受 host/port 并使用默认路由，正式 SSH 连接则读取应用路由与凭证绑定。需要将二者收束到同一受控参数构建边界。[发现接口](/Volumes/NewSSD/IdeaProjects/Veilway/crates/veilway-transport/src/applications.rs:119) · [正式连接](/Volumes/NewSSD/IdeaProjects/Veilway/crates/veilway-transport/src/native_connection/ssh.rs:58)

**建议过程**为读取拥有权限的配置和引用，校验版本，构建路由快照，执行网络探测，再比较版本并保存结果。数据库事务覆盖最终比较和写入，网络等待使用独立 deadline。涉及秘密的跳板认证由网关解析，Agent 继续只选择获准应用。[Veilway 路由绑定检查](/Volumes/NewSSD/IdeaProjects/Veilway/crates/veilway-transport/src/native_routing.rs:105)

**完成条件**为直连、代理、单跳和多跳的检测确实使用所选路线。各跳先核验身份再认证，目标发现不绕路直连。检测期间配置变化、凭证停用或权限变化后，旧结果无法把新配置标为可用。界面首次记录与可选严格确认都继续同一次任务。

### 5. 跳板复用和配置副本

**当前交付**：路线摘要与跳板快照复用已完成，采用 [ADR-0024](adr/0024-ssh-route-snapshots.md) 的独立副本；整份应用复制尚未实现，本项不整体标记完成。

**依赖**为第 2、4 项，以及明确引用采用快照还是动态跟随的决策。

**建议**是将已有、获准使用的 SSH 定义作为编辑时的选择来源，生成应用自己的路由快照，并显示来源。若决定保存动态引用，则先定义依赖图、循环检查、引用变更失效与撤权传播。T-Shell 的递归参数构建可提供用例，Veilway 继续保留服务端路由验证和最多四跳限制。[T-Shell 构建](/Volumes/NewSSD/IdeaProjects/t-shell-p-master/src/service/builders.ts:53) · [Veilway 路由验证](/Volumes/NewSSD/IdeaProjects/Veilway/crates/veilway-domain/src/connection.rs:188)

**完成条件**为用户复用已填账号和凭证，循环链被拒绝。复制应用生成新 ID，检测结果重新建立，共享关系由用户显式设置。原应用后续变更对副本或路由的影响必须符合所选引用语义。

### 6. 主机信任存储与并发写入

**依赖**为第 1、4 项。短期可保留每应用 pin，通过统一服务处理分类与版本比较。若要跨应用复用信任，再设计所有者范围内的端点身份和迁移。

T-Shell 的首次信任写入在锁内重新分类，再使用临时文件原子替换，说明“收到确认”和“最终写入”之间还需复核。其换钥分支尚未比较批准时的旧指纹与锁内当前记录，Veilway 的首次登记和换钥都需要数据库事务及版本比较更新。候选信任身份至少讨论所有者、规范化目标、端口、密钥算法与路由隔离，按所有者隔离记录。[首次写入复核](/Volumes/NewSSD/IdeaProjects/t-shell-p-master/src-tauri/tshell-host-key/src/lib.rs:290) · [换钥分支](/Volumes/NewSSD/IdeaProjects/t-shell-p-master/src-tauri/tshell-host-key/src/lib.rs:317) · [原子写](/Volumes/NewSSD/IdeaProjects/t-shell-p-master/src-tauri/tshell-host-key/src/lib.rs:375)

**完成条件**包括并发首次登记不会创建冲突信任，旧确认无法覆盖新密钥，替换操作可追踪，取消或超时不会遗留可供以后误消费的确认。涉及多个应用时，界面明确展示替换影响。不同所有者的信任和批准互不影响。

## 阶段三，改善长连接的诊断和生命周期验证

### 7. 端到端取消与关闭证据

**部分交付**为握手取消清理。现有 russh 后台 KEX 的 IO 增加独立取消租约，取消未来任务会中断 IO；真实转发测试观察到卡在 KEX 的目标 TCP 流关闭。远端命令进程树、静默/长输出和撤权的完整证据仍按下列完成条件后续验证。

**依赖**为清楚的连接尝试身份与已有撤权机制。T-Shell 将资源租约释放和传输中止分开，值得借鉴。其桌面路径在建连完成后才注册 shell，无法从“可以关闭已开终端”推导握手阶段可取消。Veilway 可在现有实现上核对每个等待点和 drop 行为。[T-Shell 注册时序](/Volumes/NewSSD/IdeaProjects/t-shell-p-master/src-tauri/src/tty/shell_manager/manager.rs:32) · [独立中止控制](/Volumes/NewSSD/IdeaProjects/t-shell-p-master/src-tauri/src/core/ssh.rs:126) · [Veilway 命令清理](/Volumes/NewSSD/IdeaProjects/Veilway/crates/veilway-transport/src/native_connection/ssh.rs:314)

**完成条件**包括取消/超时后无幽灵连接，限额释放一次，远端登录/命令不会因过时结果重新注册。真实 OpenSSH 测试需检查延迟写入的 marker、退出与连接关闭，不以“已发送 TERM”直接证明远端进程树已经终止。对无法确认的状态明确记录。

### 8. Agent 可见的代理连接诊断

**已交付**：握手拒绝、网关已知的连接关闭原因及 HTTP 网关错误均提供编号。接入端通过 stderr 和现有 `veilway.tunnel.list` 提供反馈。连接关闭原因可与已有审计记录关联，诊断传递遵循 [ADR-0023](adr/0023-sqlite-storage-and-proxy-boundary.md)。

**范围**为已有连接建立、TCP/HTTP 转发和生命周期，不构建远程命令执行能力。

连接建立前，在现有 HTTP/DPoP 握手错误中保留安全的错误码和请求/连接编号；CLI 在 stderr 或已有状态输出中呈现。连接建立后，网关把超时、限额和撤权原因记录到现有连接日志，按连接编号关联。纯 TCP 的 EOF/RST 不能承载完整错误说明，不能把 JSON 或错误文本插入原生负载。

HTTP 上游的状态和响应保持原有语义；网关代理失败沿现有 HTTP 错误路径处理。SSH 退出状态和数据库错误由原生客户端处理，网关不定义逐命令结果模型，不接收命令字符串，不自动重放业务请求。MCP 保持已有应用发现及 tunnel open/list/close，不能增加 `ssh-exec`、`ssh.exec` 或同类工具。

**完成条件**为调用方可关联已有连接的代理失败与关闭原因，只读取自己获授权的记录。握手和关闭反馈由 [接入端 relay](../tools/agent-dpop-client/tunnel.mjs) 与 [连接会话](../crates/veilway-transport/src/native_connection.rs) 实现。

## 后续扩展需要的独立决策

| 候选 | 借鉴单元 | 进入实施前需要回答的问题 |
| --- | --- | --- |
| SSH transport 复用 | `ConnectionIdentity`、租约、poison/generation | 是否有延迟或资源瓶颈，按哪些用户/设备/来源/配置/凭证版本隔离，撤权如何结束已有 channel |
| 交互终端、SFTP | T-Shell 的工具页签、通道就绪顺序 | 用户真实任务、原生协议支持、channel 数量、访问授权、关闭和审计策略 |
| 通用本地/远程转发 | loopback 默认和规则编辑 | 固定目标与通用转发各自范围，目标解析、监听权限、撤权和会话限额 |
| 长输出恢复 | GUI terminal 的 stream ID、字节游标、gap | 输出在接入端还是网关保留，生命周期、容量、脱敏、断线后的授权 |
| 命令摘要观察 | T-Shell started/finished 摘要字段 | 审计目的、连接与 channel 关联、取消时的完整性、保留期和写失败语义 |

T-Shell 连接池以 Session ID 为键，首次拨号结束后才入池。直接迁移会遗漏 Veilway 的配置与授权维度。T-Shell MCP exec 是同步最终结果，增量游标属于 GUI 活终端，长期任务和输出恢复需要自己的规格。[连接池](/Volumes/NewSSD/IdeaProjects/t-shell-p-master/src-tauri/src/tty/manager.rs:153) · [独立 exec](/Volumes/NewSSD/IdeaProjects/t-shell-p-master/src-tauri/tshell-mcp-agent/src/ssh.rs:213) · [GUI 游标](/Volumes/NewSSD/IdeaProjects/t-shell-p-master/src-tauri/tshell-mcp-core/src/gateway/mod.rs:271)

## 可直接借鉴的模块与适配工作

| 模块 | 值得采用的部分 | Veilway 适配 |
| --- | --- | --- |
| `tshell-host-key` | 类型化 challenge、未知/变更、批准端口、首次写入锁内复核 | 数据库存储、所有者范围、配置版本及换钥并发复核 |
| `lease_pool.rs` | owner/key/resource 绑定、幂等释放、Drop 兜底 | 复用既有连接限额，明确何时确认 transport 关闭 |
| `SshTransportControl` | 独立于业务 Handle 锁的中止与关闭通知 | 适配 Veilway IO 与 runtime，先用测试定位现有缺口 |
| MCP SSH 执行循环 | 绝对 deadline、输出状态、限时清理用例 | 沿当前原生 channel 实现验证 |
| MCP CONNECT reader | 分片头读取、大小限制、保留 read-ahead | 在 Veilway 现有拨号器加入对应边界回归 |
| 表单与凭证流程 | 当前草稿检测、渐进展开、原地创建 | 使用现有 Vue 基础组件与网关凭证接口 |

模块来源见 [host-key](/Volumes/NewSSD/IdeaProjects/t-shell-p-master/src-tauri/tshell-host-key/src/lib.rs:145)、[租约](/Volumes/NewSSD/IdeaProjects/t-shell-p-master/src-tauri/src/tty/manager/lease_pool.rs:54)、[传输控制](/Volumes/NewSSD/IdeaProjects/t-shell-p-master/src-tauri/src/core/ssh.rs:126)、[MCP 执行循环](/Volumes/NewSSD/IdeaProjects/t-shell-p-master/src-tauri/tshell-mcp-agent/src/ssh.rs:213)、[CONNECT reader](/Volumes/NewSSD/IdeaProjects/t-shell-p-master/src-tauri/tshell-mcp-agent/src/ssh.rs:904)。复制实质源码时记录快照、原许可与本地修改，先检查依赖及模块边界。

## 实施验收矩阵

以下为未来验收要求，本次静态调研未执行这些用例。现有 Veilway 测试可复用，新增测试集中覆盖实际缺口。

| 场景 | 可验证结果 |
| --- | --- |
| 默认端口与修改 | 每种类型首次打开即有正确默认，改端口保存/读回一致，旧应用自定义值保留 |
| 原地凭证创建 | 新建成功自动绑定，失败/取消保留原连接草稿，密码和加密私钥实际认证通过 |
| 初次主机信任 | 默认策略符合最终决策，记录与配置版本一致，Agent 后续无需网页操作 |
| 匹配与换钥 | 匹配自动连接，变化在认证前阻断，旧确认不能覆盖新版本 |
| 代理与多跳 | 发现与连接共用路线，每跳身份与凭证分开，指定跳失败可定位 |
| 过时/并发检测 | 改地址、作用域或凭证后旧结果失效，双击和并发结果有确定归属 |
| 解析/握手取消 | 取消、超时、拒绝后无迟到注册，连接和限额最终释放 |
| 输出与退出 | stdout/stderr、stdin EOF、exit status/signal 保留，跨包秘密过滤有效 |
| 静默与长输出 | 分别触发 idle、寿命和输出限制，调用方可识别具体结束原因 |
| 远端副作用 | 客户端退出、关闭 tunnel、撤权后检查 marker 与服务端关闭证据 |
| 共享/撤权 | 移除成员、撤销设备、取消共享、替换凭证均按当前授权机制终止访问 |
| 原生范围 | 对已支持的 exec 正常工作，对未来 PTY/SFTP 等能力保持真实支持声明 |

现有真实协议入口与运行条件见 [原生连接运行说明](/Volumes/NewSSD/IdeaProjects/Veilway/docs/84-native-connection-operations.md:64)。T-Shell 的 ignored SSH/Docker 测试可提供场景，重新执行后才形成 Veilway 的验证证据。[T-Shell 真实私钥用例](/Volumes/NewSSD/IdeaProjects/t-shell-p-master/src-tauri/src/tty/private_key_e2e_tests.rs:35)

## 下一轮建议范围

后续优先收敛路线摘要与跳板复用，再按既有原生代理边界补连接诊断。研究材料保留在 `.scratch/tshell-ssh-research/`，正式结论以本文档组为入口。阶段二、三在前置约束明确后接续，P2 候选按真实需求独立决定。
