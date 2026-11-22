# T-Shell SSH 借鉴调研与优化清单

> 当前产品边界见 [ADR-0023](adr/0023-sqlite-storage-and-proxy-boundary.md)。SSH 执行相关源码仅用于理解原生协议与生命周期，不新增远程命令执行 MCP/API；Agent 沿已有 TCP/HTTP 代理访问应用。

调研日期为 2026-11-21。本文是基于本地源码的研究结论和后续建议，尚未成为实施规格。本轮产出文档。

## 阅读入口

| 文档 | 用途 |
| --- | --- |
| 本文 | 查看结论、优先级、Veilway 已有能力和借鉴边界 |
| [SSH 交互优化建议](86-tshell-ssh-interaction-proposals.md) | 查看新建、凭证、主机信任、路由、失败恢复的目标流程 |
| [SSH 工程优化与验收计划](87-tshell-ssh-engineering-plan.md) | 查看模块落点、依赖顺序、并发与撤权约束、验收场景 |
| [SSH 创建流程优化与验收](88-ssh-setup-flow-verification.md) | 查看阶段一（直连首次发现与原地凭证）已实现行为与验证证据 |
| [SSH 路由首次配置与失败恢复](89-routed-ssh-setup-and-recovery.md) | 查看阶段二（代理/多跳发现、KEX 取消与阶段诊断）已实现行为与验证证据 |
| [Tabby 与 russh-napi SSH 调研](89-tabby-ssh-research.md) | 查看对照 Tabby 与 `russh-napi` 的增量改进清单及负面教训 |
| [Tabby 借鉴工程规格与执行计划](90-tabby-ssh-engineering-plan.md) | **AI Review 与执行主入口**：两轴审查清单、设计决策、逐票任务与验证命令 |

## 研究依据

T-Shell 源目录为 `/Volumes/NewSSD/IdeaProjects/t-shell-p-master/`，其 `package.json` 标记版本 `2.0.6`。这个目录没有可解析的 Git 提交，本报告将其视作一份本地快照。本次核对了 Vue 表单与调用链、Rust SSH 传输和主机信任模块、MCP 接入以及测试定义，未启动 T-Shell 桌面端或运行其 SSH/Docker 测试。[项目说明](/Volumes/NewSSD/IdeaProjects/t-shell-p-master/README.md:1) · [版本字段](/Volumes/NewSSD/IdeaProjects/t-shell-p-master/package.json:2)

Veilway 对照对象是本次工作树，包括前几轮的表单简化和原生连接改造。下面的“已有”表示存在对应源码，“待验证”表示仍需运行验证。T-Shell 的 Session 是保存的连接定义，对应 Veilway 的应用配置。活动终端、Agent Session 与连接会话各有自己的身份。[T-Shell 领域定义](/Volumes/NewSSD/IdeaProjects/t-shell-p-master/CONTEXT.md:7) · [Veilway 领域定义](/Volumes/NewSSD/IdeaProjects/Veilway/CONTEXT.md:27)

独立研究材料按代码、交互和 Agent 三部分保存，包含更细的源文件定位。源文件哈希清单用于以后检查快照是否变化。[后端证据](/Volumes/NewSSD/IdeaProjects/Veilway/.scratch/tshell-ssh-research/backend-findings.md) · [交互证据](/Volumes/NewSSD/IdeaProjects/Veilway/.scratch/tshell-ssh-research/ux-findings.md) · [Agent 证据](/Volumes/NewSSD/IdeaProjects/Veilway/.scratch/tshell-ssh-research/agent-findings.md) · [快照清单](/Volumes/NewSSD/IdeaProjects/Veilway/.scratch/tshell-ssh-research/source-snapshot.json)

## 最值得借鉴的方向

T-Shell 的价值集中在连续完成连接任务的细节。默认值减少输入，凭证引用减少重复维护，当前表单可以直接检测，失败保留上下文，已保存的定义可以再次打开或复制。后端把主机身份判断、等待确认、传输控制与资源份额分开处理。这些结构与 Veilway 的 Agent 网关目标有交集，需要按应用所有者、配置版本和实际授权来源适配。[SSH 表单](/Volumes/NewSSD/IdeaProjects/t-shell-p-master/src/views/tshell/session/components/ssh.vue:224) · [主机信任接口](/Volumes/NewSSD/IdeaProjects/t-shell-p-master/src-tauri/tshell-host-key/src/lib.rs:100) · [资源租约](/Volumes/NewSSD/IdeaProjects/t-shell-p-master/src-tauri/src/tty/manager/lease_pool.rs:54)

### 优先级与现状对照

P0 表示下一轮应先处理的操作障碍和设计偏差，P1 表示随后补齐的常用能力，P2 表示需要独立产品决策的扩展。该顺序用于后续规格收敛，任务状态仍为建议。

| 优先级 | 可以借鉴的做法 | Veilway 当前情况 | 建议结果 |
| --- | --- | --- | --- |
| P0 | 基础连接只展示必要字段，默认值可以改 | 已有端口默认、描述与输出上限折叠 | 保留并回归，继续明确单位与实际生效值 |
| P0 | 在连接表单中搜索、复用和新增凭证 | 已有凭证引用和认证方式推导，表单缺少原地创建入口 | 创建后自动选中，保留连接草稿 |
| P0 | 首次主机身份与已记录密钥变更有不同状态 | 当前原生表单要求首次手动确认，与 ADR-0013 自动首次记录的决策有偏差 | 先对齐决策，再统一新建、检测与运行路径 |
| P0 | 失败原地修正，重试沿用保存对象 | 已有失败反馈和重试，错误仍混用大类码与消息文本 | 给出失败阶段及具体修复入口 |
| P1 | 用当前草稿检测，保存并连接完成整条任务 | 当前先保存再检查，指纹发现仅支持直连 | 统一检测数据和路由，避免测试旧配置或路由外目标 |
| P1 | 同类主机从已有连接复制 | 当前应用菜单没有复制入口 | 复制配置与获准绑定，重建 ID 和检查状态 |
| P1 | 跳板选择已有 SSH 定义，减少再填一套参数 | 已有最多四级跳板配置，需逐跳填写 | 引入受所有者与凭证权限约束的复用方式 |
| P1 | 未知、匹配、变更密钥由同一策略入口判断 | 原生 SSH pin 存在应用配置，旧 SSH target 另有检测路径 | 收敛主机信任状态与替换语义，控制并发更新 |
| P1 | 取消、断线和重连有确定的资源生命周期 | 已有 TERM 清理、期限和撤权机制 | 扩展真实 SSH 的副作用与资源释放验证 |
| P1 | 执行结果与连接失败原因清楚可见 | 已转发退出状态，网关中断可能只体现为 OpenSSH 255 | 向正确的发起进程反馈受控结束原因和连接 ID |
| P1 | 搜索与分组帮助复用已有记录 | 已有名称/地址搜索和分组 | 将增量工作集中在凭证搜索、复制与定位 |
| P2 | 连接池以租约管理资源份额 | 当前原生路径以独立连接会话承载访问 | 有实测瓶颈后再评估池化和权限隔离 |
| P2 | SFTP、终端、转发沿用已选连接上下文 | 当前原生 SSH 明确提供无 PTY 命令 channel | 先决定扩展范围，再设计协议和审计 |
| P2 | 有界输出、游标和命令摘要 | 已有每流输出上限与连接审计 | 按实际需求评估接入端捕获或 channel 观察器 |

表中依据分别见下列源码对照及两份后续文档。

## 六组源码结论

### 1. 默认值与凭证复用，应直接吸收

T-Shell 的 SSH 默认使用端口 22 和直连，基本、高级与登录脚本分层。凭证模式提供可搜索选择和原地新增，用户能够复用用户名与认证材料。新增完成分支只刷新选项，尚未自动选中返回对象，这一步适合在 Veilway 中补完整。[默认与分层](/Volumes/NewSSD/IdeaProjects/t-shell-p-master/src/views/tshell/session/components/ssh.vue:224) · [凭证选择](/Volumes/NewSSD/IdeaProjects/t-shell-p-master/src/views/tshell/session/components/ssh.vue:911) · [新增完成](/Volumes/NewSSD/IdeaProjects/t-shell-p-master/src/views/tshell/session/components/ssh.vue:633)

Veilway 当前已有 schema 默认值、SSH 22、MySQL 3306、PostgreSQL 5432、Redis 6379，输出上限 65536 字节放在高级设置，SSH 认证方式由凭证类型推导。后续重点是原地新增凭证和搜索。用户名预填需要可授权读取的账号元数据，避免为省一个输入而向 Agent 下发秘密。[默认装载](/Volumes/NewSSD/IdeaProjects/Veilway/web/src/features/applications/ApplicationForm.vue:326) · [默认端口定义](/Volumes/NewSSD/IdeaProjects/Veilway/crates/veilway-transport/src/native_connection.rs:148) · [SSH 配置与输出上限](/Volumes/NewSSD/IdeaProjects/Veilway/crates/veilway-transport/src/native_connection/ssh.rs:20) · [认证方式推导](/Volumes/NewSSD/IdeaProjects/Veilway/web/src/features/applications/ApplicationForm.vue:553)

### 2. 主机信任值得模块化，首次流程要先对齐产品决策

T-Shell 用 `Unknown / Changed` 表示两类需要处理的主机身份，`Trust / Replace / Reject` 表示用户决定。匹配既有记录后直接继续，替换使用独立分支。界面展示主机、端口、算法、来源和新旧指纹，换钥需要额外核对。后端合并同 host、port、fingerprint 的等待者，并在最后一个等待者离开时清理请求。[状态与决定](/Volumes/NewSSD/IdeaProjects/t-shell-p-master/src-tauri/tshell-host-key/src/lib.rs:77) · [校验](/Volumes/NewSSD/IdeaProjects/t-shell-p-master/src-tauri/tshell-host-key/src/lib.rs:184) · [对话](/Volumes/NewSSD/IdeaProjects/t-shell-p-master/src/App.vue:29) · [等待者清理](/Volumes/NewSSD/IdeaProjects/t-shell-p-master/src-tauri/src/agent/gateway/tauri_bridge.rs:135)

Veilway 的 ADR-0013 已接受管理员首次检测自动记录、后续严格匹配、换钥明确更新。当前 `ApplicationForm.vue` 的“获取指纹 → 确认指纹并连接”多了一次强制确认。本报告将其列为现状偏差。推荐下一次实施对齐已接受决策，严格手动确认可作为可选策略候选。用户对首次确认方式的提问不能直接当作批准更改默认策略。[既有决策](/Volumes/NewSSD/IdeaProjects/Veilway/docs/adr/0013-ssh-first-use-host-trust.md:3) · [当前确认分支](/Volumes/NewSSD/IdeaProjects/Veilway/web/src/features/applications/ApplicationForm.vue:533)

当前网关运行连接使用应用保存的 pin，接入端从经过认证的网关取得网关公钥并生成专用 `known_hosts`，使用 `StrictHostKeyChecking yes` 和 `BatchMode yes`。这已经支持应用建好后 Agent 自动访问。T-Shell 的全局 GUI 批准队列适合桌面场景，Veilway 可借状态模型，将首次信任留在维护应用的控制面。[上游校验](/Volumes/NewSSD/IdeaProjects/Veilway/crates/veilway-connect/src/lib.rs:698) · [接入端网关身份](/Volumes/NewSSD/IdeaProjects/Veilway/tools/agent-dpop-client/tunnel.mjs:153)

### 3. 检测、保存、连接应共用参数和恢复上下文

T-Shell 可用当前未保存表单执行测试，保存并连接使用同一份输入，列表支持从已有定义创建副本。失败会保留当前终端并给出重连入口。它也存在名称回退被前置校验挡住、重连只有防抖、错误依赖字符串判断的情况，需要按实际分支阅读。[草稿测试](/Volumes/NewSSD/IdeaProjects/t-shell-p-master/src/views/tshell/session/components/ssh.vue:823) · [保存并连接](/Volumes/NewSSD/IdeaProjects/t-shell-p-master/src/views/tshell/session/components/ssh.vue:504) · [复制](/Volumes/NewSSD/IdeaProjects/t-shell-p-master/src/views/tshell/session/index.vue:399) · [重连](/Volumes/NewSSD/IdeaProjects/t-shell-p-master/src/views/tshell/terminal/components/view.vue:1041)

Veilway 当前先保存应用再检查，失败会作为结果回到列表。指纹发现接口只接收 `NetworkEndpoint`，按默认直连路由拨号，而正常连接会读取代理及跳板配置。因此“代理/跳板连接也能自动取得目标指纹”仍属于真实缺口。应先统一受控探测和正式连接的参数构建，再补跨路由自动登记。[保存与检查](/Volumes/NewSSD/IdeaProjects/Veilway/web/src/features/applications/ApplicationForm.vue:561) · [指纹发现](/Volumes/NewSSD/IdeaProjects/Veilway/crates/veilway-transport/src/applications.rs:119) · [正式路由](/Volumes/NewSSD/IdeaProjects/Veilway/crates/veilway-transport/src/native_routing.rs:105)

### 4. 资源生命周期可借，连接池需要重新评估

T-Shell 的连接定义 ID、活动 ShellToken、资源租约各司其职，释放有幂等保护。独立的传输中止控制可在业务持有 russh Handle 锁时唤醒 I/O，这比仅发送一个关闭消息更值得学习。[身份](/Volumes/NewSSD/IdeaProjects/t-shell-p-master/src-tauri/src/tty/manager/connection_identity.rs:3) · [资源租约](/Volumes/NewSSD/IdeaProjects/t-shell-p-master/src-tauri/src/tty/manager/lease_pool.rs:135) · [传输中止控制](/Volumes/NewSSD/IdeaProjects/t-shell-p-master/src-tauri/src/core/ssh.rs:126)

但它的池按 Session ID 复用，在拨号完成后才插入候选，身份不包含配置版本。该调用顺序存在并发首连重复拨号及旧配置复用的候选风险，本次未运行复现。Veilway 已按应用、用户、设备、来源和凭证版本复核长连接，池化方案必须保留这些维度。[入池时序](/Volumes/NewSSD/IdeaProjects/t-shell-p-master/src-tauri/src/tty/manager.rs:153) · [Veilway 版本及权限复核](/Volumes/NewSSD/IdeaProjects/Veilway/crates/veilway-transport/src/connection_lifecycle.rs:83)

### 5. Agent 侧需要更好的诊断，现有原生能力应继续使用

T-Shell 的独立 MCP exec 返回 stdout/stderr、退出码、耗时和截断状态。其连接与命令各有 deadline。GUI 共享终端另有输出游标，两条路径的结果保留方式不同。[独立 exec](/Volumes/NewSSD/IdeaProjects/t-shell-p-master/src-tauri/tshell-mcp-agent/src/ssh.rs:213) · [命令结果](/Volumes/NewSSD/IdeaProjects/t-shell-p-master/src-tauri/tshell-mcp-agent/src/lib.rs:842) · [共享终端游标](/Volumes/NewSSD/IdeaProjects/t-shell-p-master/src-tauri/tshell-mcp-core/src/gateway/mod.rs:271)

Veilway 已有 stdin、EOF、stdout/stderr、exit status/signal 转发，输出限制、期限、撤权及连接审计也有实现。更直接的优化是让 Agent 得知 `output_limit`、授权撤销、连接寿命到期等网关结束原因，而不必遇到 OpenSSH 255 后再由用户查网页。连接级诊断可沿现有数据通道与连接 ID 设计，继续遵循原生连接架构。[原生转发](/Volumes/NewSSD/IdeaProjects/Veilway/crates/veilway-transport/src/native_connection/ssh.rs:438) · [结束原因](/Volumes/NewSSD/IdeaProjects/Veilway/crates/veilway-transport/src/native_connection.rs:813) · [当前接入端关闭处理](/Volumes/NewSSD/IdeaProjects/Veilway/tools/agent-dpop-client/tunnel.mjs:99) · [ADR-0022](/Volumes/NewSSD/IdeaProjects/Veilway/docs/adr/0022-native-connection-sessions.md:5)

### 6. 协议范围、兼容策略和测试结论要逐条核对

T-Shell 的桌面和 MCP 侧分别实现 SSH 路径。桌面 `core/proxy.rs` 的 CONNECT 分支只读取一块数据，MCP 侧采用缓冲读取并保留已预读字节。桌面 `tty/ssh.rs` 整份是被注释的旧实现。读取文件名或枚举不足以证明当前能力。[桌面 CONNECT](/Volumes/NewSSD/IdeaProjects/t-shell-p-master/src-tauri/src/core/proxy.rs:405) · [MCP CONNECT](/Volumes/NewSSD/IdeaProjects/t-shell-p-master/src-tauri/tshell-mcp-agent/src/ssh.rs:904) · [历史文件](/Volumes/NewSSD/IdeaProjects/t-shell-p-master/src-tauri/src/tty/ssh.rs:1)

真实 SSH/Docker 回归中有检查远端用户、锁占用下恢复和 transport 释放的测试，部分被标记为 ignored。适合借用的是这些验收问题，实际执行结果需要在 Veilway 环境重新取得。[私钥回归](/Volumes/NewSSD/IdeaProjects/t-shell-p-master/src-tauri/src/tty/private_key_e2e_tests.rs:35) · [监控故障回归](/Volumes/NewSSD/IdeaProjects/t-shell-p-master/src-tauri/src/tty/shell_manager/monitor_e2e_tests.rs:2122)

## 采用方式

第一轮优先落实凭证原地创建、首次信任策略对齐、结构化失败恢复。第二轮收敛探测/保存/连接参数、补跳板复用、复制应用和 Agent 诊断。连接池、交互终端、SFTP、通用转发和持久输出分别进入独立设计，明确收益和协议边界后再实施。每阶段的验收见 [工程计划](87-tshell-ssh-engineering-plan.md)。

根许可证文件写明 MIT，后续复制实质源码时应保留原版权和许可文本，并记录具体文件、快照及本地修改。本次调研提炼结构与行为，源码移植仍需核对各模块自身依赖。`tshell-host-key` 还耦合 russh 公钥类型、同步文件操作及平台权限，Veilway 更适合参考状态契约并适配现有数据库事务。[许可文本](/Volumes/NewSSD/IdeaProjects/t-shell-p-master/LICENSE:1) · [模块依赖](/Volumes/NewSSD/IdeaProjects/t-shell-p-master/src-tauri/tshell-host-key/Cargo.toml:10)
