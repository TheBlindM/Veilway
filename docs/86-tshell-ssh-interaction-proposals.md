# 借鉴 T-Shell 的 SSH 交互优化建议

> 当前产品边界见 [ADR-0023](adr/0023-sqlite-storage-and-proxy-boundary.md)。SSH 执行相关源码仅用于理解原生协议与生命周期，不新增远程命令执行 MCP/API；Agent 沿已有 TCP/HTTP 代理访问应用。

日期为 2026-11-21。本文是待实施的交互建议，依据为 [源码调研](85-tshell-ssh-research.md)。已有功能和新增建议分别说明，实施顺序与验收见 [工程计划](87-tshell-ssh-engineering-plan.md)。

## 用户目标与页面主动作

应用维护者的常用目标是把一台主机配置好，之后让获授权的设备和 Agent 使用它。新建页主动作继续采用“保存并连接”，检测成功后展示应用名、复制命令和查看应用入口。运行时用户关注本次连接结果，编辑配置时关注保存的应用。T-Shell 用持久 Session 和活动终端区分这两类对象，Veilway 沿用自己的应用与连接会话名称。[T-Shell 领域定义](/Volumes/NewSSD/IdeaProjects/t-shell-p-master/CONTEXT.md:7) · [Veilway 当前保存结果](/Volumes/NewSSD/IdeaProjects/Veilway/web/src/features/applications/ApplicationsPage.vue:593)

## 1. 默认值优先，首屏按实际输入任务排布

建议的 SSH 新建首屏依次展示主机、端口、SSH 账号、登录凭证和应用名称。应用名称可以依据 `账号@主机` 提供可修改的建议，在用户手动命名后停止自动覆盖。端口预填，用户清空时明确使用默认端口，输入自定义值后完整保留。

T-Shell 已有默认端口与分层表单，也有 `username@ip:port` 名称回退，但其保存前置校验要求非空名称。因此自动命名是本报告的改进建议，需要在 Veilway 的正常提交入口落地。[表单默认](/Volumes/NewSSD/IdeaProjects/t-shell-p-master/src/views/tshell/session/components/ssh.vue:224) · [名称回退](/Volumes/NewSSD/IdeaProjects/t-shell-p-master/src/views/tshell/session/components/ssh.vue:411) · [提交校验](/Volumes/NewSSD/IdeaProjects/t-shell-p-master/src/views/tshell/session/components/ssh.vue:508)

| 字段或行为 | 默认体验 | 用户需要修改的时机 | Veilway 状态 |
| --- | --- | --- | --- |
| SSH 端口 | 22 | 使用其他端口 | 已有 |
| MySQL 端口 | 3306 | 使用其他端口 | 已有 |
| PostgreSQL 端口 | 5432 | 使用其他端口 | 已有 |
| Redis 端口 | 6379 | 使用其他端口 | 已有 |
| HTTP 端口 | 从 API URL 推导 HTTP 80、HTTPS 443 或显式端口 | 直接改 URL | 已有 |
| 出站路由 | 直连 | 需要代理或跳板 | 已有 |
| SSH 认证方式 | 从选中的密码或密钥凭证推导 | 选择另一份凭证 | 已有 |
| 输出上限 | 每流 64 KiB，放高级设置 | 工作量需要调整 | 已有，运行语义需要说明 |
| 超时、并发和描述 | 默认生效，放高级设置 | 故障排查或特殊任务 | 已有 |
| 应用名称 | 提供可改的建议名称 | 用户需要友好名称 | 新增建议 |

默认值事实由类型声明、通用默认装载和 HTTP URL 解析共同支持。输出超过上限时网关会结束当前命令连接，用户应能在结束反馈里看到原因。[端口声明](/Volumes/NewSSD/IdeaProjects/Veilway/crates/veilway-transport/src/native_connection.rs:148) · [默认装载](/Volumes/NewSSD/IdeaProjects/Veilway/web/src/features/applications/ApplicationForm.vue:326) · [HTTP 解析](/Volumes/NewSSD/IdeaProjects/Veilway/web/src/lib/http-base-url.ts:2) · [输出限制](/Volumes/NewSSD/IdeaProjects/Veilway/crates/veilway-transport/src/native_connection/ssh.rs:494)

账号由用户选择或从有权限读取的凭证账号元数据预填。SSH 账号因服务器配置而异，默认值来源必须可解释。应用默认值集中由类型声明提供，前端读取同一份声明，测试也从真实声明取得参数。

## 2. 在连接流程中创建凭证，完成后自动绑定

T-Shell 的凭证下拉支持搜索并在旁边提供新增入口，这能让用户连续完成任务。其新增完成分支只刷新下拉。Veilway 应把新增凭证的 ID 直接回填到当前槽位。[T-Shell 凭证入口](/Volumes/NewSSD/IdeaProjects/t-shell-p-master/src/views/tshell/session/components/ssh.vue:911) · [新增完成分支](/Volumes/NewSSD/IdeaProjects/t-shell-p-master/src/views/tshell/session/components/ssh.vue:633)

建议流程如下。

1. 点击“登录凭证”，输入名称搜索已有密码或密钥凭证。
2. 没有匹配项时点击“新建凭证”，保留当前主机、端口、账号和名称。
3. 选择密码或密钥，填写对应内容。密钥支持粘贴和文件导入，加密私钥显示口令输入。
4. 保存后自动选择新凭证，返回原连接表单，再继续“保存并连接”。
5. 保存失败时保留当前表单和已选择内容，错误留在当前编辑区域。

Veilway 已有凭证类型、密钥口令和应用绑定，新增工作主要在组件复用、搜索和保存后回填。当前 `BaseSelect` 有键盘选择，尚无搜索输入。建议为凭证场景提供搜索能力，保留箭头、Enter、Escape 和焦点恢复语义。[当前凭证编辑](/Volumes/NewSSD/IdeaProjects/Veilway/web/src/features/workspaces/CredentialsCard.vue:244) · [当前应用选择](/Volumes/NewSSD/IdeaProjects/Veilway/web/src/features/applications/ApplicationForm.vue:646) · [选择器键盘行为](/Volumes/NewSSD/IdeaProjects/Veilway/web/src/components/base/BaseSelect.vue:105)

编辑已配置的凭证时显示名称、类型和“已配置”，替换材料作为明确操作。T-Shell 的密码组件会把解密后的原材料填回前端，这属于桌面本地的产品选择。Veilway 的创建和替换应继续由受控网关保存材料，Agent 使用引用。[T-Shell 密码编辑](/Volumes/NewSSD/IdeaProjects/t-shell-p-master/src/views/tshell/session/components/password-input.vue:46) · [Veilway 凭证边界](/Volumes/NewSSD/IdeaProjects/Veilway/CONTEXT.md:133)

## 3. 首次信任、正常重连和主机换钥分别呈现

当前强制确认界面与 ADR-0013 的默认首次自动记录有偏差。建议先对齐已接受决策。可选严格确认属于后续策略候选，采用时再明确默认值、作用范围及迁移方式。[既有决策](/Volumes/NewSSD/IdeaProjects/Veilway/docs/adr/0013-ssh-first-use-host-trust.md:3) · [当前确认分支](/Volumes/NewSSD/IdeaProjects/Veilway/web/src/features/applications/ApplicationForm.vue:533)

| 场景 | 建议交互 | 需要保存的结果 |
| --- | --- | --- |
| 管理员首次创建并检测，使用默认策略 | 一次“保存并连接”，显示“正在记录主机身份”后继续认证 | 首次 pin、配置版本、登记人、时间 |
| 管理员预先填写已核对指纹 | 高级设置中填写，检测时严格比对 | 预置 pin 与检测结果 |
| 管理员显式启用严格首次确认 | 展示主机、端口、算法和指纹，确认后继续同一任务 | 该次确认对应的参数与指纹 |
| 已记录且匹配 | 自动核验并连接 | 本次连接结果 |
| 已记录且不匹配 | 中止连接，展示新旧身份及“核实并更新”入口 | 保留原信任及失败证据 |
| Agent 访问已有应用 | 使用保存的路由、凭证和主机信任 | 按账号/设备/共享来源记录连接会话 |

T-Shell 的 Unknown/Changed 和旧新指纹对比值得借鉴。换钥入口应展示影响的应用和路由，确认使用对应的配置版本，遇到他人同时修改时要求重新读取。首次记录后的正常访问只需自动核验。应用维护动作和 Agent 调用使用各自现有权限。[T-Shell 对话](/Volumes/NewSSD/IdeaProjects/t-shell-p-master/src/App.vue:29) · [T-Shell 替换决定](/Volumes/NewSSD/IdeaProjects/t-shell-p-master/src-tauri/tshell-host-key/src/lib.rs:203) · [Veilway 运行连接](/Volumes/NewSSD/IdeaProjects/Veilway/crates/veilway-transport/src/native_connection/ssh.rs:111)

当前 Veilway 的 pin 跟随应用配置。同一主机登记成多个应用，仍可能分别处理信任。若未来希望跨应用减少重复，应先设计“所有者范围内的端点信任”，确定规范化主机、端口、算法、代理路线的关系及替换影响。当前应据实称为“该应用已记录主机身份”。

## 4. 测试当前参数，保存失败和连接失败给出不同恢复入口

T-Shell 使用未保存表单测试连接，并在当前页面显示反馈。Veilway 可借用这个连续性，继续让主按钮完成保存与检测。增加独立“测试连接”时，测试结果必须绑定配置摘要，改地址、凭证或路由后自动失效。[T-Shell 草稿检测](/Volumes/NewSSD/IdeaProjects/t-shell-p-master/src/views/tshell/session/components/ssh.vue:757) · [Veilway 当前提交](/Volumes/NewSSD/IdeaProjects/Veilway/web/src/features/applications/ApplicationForm.vue:490)

建议显示“检查地址 → 建立路由 → 核验主机 → 登录认证 → 连接可用”的阶段状态。这里只显示实际完成的阶段。密码错误不会回到新建页，网络错误不会要求重新创建凭证，保存成功而检查失败仍定位同一个应用。

| 失败阶段 | 给用户的主要信息 | 当前上下文中的操作 |
| --- | --- | --- |
| 保存 | 配置未保存或存在版本冲突 | 保留草稿，重试保存或重新读取 |
| DNS/TCP | 主机无法解析、拒绝连接或超时 | 修改主机/端口，重试 |
| 代理/跳板 | 哪个配置阶段或哪一跳失败 | 打开对应路由设置 |
| 主机信任 | 已记录身份与当前身份不一致 | 核实后更新信任 |
| 认证 | 远端拒绝账号或凭证 | 更换账号/绑定凭证后重试 |
| 运行结束 | 正常退出、输出限制、超时或撤权 | 查看本次结果和连接 ID |

这些是建议的结构化结果，当前实现尚未完整提供阶段码。技术细节可展开，主文案使用中文并给出可操作的下一步。[当前错误模型](/Volumes/NewSSD/IdeaProjects/Veilway/crates/veilway-domain/src/error.rs:12) · [当前检测反馈](/Volumes/NewSSD/IdeaProjects/Veilway/web/src/features/applications/useApplications.ts:166)

## 5. 跳板和同类主机复用已经填写的信息

T-Shell 可选择已有 SSH Session 作为跳板，也可复制现有 Session。Veilway 已有跳板配置，新增的体验应将重复填写改为选择获准引用的定义，再形成供网关校验的路由快照。目标账号、跳板账号和凭证分别显示。[已有跳板选择](/Volumes/NewSSD/IdeaProjects/t-shell-p-master/src/views/tshell/session/components/proxy-form.vue:126) · [复制连接](/Volumes/NewSSD/IdeaProjects/t-shell-p-master/src/views/tshell/session/index.vue:399) · [Veilway 当前跳板字段](/Volumes/NewSSD/IdeaProjects/Veilway/web/src/features/applications/ApplicationForm.vue:700)

建议路由摘要按顺序展示“网关 → 出站代理 → 跳板一 → 跳板二 → 目标”。高级设置可编辑各阶段。目标指纹应从该路线获取，当前直连发现接口需要工程扩展后才能支持此体验。

应用副本保留允许复用的配置和凭证引用，生成新应用 ID。新目标需要重新检测，个人分组与共享关系分别处理。复制弹窗需清楚标出继承了什么，以及哪些配置正在等待首次检查。[Veilway 草稿语义](/Volumes/NewSSD/IdeaProjects/Veilway/CONTEXT.md:118) · [共享与个人分组决策](/Volumes/NewSSD/IdeaProjects/Veilway/docs/adr/0020-simpler-application-and-device-flows.md:16)

## 6. 重连恢复使用同一应用，执行结果需要去重语义

T-Shell 会在原终端显示错误，支持回车重连并重新读取保存参数。Veilway 可沿用“保留上下文 → 修正 → 再试”的体验。普通网页应保留明确重试按钮，防抖之外还需要整个请求期间的 busy 状态和过时结果保护。[T-Shell 恢复流程](/Volumes/NewSSD/IdeaProjects/t-shell-p-master/src/views/tshell/terminal/components/view.vue:1041) · [Veilway 当前互斥](/Volumes/NewSSD/IdeaProjects/Veilway/web/src/features/applications/useApplications.ts:166)

Agent 侧需要区分重新建立连接和重新执行命令。连接断开后，应报告命令退出状态是否已知及网关关闭原因，重试由调用方结合任务语义决定。已有本地监听器与每条连接会话分别展示各自 ID，便于定位。当前 tunnel 监听器可承载多个本地客户端，单个监听器 ID 无法唯一标识一次命令。[监听器与客户端](/Volumes/NewSSD/IdeaProjects/Veilway/tools/agent-dpop-client/tunnel.mjs:261) · [当前关闭反馈](/Volumes/NewSSD/IdeaProjects/Veilway/tools/agent-dpop-client/tunnel.mjs:99)

## 7. 未来扩展入口沿用应用上下文

T-Shell 将 SFTP 和端口转发放在当前 SSH 工具的页签，沿用保存的连接信息。这个入口组织方式可以用于未来扩展。Veilway 当前拒绝 PTY、shell 和 subsystem，后续每项能力需有真实协议实现、授权、限额、生命周期和验收后再展示入口。[T-Shell SFTP 页签](/Volumes/NewSSD/IdeaProjects/t-shell-p-master/src/views/tshell/terminal/components/ssh-footer.vue:209) · [Veilway 当前协议范围](/Volumes/NewSSD/IdeaProjects/Veilway/crates/veilway-transport/src/native_connection/ssh.rs:274)

若未来增加转发管理，界面应分别显示规则已保存、已启用、正在建立、实际监听成功与失败。T-Shell 当前规则卡片根据持久 `status` 展示启用状态，这只能证明规则配置状态。[规则卡片](/Volumes/NewSSD/IdeaProjects/t-shell-p-master/src/views/tshell/terminal/components/port-forwarding.vue:124)
