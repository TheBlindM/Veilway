# Agent 接入 V2.0：P0 核心实现与验证

> PostgreSQL 控制面存储相关段落已过时，见 [ADR-0023](adr/0023-sqlite-storage-and-proxy-boundary.md)。当前只维护 SQLite；旧 PostgreSQL 迁移、测试和部署记录不是当前支持承诺或待办。上游 PostgreSQL 应用代理不受影响。

本文记录 2026-10-14 的实现与验收。现行本地账号的设备接入见 [ADR-0021](adr/0021-account-bound-agent-access.md)。

日期：2026-10-14。依据：[需求原文](requirements/agent-onboarding-v2-2026-10-13.md)、[改造前分析](58-agent-onboarding-v2-code-analysis.md)、[ADR-0008](adr/0008-browser-device-enrollment.md)。用户明确开发阶段不保留旧接入兼容。

状态：真实 Rust 服务与控制台已更新。公开配置、浏览器配对、设备授权、JWT/DPoP、独立运行会话及即时撤销已实现；公开 npm 发布和 Windows/Linux 原生运行验证尚未完成。不能将此记录理解为全部平台与分发验收完成。

## 当前体验

1. `/credentials` 独立管理凭证及应用引用；`/applications` 管理真实 SSH 草稿、连接检测、首次主机指纹记录与身份变更复核。
2. `/agents` 生成 Codex TOML 或 Claude/Cursor/Windsurf MCP JSON。配置只含公开 URL、工作区与客户端显示类型，使用当前网关按 SHA-256 提供的 `@veilway/agent@0.3.0-dev.2` 包。终端备用登录命令也引用实际存在的同一包。
3. 新电脑生成本地 P-256 身份并发起申请。MCP initialize 立即完成，客户端主动打开系统默认浏览器，URL fragment 只带公开配对码，页面自动核对申请；未登录先登录，随后回到同一码。可调用 `veilway.status`、`veilway.login`，后台等待不会让初始化卡在浏览器批准阶段。同机并发窗口每份申请自动只打开一次；显式 login 可重新打开，失败或 `VEILWAY_OPEN_BROWSER=0` 时返回手动入口。
4. `/device` 输入公开配对码，管理员核对申请、公钥指纹和工作区，显式选择应用。没有默认选择；启用应用操作与批准设备是分别发起的动作。
5. 同一私钥消费申请并获得 Installation，多个窗口共享设备身份、各自持有独立 JWT/MCP 状态与运行会话。短期 JWT 续期保留运行会话 ID。
6. `/devices` 管理已登记设备的应用范围、运行记录和撤销；pending 不显示为已登记设备。正常退出结束自己的运行会话；last-seen 不宣称实时在线。

工作区高级设置已移除手工 Agent 和 Client Key 创建入口。高级 Capability 授予必须选择有效设备，不能悄悄创建新设备不会继承的工作区全局授予。旧 Key 页面及依赖旧公共 session API 的 Web 测试已退役，替换为新设备合同；Quota/撤销核心仍由现有 Rust、Web 单元和页面合同覆盖。

## 实现边界

Enrollment、Installation、Runtime Session 是独立领域对象。Installation ID 内部复用 AgentId UUID 作为策略主体，client_keys 行仅保存公钥绑定和会话上限；不向新客户端发出长期 vwk 凭据，不建立 AgentConnection 映射。

注册与消费、批准、撤销、应用范围更新都使用数据库事务和一致锁序。JWT 使用已有 RS256，DPoP 使用已有 ES256/P-256、方法/原始目标/nonce/token hash/公钥绑定及持久防重放机制。线上校验撤销状态，不能只验 JWT 签名。

设备只读取自身明确授予的 Capability。目录与实际执行准入同时过滤，避免继承工作区全局 `credentials.create` 等工具。批准和消费均复检应用资格；SSH 的草稿或待复核状态继续阻止调用。

登记消费后十分钟内，同一 sender 和私有配对凭据可恢复同一 Installation。客户端不以本地展示码截止时间提前生成新 key；服务端确认申请过期或被清理后，下一次显式 login 或新的 MCP 启动才重新申请；当前等待进程不自动循环创建申请。撤销后重新登录需要明确 `--force` 和新浏览器批准。

本地 Unix 身份文件/目录采用 0600/0700、所有者/符号链接检查、原子写入、fsync/rename；Windows 分别检查目录和私钥文件实际 ACL、owner 与重解析属性，临时文件写入私钥前设置独立 ACL。Windows 动态测试已加入 CI，但本机为 macOS，没有 Windows 通过记录。

认证时间观察与业务状态通过 savepoint 分离：受控领域拒绝回滚业务写入、可靠提交高水位；数据库/序列化失败保持整个事务回滚。正在执行的 MCP 调用可收到取消，排队及认证准备中的已取消请求不会进入业务执行。队列最多 64 项，满载时仍处理取消通知；网关取消后返回空 202 响应也转换为明确的取消结果。MCP POST 超时为 130 秒，覆盖服务端 120 秒执行上限，认证请求仍为 30 秒；真实 31 秒调用合同通过。业务结果不确定时不自动重试。

P0 批准人使用现有 Bootstrap/OIDC 平台管理员。未建立工作区成员/所有者模型；设备名称、hostname 和 client type 只是客户端显示信息。`devices` CLI 显示当前本机登记；全设备管理在 Web。logout 清本机身份，不代替网关撤销。

## 数据升级与回退

SQLite 0024/0025、PostgreSQL 0014/0015 新增登记、设备、运行会话、JWT关联及速率表，并撤销旧托管 Connection 所关联的 key/session/capability，再移除连接表。没有旧协议兼容路由；旧 `/api/v1/sessions` 返回 404，新 token 入口为 `/api/v1/auth/token`。

本地实际升级前停止旧服务，使用 SQLite backup API 保存 `.scratch/device-onboarding/dev-before-v2.db`（0600）。升级报告在 `.scratch/device-onboarding/dev-upgrade-report.json`（0600），仅包含计数和主密钥指纹，没有明文凭证。

升级前后保留：1 个工作区、2 个 SSH 应用、2 份凭证；master key 指纹保持一致。原有 2 个旧托管接入已退役；新设备列表从新的浏览器批准流程建立。真实服务监听 `127.0.0.1:8088`，控制台从 `web/dist` 提供，并以独立后台进程保持运行。最终下载包 SHA-256 和全部 8 个源文件逐字核对通过。

回退采用停机后的整库恢复，不提供不完整的 down migration：停止新服务，保留当前库的独立备份，恢复升级前数据库，并配套恢复改造前源码/二进制和同一 master key。改造前源码快照为 `.scratch/device-onboarding/source-before-v2.tar.gz`，SHA-256 `ee885e77302bfa0c480c1026cbb0ded015551543ac631724347695dd2fbe3429`。不能混用新旧服务，也不能将新写入记录自动合并进旧库。本次没有执行回退或删除工作区/凭证。

## 审查与证据

使用 `code-review` 技能对固定源码快照分别进行了 Standards 与 Spec 只读审查，真实阻断项均已修复：

| 审查轴 | 问题 | 修复与回归 |
| --- | --- | --- |
| Standards | 到期拒绝回滚认证高水位 | savepoint 与外层受控提交；到期拒绝后的时钟回拨测试通过，已有 SQL 失败完整回滚测试通过 |
| Standards | stdio 丢弃取消、长调用阻塞通知 | 独立取消处理，跟踪排队/准备请求；运行中、排队、token exchange 取消合同通过 |
| Spec | 原验证码期限截断消费恢复窗口 | 服务端期限为准，保留原 sender；重启恢复同一私钥/Installation 测试通过 |
| Spec | Windows 仅验证目录 ACL | 文件自身 ACL/owner/reparse 校验，临时文件先设 ACL；Windows 专项测试由平台矩阵执行 |
| 复核 | GC 后普通 login 复用已清理申请 | 权威 AUTH_REQUIRED 将申请转为终态，下一次显式 login 新建；回归通过 |
| 复核 | 空取消响应及短 HTTP 超时 | 真实空 202 取消合同、64 项队列边界与 31 秒 MCP 调用回归通过 |

截至当前已完成：

- Web 格式、严格 lint、类型检查及生产 build；71 项单元测试通过。
- Node 22 项合同：21 通过，Windows ACL 专项在 macOS 跳过 1 项。包括真实 CLI stdio、TLS/nonce、跨进程身份、恢复与取消。
- 严格 workspace Clippy `-D warnings` 通过；登记仓库 3 项及 JWT/DPoP 仓库 12 项测试通过，PostgreSQL 专项仓库测试需要显式 Docker 运行。
- 最新运行包的真实 CLI/npx → 校验 TLS → Rust Gateway → SQLite/PostgreSQL 均通过。每种数据库验证两台电脑独立身份、同机两个运行会话、短 JWT 续期保持运行 ID、即时撤销与 stdout 泄露检查。此项的占位 SSH 仅用于目录，未执行连接；真实 SSH 检测和执行由 Rust wire 合同验证。
- SSH 密钥、证书、跳板指纹、真实检测和恢复合同：26 通过，5 个显式外部环境用例未启用。轮换测试复用同一凭证引用，路线变更通过真实管理员检测/恢复；未绕过生产复核门禁。
- 真实本地控制台已通过浏览器检查：保留原应用、独立凭证页、公开配置、设备页与配对入口均可用。

`veilway-credential --no-default-features` 检查已通过。Rust workspace 单线程运行完成前 69 套、382 项通过，在 HTTP 测试夹具处发现 6 项失败：凭证测试未设置测试主密钥、撤销路径误指向隔离签发夹具。修正后 HTTP 合同 77/77 通过（7 项外部环境测试未启用）；剩余代理套件另有一处隔离签发路由缺失，修正后 16/16 通过。各 crate 的运行测试合计 475 项通过、79 项显式环境测试未启用；该结果来自 workspace 已通过部分和失败套件的定向复查，不声称原始 workspace 命令退出为成功。workspace 文档测试与修正夹具后的 transport Clippy `-D warnings` 均通过。首次默认并发全量测试的既有 runtime_preflight 出现 4 项进程启动/预检超时，原 deadline 未放宽；该文件单线程复查 11/11 通过。新 Web browser/live 设备合同已替换旧接入测试，本次未执行其自动浏览器套件；上面的浏览器检查为实际控制台人工自动化检查。

本地证据日志位于 `/tmp/veilway-device-*.log`。关键文件：`web-finished-tests`、`final-node`、`sqlite-complete`、`postgres-complete`、`clock-recheck`、`final-clippy`、`final-build`、`final-workspace`、`http-final-contracts`、`proxy-final-contracts`、`final-doctests`、`final-http-clippy`、`ssh-final-contracts`、`credential-no-default`（统一前缀与 `.log` 后缀）。

## 尚未完成的分发与平台验收

`npm pack` 为 8 个允许文件，没有服务器密钥、env、本机身份或测试目录。`npm whoami` 返回 ENEEDAUTH，未执行公开 npm publish。当前可测试的配置使用实际网关托管包，不能声称 Registry 上已经发布该版本。

CI 配置了 Node 22/24 × Windows/macOS/Linux 矩阵与 Windows 文件 ACL 损坏测试。本机完成 macOS CLI/npx 测试及 Docker PostgreSQL 测试；Windows/Linux 原生 Host、ACL、路径/quoting 实测仍需相应 runner 的通过记录。完整 Access Profile、成员角色、通用 OAuth discovery 与生产规模验证属于后续阶段。

## 2026-10-14：主动打开浏览器补齐

`@veilway/agent@0.3.0-dev.2` 增加系统浏览器启动边界：macOS `open`、Linux `xdg-open`、Windows PowerShell `Start-Process`。URL 不经 shell 插值，启动器输出不进入 MCP stdout；启动失败仍继续等待配对。自动启动的尝试在身份锁内持久化，避免同机多窗口重复开页；显式 login 可以重新打开。

浏览器 `/device#code=ABCD-1234` 自动填码并读取申请，不自动批准或选择应用。Bootstrap 登录路由保留目标 fragment；OIDC HTTP 与持久登录事务共用安全回跳校验，仅对 `/device` 开放固定 4+4 位大写字母/数字公开码。其他 query/fragment、外部地址、路径穿越及损坏配对码仍拒绝。

新增公开 CLI/stdout 合同先失败后通过（自动开页、同机并发、显式重开、headless 备用、服务端确认过期后的新启动恢复）；Web 登录→原配对码→自动核对合同先失败后通过；SSO 真实签名/PKCE/cookie 回跳合同先失败后通过。OIDC/安全合同 21 通过，管理身份仓库 8 通过，原有外部环境用例仍明确跳过。Web 71 通过，Node 21 通过、Windows ACL 1 项跳过，严格 lint/build/Clippy 已通过。

真实本地 CLI 使用独立测试身份打开系统 Chrome，观察到未登录时进入登录页。随后在独立应用内标签验证登录后自动回到同一码并显示申请；未选择或批准任何应用。截图 `.scratch/device-onboarding/automatic-browser-pairing.png` 为真实网关页面。测试申请在验证后拒绝；原有应用和凭证不变。当前已启动新网关（最终运行包 SHA-256 `ebd65c2ab5d530c8e8fab58ba21e6a094dc38bdccd777335639b01756abe4347`）；旧 MCP 进程须复制接入页的新配置并重启，以使用新版下载包。

本轮证据：`/tmp/veilway-browser-{node-regression,all-node,web-tests,web-lint,web-build,oidc-green,admin-contract,rust-clippy,server-build,pack}.log`。新版包 SQLite/PostgreSQL 真实 npx 验证通过（各两台独立设备、同机两会话、续期、撤销、stdout 与 TLS 检查）。
