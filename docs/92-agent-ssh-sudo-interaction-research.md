# Agent SSH 交互式 `sudo` 输密与连续提权会话复用：开源源码、故障实证与边界取舍

调研日期：2026-12-15。用途：在遵守 [ADR-0022 原生应用连接会话](adr/0022-native-connection-sessions.md) 与 [ADR-0023 SQLite 控制面存储与原生代理边界](adr/0023-sqlite-storage-and-proxy-boundary.md)（网关终止两侧 SSH 会话并转发原生 session channel，上游登录凭据留在网关、不暴露给 Agent，不新增 `ssh-exec` 类远程命令执行 MCP，网关不静默代填 `sudo` 密码）的前提下，为 Agent 经 Veilway 本地 SSH 隧道连接普通账号执行多步提权运维提供客户端交互与会话复用依据。

本次实际阅读开源仓库源码、项目自身安全文档、GitHub Security Advisories（GHSA）及具体 issue/PR；没有运行这些外部项目。源码结论以第 2 节表中固定提交为准。issue 中的复现描述和评论属于报告者或维护者的证据，不代表本项目已经复现。以下“Veilway 建议”是结合这些一手证据的设计判断。

## 1. 影响交互与边界设计的结论

1. **连续复用 `sudo` 票据的前提是复用同一个远端 PTY 与 shell 进程，仅开 OpenSSH `ControlMaster` 不够。** `sudo` 默认 `timestamp_type=tty` 按终端设备隔离缓存（无终端时退化为 `ppid`，按父进程 PID 隔离）。即使通过 `ControlMaster` 复用同一条底层 SSH 连接，每次单跑 `ssh -t ... <cmd>` 仍会新建 SSH `session` channel、分配新的 `/dev/pts/N` 与子 shell，命令退出即销毁票据作用域；只有维持**同一条持久交互 shell channel**，一次人工解锁后的 `sudo` 票据才能在 `timestamp_timeout` 窗口内供后续多步命令复用。[`sudoers.mdoc.in` `timestamp_type` 规范](https://github.com/sudo-project/sudo/blob/c4e2c3e9e0f67949cd8e2cab1207339301fd5b13/docs/sudoers.mdoc.in#L4843-L4887)、[Claude Code issue #105325](https://github.com/anthropics/claude-code/issues/105325)
2. **网关或 MCP 预存 `sudo` 密码并自动代填（`sudo -S` 或正则匹配提示符注入）是已被多个真实漏洞证伪的反模式。** `tufantunc/ssh-mcp` 的 `privileged-command` 曾因 `sudo -S` 在免密或已有票据时不消费 stdin，导致密码行被子进程 `sh -c` 原样继承并由 `head -1` 直接回显给模型（`GHSA-9m75-x2ch-j4jr`），同时其静态命令分类器在 2026 年连续曝出十余个高危/严重绕过通告，且官方 `SECURITY.md` 明确承认持久交互 shell 中的 `alias`、函数和 `PATH` 污染无法靠静态分类器拦截；`devnullvoid/mcp-ssh-session` 在持久 shell 中用正则 `\[sudo\] password|password for` 自动发送密码，更会被恶意子进程伪造输出直接骗走明文密码。Veilway 绝不能在网关或客户端配置中保存并自动代填 `sudo` 密码。[GHSA-9m75-x2ch-j4jr](https://github.com/tufantunc/ssh-mcp/security/advisories/GHSA-9m75-x2ch-j4jr)、[`ssh-mcp` `SECURITY.md` 交互会话边界](https://github.com/tufantunc/ssh-mcp/blob/cd9118c3d7cc2531940fac7d95195e495fef382c/SECURITY.md#L194-L229)、[`mcp-ssh-session` 正则注密实现](https://github.com/devnullvoid/mcp-ssh-session/blob/2cc5e7c02ee7cb184018b1c892836cedaf2a99be/mcp_ssh_session/session_manager.py#L1418-L1423)
3. **本机带外弹窗输密（如 `pty-mcp` 的 `send_secret`）能把密码隔离在模型上下文与审计日志之外，但不能盲信 Agent 传入的 `prompt`，也不能在未核验回显关闭时直接写 PTY。** `pty-mcp` 妥善处理了跨平台 GUI 弹窗、60 秒超时、MCP `notifications/cancelled` 取消联动与 `/dev/tty` 状态恢复，但 `SendSecret` 直接向用户展示模型可控的 `prompt` 字符串、不绑定目标主机与真实终端上下文，也不校验当前会话是否处于无回显密码等待态。一旦 Agent 遭提示注入，在普通空闲 shell（`ECHO` 开启）或恶意远端进程上调用 `send_secret`，用户输入不仅会喂给不可信进程，还会经终端回显落入环形缓冲区并被后续 `read_output` 读入模型上下文。[`pty-mcp` `SendSecret` 实现](https://github.com/raychao-oao/pty-mcp/blob/f0cf502f62bac40dc0eb1755118b1225f7835643/internal/mcp/tools.go#L1071-L1119)、[`readSecretFromUser` 跨平台链路](https://github.com/raychao-oao/pty-mcp/blob/f0cf502f62bac40dc0eb1755118b1225f7835643/internal/mcp/tools.go#L1154-L1209)
4. **人机共享可见终端接力（Shared Visible Terminal）天然具备上下文防钓鱼优势，但决不能依赖远端 `OSC 633` Shell Integration 判断完成，且必须隔离焦点与接管状态机。** Cline 依赖 VS Code `OSC 633;C/D` 界定命令边界；一旦在终端内进入远端 `ssh`，远端 shell 不发 `OSC 633`，30 秒静默超时即触发 `evictTerminal` 驱逐终端，下一条命令被迫新开窗口，直接打断 SSH 连接与 `sudo` 票据。Warp 的真实 issue 则暴露出另外三类高频故障：默认焦点留在聊天框导致用户把明文密码敲进对话输入区（`#8236`）、`Defaults pwfeedback` 使基于无回显的密码检测失灵（`#3396`）、以及 SSH + `tmux` 下手动接管后 Agent 审批状态机卡死（`#9086`）。[Cline 无标记超时与终端驱逐](https://github.com/cline/cline/blob/df56020eed56a6f375e39f04746968d41d0b4df6/apps/vscode/src/hosts/vscode/terminal/VscodeTerminalProcess.ts#L193-L245)、[Cline `evictTerminal`](https://github.com/cline/cline/blob/df56020eed56a6f375e39f04746968d41d0b4df6/apps/vscode/src/hosts/vscode/terminal/VscodeTerminalManager.ts#L237-L247)、[Warp issue #8236](https://github.com/warpdotdev/warp/issues/8236)、[Warp issue #9086](https://github.com/warpdotdev/warp/issues/9086)
5. **客户端持久 PTY 必须遵守四条硬性运行约束：禁止跨 `sudo` 多行拼接输入、密码失败立即停机防 `pam_faillock`、严格限制并发 PTY 数并配空闲回收器、不要把 `sudo -n` 失败绝对等价于“必须人工敲密码”。** `sudo` 1.9.14+ 默认开启 `Defaults use_pty`，在独立伪终端执行期间会吞掉预写入的后续行（Claude Code `#114420`）；后台盲试或重试 `sudo` 已在真实用户环境触发 `pam_faillock` 锁死账号（Codex `#64424`）；macOS 默认 `kern.tty.ptmx_max=511`，持久 PTY 池上限过高或未及时回收会耗尽宿主机 `/dev/ptmx`（Codex `#7245`、`#17133`）；而 `sudoers` 默认 `noninteractive_auth=off` 会使某些免输入 PAM 场景下 `sudo -n` 误报失败（Claude Code `#106296`）。[`sudoers.mdoc.in` `use_pty`](https://github.com/sudo-project/sudo/blob/c4e2c3e9e0f67949cd8e2cab1207339301fd5b13/docs/sudoers.mdoc.in#L4120-L4150)、[Codex issue #64424](https://github.com/openai/codex/issues/64424)、[Codex issue #17133](https://github.com/openai/codex/issues/17133)、[Claude Code issue #106296](https://github.com/anthropics/claude-code/issues/106296)

## 2. 阅读版本与许可边界

以下提交与仓库快照核对日期为 2026-12-15；维护信息仅反映调研当日状态，不承诺未来支持或安全性。许可证记录指所查文件，不代替引入任何具体代码时的依赖与通知合规检查。Veilway 仅归纳协议、交互状态机与安全边界，不复制 AGPL 或专有项目实现。

| 项目 | 固定提交 / 核查对象 | 所查许可 | 维护证据与借鉴范围 |
| --- | --- | --- | --- |
| `raychao-oao/pty-mcp` | `f0cf502f62bac40dc0eb1755118b1225f7835643` | [MIT](https://github.com/raychao-oao/pty-mcp/blob/f0cf502f62bac40dc0eb1755118b1225f7835643/LICENSE) | [仓库元信息](https://api.github.com/repos/raychao-oao/pty-mcp)：未归档，2026-10 有 push；借鉴客户端持久 PTY 会话锁、取消联动、跨平台带外读密与 `/dev/tty` 恢复细节，规避其未校验无回显与提示词伪造边界。 |
| `cline/cline` | `df56020eed56a6f375e39f04746968d41d0b4df6` | [Apache-2.0](https://github.com/cline/cline/blob/df56020eed56a6f375e39f04746968d41d0b4df6/LICENSE) | [仓库元信息](https://api.github.com/repos/cline/cline)：未归档，2026-12 有 push；借鉴可见终端池复用与跨分片 `OSC 633` 解析，规避 SSH 嵌套 shell 无标记驱逐导致的会话断裂。 |
| `warpdotdev/warp` | 官方公开 Issue 仓库（无客户端源码） | 仓库标示 `AGPL-3.0`（[元信息](https://api.github.com/repos/warpdotdev/warp)）；不涉及源码参考 | 未归档，2026-12 持续更新；仅核查已公开的 `sudo` 检测、手动接管（Take Over / `Ctrl-I`）与 SSH + `tmux` 状态机失步 issue 作为交互防坑依据。 |
| `openai/codex` | `c618b1008b55b01f44ffd6f6e836641906725ac6` | [Apache-2.0](https://github.com/openai/codex/blob/c618b1008b55b01f44ffd6f6e836641906725ac6/LICENSE) | [仓库元信息](https://api.github.com/repos/openai/codex)：未归档，2026-12 有 push；借鉴 `unified_exec` 持久 PTY 生命周期、`write_stdin` 宿主侧权限复核与进程组清理，吸取后台隐藏 PTY 无法人工输密、`ptmx_max` 耗尽及 `pam_faillock` 教训。 |
| `anthropics/claude-code` | 官方公开 Issue/插件仓库（CLI 本体闭源） | 仓库 API `license: null`（[元信息](https://api.github.com/repos/anthropics/claude-code)）；不涉及源码参考 | 未归档，2026-12 持续更新；仅核查高讨论度 `sudo`、`sudo -n`、`!` 执行器无 TTY、`use_pty` 吞行及带外输密相关 issue。 |
| `devnullvoid/mcp-ssh-session` | `2cc5e7c02ee7cb184018b1c892836cedaf2a99be` | [MIT](https://github.com/devnullvoid/mcp-ssh-session/blob/2cc5e7c02ee7cb184018b1c892836cedaf2a99be/LICENSE) | [仓库元信息](https://api.github.com/repos/devnullvoid/mcp-ssh-session)：未归档，2026-02 有 push；作为反面对照，核查工具参数透传密码、正则匹配提示符自动注密及无上限持久 shell 资源保留风险。 |
| `tufantunc/ssh-mcp` | `cd9118c3d7cc2531940fac7d95195e495fef382c` | [MIT](https://github.com/tufantunc/ssh-mcp/blob/cd9118c3d7cc2531940fac7d95195e495fef382c/LICENSE) | [仓库元信息](https://api.github.com/repos/tufantunc/ssh-mcp)：未归档，2026-12 有 push；作为威胁模型边界对照，核查 `sudo -S` 管道密码泄漏（`GHSA-9m75-x2ch-j4jr`）与静态命令分类器绕过链，同时参考其 PTY 会话配额与回收参数。 |
| `sudo-project/sudo` | `c4e2c3e9e0f67949cd8e2cab1207339301fd5b13` | [ISC 风格多段许可](https://github.com/sudo-project/sudo/blob/c4e2c3e9e0f67949cd8e2cab1207339301fd5b13/LICENSE.md) | [仓库元信息](https://api.github.com/repos/sudo-project/sudo)：未归档，2026-12 有 push；作为 `sudoers(5)` 一手权威规范，核对 `timestamp_type`、`use_pty` 与 `noninteractive_auth` 行为。 |

## 3. 四类开源方案的源码级机制与安全边界

### 3.0 前置协议事实：`sudo` 票据作用域、`use_pty` 与 `ControlMaster` 误区

在评估各项目方案前，需要先对齐上游 `sudo` 的三项一手规范，它们直接决定哪些 SSH 会话结构能够复用提权状态：

- **`timestamp_type` 决定票据绑定到哪个内核对象。** `sudoers` 支持 `global`、`ppid`、`tty`（主流 Linux 发行版默认）和 OpenBSD 专用的 `kernel`。在 `tty` 模式下，`sudo` 为每个终端设备单独维护时间戳记录（无终端时退化为 `ppid`）；在 `ppid` 模式下，时间戳绑定到调用方的父进程 PID（通常是当前交互 shell，子脚本因 fork 出新父进程仍需单独认证）。因此，**即使客户端启用了 OpenSSH `ControlMaster` 多路复用**，只要 Agent 每步都新起一次 `ssh -t ... <cmd>`，目标机 `sshd` 每次都会打开新的 `session` channel、分配新的 `/dev/pts/N` 与新的父进程，通道关闭后票据无法被下一次 `ssh -t` 命中。要复用 `tty` 或 `ppid` 票据，多个 `sudo` 命令必须在**同一个持久远端 shell + PTY** 内顺序发起。[`sudoers.mdoc.in` `timestamp_type`](https://github.com/sudo-project/sudo/blob/c4e2c3e9e0f67949cd8e2cab1207339301fd5b13/docs/sudoers.mdoc.in#L4843-L4887)
- **`Defaults use_pty` 自 `sudo` 1.9.14 起默认开启，会吞掉预写入同一 PTY 的后续命令。** 为防止被提权程序通过 `TIOCSTI` 等方式向外部终端注入按键或驻留后台占用终端，`sudo` 1.9.14+ 在检测到自身附着于终端时，默认新建内层伪终端运行目标命令，并把外层终端收到的输入转发给该命令——即使目标命令本身是非交互式的。这意味着如果 Agent 向持久 PTY 一次性写入多行文本（如 `sudo apt-get update\nsudo systemctl restart nginx\n`），在第一条 `sudo` 运行期间到达的第二行输入会被 `sudo` 消费并丢弃/传给子进程，而不会留给外层 shell。[`sudoers.mdoc.in` `use_pty`](https://github.com/sudo-project/sudo/blob/c4e2c3e9e0f67949cd8e2cab1207339301fd5b13/docs/sudoers.mdoc.in#L4120-L4150)、[Claude Code issue #114420](https://github.com/anthropics/claude-code/issues/114420)
- **`Defaults noninteractive_auth` 默认关闭，`sudo -n` 失败表示“拒绝非交互认证”而非严格等价于“必须敲密码”。** `sudo -n` 在无缓存票据且规则未标 `NOPASSWD` 时，默认连 PAM 认证流程都不会发起；一旦同一终端内已经通过一次交互认证写入了有效时间戳，后续在同一终端内执行 `sudo -n true` 则会直接命中票据缓存并返回 `0`。因此，`sudo -n true` 适合用来探测**当前持久 PTY 是否已持有活跃票据**，但不能在尚未建立交互终端前仅凭一次无 TTY 的 `sudo -n` 失败就断言所有 PAM 方式都需要键盘密码。[`sudoers.mdoc.in` `noninteractive_auth`](https://github.com/sudo-project/sudo/blob/c4e2c3e9e0f67949cd8e2cab1207339301fd5b13/docs/sudoers.mdoc.in#L3566-L3581)、[Claude Code issue #106296](https://github.com/anthropics/claude-code/issues/106296)

### 3.1 方案类型一：持久 PTY 会话 + 本机带外密码输入（`raychao-oao/pty-mcp`）

`pty-mcp` 是专门面向系统管理员与网络工程师的交互式终端 MCP 服务，核心思路是“把持久 PTY 留在本地 MCP 进程内管理，常规命令走 `send_input`/`read_output`，遇到密码提示时由 `send_secret` 在宿主机弹出原生对话框或直接读写 `/dev/tty`”。

#### 持久 SSH PTY 与 `ai-tmux` 会话管理机制

1. **双模式远端会话：**
   - 普通 SSH 模式（`SSHSession`）：通过 `golang.org/x/crypto/ssh` 建连后打开单个 `client.NewSession()`，将 `Stdout` 与 `Stderr` 汇入固定容量的内存环形缓冲区 `RingBuffer`，调用 `sess.RequestPty("xterm-256color", 40, 120, ...)`（显式置 `ECHO: 1`）与 `sess.Shell()` 启动远端登录 shell。后续所有 `send_input` 与 `send_secret` 都写入同一个 `sess.StdinPipe()`，从而在整个会话存活期内保持同一个远端 `/dev/pts/N` 与 shell PID。[`NewSSHSessionWithLog`](https://github.com/raychao-oao/pty-mcp/blob/f0cf502f62bac40dc0eb1755118b1225f7835643/internal/session/ssh.go#L82-L170)、[`SSHSession.Write` / `WriteRaw`](https://github.com/raychao-oao/pty-mcp/blob/f0cf502f62bac40dc0eb1755118b1225f7835643/internal/session/ssh.go#L499-L515)
   - 抗断连持久模式（`RemoteSession` + `ai-tmux`）：当 `persistent: true` 或传入 `session_id` 时，`NewRemoteSSHSession` 先在远端校验 `ai-tmux --version >= 0.9.0`，随后执行 `sess.Start("ai-tmux client")`，通过 SSH stdin/stdout 传输行分隔 JSON-RPC 到远端 Unix Domain Socket 守护进程 `ai-tmux server`（创建 socket 前置 `umask(0077)` 防权限竞争，远端用 `creack/pty` 持有真实伪终端）。调用 `detach_session` 只关闭本地 SSH 传输而不发 `close_session`，后续可跨断线重连。代价是**必须在目标服务器预装自定义二进制 `ai-tmux`**。[`NewRemoteSSHSession`](https://github.com/raychao-oao/pty-mcp/blob/f0cf502f62bac40dc0eb1755118b1225f7835643/internal/session/ssh.go#L357-L456)、[`RemoteSession`](https://github.com/raychao-oao/pty-mcp/blob/f0cf502f62bac40dc0eb1755118b1225f7835643/internal/session/remote.go#L42-L132)、[`ai-tmux` `RunServer`](https://github.com/raychao-oao/pty-mcp/blob/f0cf502f62bac40dc0eb1755118b1225f7835643/internal/aitx/server.go#L28-L55)、[`ai-tmux` `newPTYSession`](https://github.com/raychao-oao/pty-mcp/blob/f0cf502f62bac40dc0eb1755118b1225f7835643/internal/aitx/ptysession.go#L52-L113)
   - 本机 PTY 模式（`create_local_session`）：本地直接用 `creack/pty` 启动 `/bin/bash` 等进程。对 Veilway 而言，这意味着**即使不让客户端工具接触任何上游 SSH 私钥**，也可在本机持久 PTY 内运行 `ssh -F <ssh_config_path> -tt -p <port> veilway@127.0.0.1`，同样能在远端维持单一持久 `/dev/pts/N` 并复用 `sudo` TTY 票据。[`CreateLocalSession`](https://github.com/raychao-oao/pty-mcp/blob/f0cf502f62bac40dc0eb1755118b1225f7835643/internal/mcp/tools.go#L187-L218)
2. **并发锁、游标增量读取与空闲回收：**
   - 会话管理器上限硬编码为 `maxSessions = 50`（远端 `ai-tmux` 为 `100`），后台 `idleReaper` 每 30 秒扫描一次 `LastUsed` 并回收超时会话；每个 `session_id` 分配独立的有缓冲 `chan struct{}`（`LockSession`），保证同一会话上的读写、改尺寸、注密、关闭严格串行，且排队期间可响应 `ctx.Done()` 取消。[`Manager` 与 `LockSession`](https://github.com/raychao-oao/pty-mcp/blob/f0cf502f62bac40dc0eb1755118b1225f7835643/internal/session/session.go#L38-L90)、[会话级可取消锁](https://github.com/raychao-oao/pty-mcp/blob/f0cf502f62bac40dc0eb1755118b1225f7835643/internal/session/session.go#L203-L241)
   - `waitForPattern` 同时检查完整换行行与末尾无换行残余缓冲 `remainder`，这正是识别 `[sudo] password for user: `（末尾不带 `\n`）而无需傻等超时的关键细节。[`waitForPattern` `matchRemainder`](https://github.com/raychao-oao/pty-mcp/blob/f0cf502f62bac40dc0eb1755118b1225f7835643/internal/mcp/tools.go#L565-L654)

#### `send_secret`（及 `inject_secret`）的跨平台读密、取消与脱敏实现

`pty-mcp` 的 `SKILL.md` 给出了标准 `sudo` 交互编排：`send_input("sudo apt update")` → `read_output(wait_for: "password")` → `send_secret(prompt: "sudo password:")` → `read_output(wait_for: "\\$")`。后续同一 `session_id` 内再次执行 `sudo` 命令时，因远端 `/dev/pts/N` 未变，直接命中 `sudo` TTY 时间戳票据。[`SKILL.md` `SSH + sudo password`](https://github.com/raychao-oao/pty-mcp/blob/f0cf502f62bac40dc0eb1755118b1225f7835643/plugin/skills/pty-mcp/SKILL.md#L28-L35)

其 `readSecretFromUser` 在工程细节上处理了大量真实宿主环境踩坑点：

- **全局弹窗互斥：** 使用容量为 1 的 channel 信号量 `secretPromptSem` 串行化全进程所有会话的读密请求，防止并发会话同时抢占 `/dev/tty` 或弹出重叠窗口导致密码送错会话，且等待信号量时可被 `ctx.Done()` 立即打断。[`secretPromptSem`](https://github.com/raychao-oao/pty-mcp/blob/f0cf502f62bac40dc0eb1755118b1225f7835643/internal/mcp/tools.go#L1146-L1160)
- **macOS（`osascript`）：** 直接把转义后的 UTF-8 提示词拼入 AppleScript `tell application "System Events" to display dialog ... with hidden answer ... giving up after 60`（注释明确记录此前通过环境变量 + `system attribute` 读取会按旧系统编码解码，导致中文等非 ASCII 提示乱码），外层再加 `guiDialogTimeout + 5s` 的 `CommandContext` 兜底（防止卡在 macOS 辅助功能/自动化 TCC 授权框导致 `giving up after` 无法生效），并通过后缀 `gave up:true` 判定超时以免误伤包含该短语的真实密码。[`readSecretOsascript`](https://github.com/raychao-oao/pty-mcp/blob/f0cf502f62bac40dc0eb1755118b1225f7835643/internal/mcp/tools.go#L1340-L1390)
- **Linux 桌面环境恢复（`zenity` / `kdialog`）：** 针对 Codex、Claude Code 等 MCP 宿主启动子进程时常剥离 `DISPLAY` / `WAYLAND_DISPLAY` 的问题，`linuxDesktopEnv` 会在缺失显示变量时自动按 `/run/user/<uid>` 调用 `systemctl --user show-environment` 找回图形会话环境变量，再用 `zenity --password --no-markup`（禁 Pango 标记注入）或 `kdialog --password` 弹窗，限时 60 秒。[`linuxDesktopEnv`](https://github.com/raychao-oao/pty-mcp/blob/f0cf502f62bac40dc0eb1755118b1225f7835643/internal/mcp/tools.go#L1211-L1251)、[`readSecretZenity` / `readSecretKdialog`](https://github.com/raychao-oao/pty-mcp/blob/f0cf502f62bac40dc0eb1755118b1225f7835643/internal/mcp/tools.go#L1392-L1415)
- **WSL2 特例（`powershell.exe Get-Credential`）：** 源码注释确认了一个极易踩中的内核互操作缺陷——在 WSL2 中对持有打开状态 Windows GUI 窗口的 `powershell.exe` 发送 `SIGKILL`，会导致**外层宿主终端彻底死锁**（无法输入、滚动或选区，连杀掉整个 Claude Code / `pty-mcp` 进程树都无法恢复，只能关掉终端窗口）。因此 WSL2 分支刻意不设超时、取消时也不强杀子进程，仅解除调用方阻塞。[`readSecretPowerShell`](https://github.com/raychao-oao/pty-mcp/blob/f0cf502f62bac40dc0eb1755118b1225f7835643/internal/mcp/tools.go#L1291-L1338)
- **Headless 降级（`/dev/tty`）与回显恢复顺序：** 无可用 GUI 时打开 `/dev/tty` 调用 `term.ReadPassword`。源码明确指出一个关键顺序陷阱：超时或取消时**必须先调用 `term.Restore(int(tty.Fd()), oldState)` 再让 `defer tty.Close()` 关闭 fd**；如果先关 fd，`ReadPassword` 内部的 `defer Restore` 作用在已关闭 fd 上会静默失败，导致用户终端永久卡在无回显状态。此外，源码注释也承认 `/dev/tty` 只适用于普通命令行终端，**在 Claude Code 等全屏 TUI 内直接读 `/dev/tty` 会与宿主 TUI 抢占终端输入**。[`readSecretFromUser` 注释](https://github.com/raychao-oao/pty-mcp/blob/f0cf502f62bac40dc0eb1755118b1225f7835643/internal/mcp/tools.go#L1131-L1140)、[`readSecretTTY`](https://github.com/raychao-oao/pty-mcp/blob/f0cf502f62bac40dc0eb1755118b1225f7835643/internal/mcp/tools.go#L1417-L1479)
- **MCP 取消通知与防迟到写入：** `Serve` 主循环不阻塞 stdin 读取，收到客户端按 ESC 发来的 `notifications/cancelled` 或 `$/cancelRequest` 后立即取消对应请求 `ctx`；`SendSecret` 在 `readSecretFromUser` 返回后再次检查 `if ctx.Err() != nil`，确保用户恰好在取消瞬间敲完的密码绝不会被写入 PTY，同时 `classifySecretDialogErr` 在超时/取消时直接返回错误，禁止继续级联降级到 `/dev/tty`。[`Serve` 取消分发](https://github.com/raychao-oao/pty-mcp/blob/f0cf502f62bac40dc0eb1755118b1225f7835643/internal/mcp/server.go#L307-L326)、[`SendSecret` 二次取消检查](https://github.com/raychao-oao/pty-mcp/blob/f0cf502f62bac40dc0eb1755118b1225f7835643/internal/mcp/tools.go#L1107-L1112)、[`classifySecretDialogErr`](https://github.com/raychao-oao/pty-mcp/blob/f0cf502f62bac40dc0eb1755118b1225f7835643/internal/mcp/tools.go#L1280-L1289)
- **返回脱敏与审计隔离：** `SendSecret` 不调用 `h.audit.SendCmd`，向模型仅返回 `{"success": true}`（注：其 `README.md` 示例仍写着旧版 `{success: true, length: 12}`，固定提交源码已连密码长度也不再返回，进一步消除侧信道）；普通 `SendInput` 的审计输出则经过正则脱敏（`password=`、`Authorization: Bearer/Basic/Token`、PEM 私钥块）。另有一套配合外部 `cred-mcp` 的 `get_credential_bundle` + `inject_secret` HPKE 密封盒接口，解密后原地清零字节切片。[`SendSecret` 返回值](https://github.com/raychao-oao/pty-mcp/blob/f0cf502f62bac40dc0eb1755118b1225f7835643/internal/mcp/tools.go#L1118)、[`audit.Redact`](https://github.com/raychao-oao/pty-mcp/blob/f0cf502f62bac40dc0eb1755118b1225f7835643/internal/audit/redact.go#L11-L39)、[`InjectSecret` HPKE 解密与擦除](https://github.com/raychao-oao/pty-mcp/blob/f0cf502f62bac40dc0eb1755118b1225f7835643/internal/mcp/credentials.go#L182-L208)

#### 安全边界与局限评估（提示注入钓鱼与回显泄漏隐患）

客观核查固定提交源码，`pty-mcp` 的 `send_secret` / `prepare_secret` 存在三个对 Veilway 至关重要的安全缺口：

1. **弹窗完全信任 Agent 传入的 `prompt`，缺失可信会话身份与终端现场绑定（钓鱼/劫持风险）。** `SendSecret` 直接读取模型传入的 `p.Prompt` 显示在原生弹窗中；macOS `osascript` 对话框甚至没有窗口标题，Linux `zenity`/`kdialog` 标题仅固定为 `"pty-mcp"`，均**不展示该密码即将写入哪个 `session_id`、哪台目标主机（`info.Target`），也不展示当前终端最后一行真实提示符**。一旦 Agent 在分析日志或网页时遭遇提示注入，攻击者可诱导 Agent 在攻击者可控进程（例如 `python3 -c "import getpass..."`、远端恶意监听脚本，甚至另一个测试机连接）等待输入时调用 `send_secret(prompt="[sudo] password for admin@prod-core:")`，欺骗操作员交出生产高权限口令。[`SendSecretParams` 与弹窗构造](https://github.com/raychao-oao/pty-mcp/blob/f0cf502f62bac40dc0eb1755118b1225f7835643/internal/mcp/tools.go#L1066-L1116)、[`readSecretOsascript` 模板](https://github.com/raychao-oao/pty-mcp/blob/f0cf502f62bac40dc0eb1755118b1225f7835643/internal/mcp/tools.go#L1358-L1362)
2. **`SendSecret` 未在代码层校验会话处于无回显密码等待态（回显直泄入模型上下文风险）。** 尽管 `server.go` 的工具描述用大写字母警告模型“只能在 echo 关闭的密码提示处调用，切勿在空闲 shell 提示符调用”，但 `SendSecret` 函数体内**没有任何 `ClassifyOutput` 或 `termios` `ECHO` 状态检查**，拿到用户输入后无条件执行 `s.WriteRaw(string(secret) + "\r")`。若模型误判或被注入在普通空闲 shell 上调用 `send_secret`，远端 PTY 会把明文密码当作命令执行并**回显到 `RingBuffer`（若开启 `log_file` 还会落盘）**，紧接着下一次 `read_output` 就会把明文密码与报错信息 `bash: <password>: command not found` 一并送进大模型上下文，同时污染远端 shell history。[工具描述文字警告](https://github.com/raychao-oao/pty-mcp/blob/f0cf502f62bac40dc0eb1755118b1225f7835643/internal/mcp/server.go#L133)、[`SendSecret` 无状态校验直写](https://github.com/raychao-oao/pty-mcp/blob/f0cf502f62bac40dc0eb1755118b1225f7835643/internal/mcp/tools.go#L1103-L1118)
3. **`prepare_secret` 的预置缓冲依赖纯文本正则自动触发，可被输出内容欺骗。** `maybeAutoSendSecret` 对输出末尾 2KB 运行 `ClassifyOutput`，只要文本中出现匹配 `(?i)\[sudo\]\s+password` 或行尾 `password:` 的内容，就会在静默 100ms 后自动把预存密码写进 PTY。在已调用 `prepare_secret` 的会话中，只要 `cat` 或 `tail` 一份含 `[sudo] password` 字样的不可信日志，就会触发密码自动外泄。[`maybeAutoSendSecret`](https://github.com/raychao-oao/pty-mcp/blob/f0cf502f62bac40dc0eb1755118b1225f7835643/internal/mcp/tools.go#L1000-L1013)、[`ClassifyOutput` 正则](https://github.com/raychao-oao/pty-mcp/blob/f0cf502f62bac40dc0eb1755118b1225f7835643/internal/session/classifier.go#L17-L50)

---

### 3.2 方案类型二：人机共享可见终端 + 交互接管 / Shell Integration（Cline 与 Warp）

第二类方案不弹独立密码框，而是让 Agent 与用户共享同一个可见终端面板：Agent 负责下发命令，遇到交互式 `sudo` 时由用户直接在终端面板敲入密码，后续命令继续复用该终端。

#### Cline：基于 VS Code `OSC 633` 的持久终端复用与远端 SSH 驱逐陷阱

1. **本机命令的复用闭环：**
   - `VscodeTerminalManager.getOrCreateTerminal` 在 `TerminalRegistry` 中按 `shellPath` 与 `shellIntegration.cwd` 匹配非 `busy` 终端（若目录不同且开启 `terminalReuseEnabled`，先自动执行 `cd "<cwd>"`）。命令启动时调用 `terminal.show(true)`（`preserveFocus = true`，刻意展示面板但不抢走用户当前聊天输入框焦点），直到进程发出 `completed` 事件才将 `busy` 重置为 `false`。[`getOrCreateTerminal`](https://github.com/cline/cline/blob/df56020eed56a6f375e39f04746968d41d0b4df6/apps/vscode/src/hosts/vscode/terminal/VscodeTerminalManager.ts#L326-L451)、[`runCommand` `show(true)`](https://github.com/cline/cline/blob/df56020eed56a6f375e39f04746968d41d0b4df6/apps/vscode/src/hosts/vscode/terminal/VscodeTerminalManager.ts#L205-L229)
   - `VscodeTerminalProcess` 通过跨 chunk 边界安全的状态机 `Osc633Parser` 解析 VS Code Shell Integration 注入的 `OSC 633` 序列：看到 `633;C`（`CommandExecuted`）后，**将 `idleTimeoutMs` 设为 `undefined`（无限期等待）**，只信任 `streamEnd` / `onDidEndTerminalShellExecution`（对应 `633;D`）或终端关闭事件。因此，在**本机**终端执行 `sudo` 时，`633;C` 已发出，Cline 会安静挂起等待用户在可见 VS Code 终端中手动输入密码，命令结束后终端回到池中，后续本机 `sudo` 自然复用同一 TTY 票据。[`Osc633Parser`](https://github.com/cline/cline/blob/df56020eed56a6f375e39f04746968d41d0b4df6/apps/vscode/src/hosts/vscode/terminal/osc633Parser.ts#L21-L35)、[看到 `C` 后取消空闲超时](https://github.com/cline/cline/blob/df56020eed56a6f375e39f04746968d41d0b4df6/apps/vscode/src/hosts/vscode/terminal/VscodeTerminalProcess.ts#L204-L215)
2. **为什么进入远端 SSH 后这套机制会失效并丢失 `sudo` 会话：**
   - **远端 shell 不发 `OSC 633` 触发 30 秒静默超时与终端驱逐（`evictTerminal`）。** 当用户在终端内 `ssh` 到远端服务器、或 Agent 在已打开的 `ssh` 会话上继续发命令时，虽然外层 VS Code 终端对象的 `terminal.shellIntegration` 非空，但**远端 shell 没有注入 VS Code 集成脚本，永远不会发出 `633;C` 与 `633;D`**。`didSeeCommandExecuted` 保持 `false`，Cline 自动退化到无标记启发式计时器（首次数据等待 `10s`、空闲间隔 `3s`、最大静默时间 `MARKERLESS_MAX_QUIET_TIME = 30s`）。[无标记常量](https://github.com/cline/cline/blob/df56020eed56a6f375e39f04746968d41d0b4df6/apps/vscode/src/integrations/terminal/constants.ts#L23-L37)、[无标记退化分支](https://github.com/cline/cline/blob/df56020eed56a6f375e39f04746968d41d0b4df6/apps/vscode/src/hosts/vscode/terminal/VscodeTerminalProcess.ts#L193-L245)
   - 当远端 `sudo` 打印 `[sudo] password for user:` 等待用户输入时，`shellPromptHeuristics.ts` 的 `classifyShellPrompt` 只认 `$`、`#`、`❯`、`>>>`、`PS ...>` 等提示符，对密码提示返回 `"none"`；只要用户超过 **30 秒**未完成输密，Cline 就会按 `max_quiet_time` 提前判定命令结束，并发出 `unobserved_command`（`source: "markerlessShellIntegration"`），**直接调用 `this.evictTerminal(vscodeTerminalInfo)` 将该终端从复用池永久剔除**！下一条命令调用 `getOrCreateTerminal` 时会新建一个全新的本地终端窗口，原有的 SSH 会话与刚解锁的 `sudo` 票据全部作废——这与历史 issue `#2308`（SSH 连接后卡住、点继续则另开新窗口丢失上下文）在代码机制上完全吻合。[`classifyShellPrompt`](https://github.com/cline/cline/blob/df56020eed56a6f375e39f04746968d41d0b4df6/apps/vscode/src/hosts/vscode/terminal/shellPromptHeuristics.ts#L47-L75)、[标记 `markerlessShellIntegration` 并驱逐终端](https://github.com/cline/cline/blob/df56020eed56a6f375e39f04746968d41d0b4df6/apps/vscode/src/hosts/vscode/terminal/VscodeTerminalProcess.ts#L479-L485)、[`unobserved_command` 处理器](https://github.com/cline/cline/blob/df56020eed56a6f375e39f04746968d41d0b4df6/apps/vscode/src/hosts/vscode/terminal/VscodeTerminalManager.ts#L237-L247)、[Cline issue #2308](https://github.com/cline/cline/issues/2308)
   - **“Proceed While Running”（`detach()`）同样导致新建第二终端：** 用户点击“Proceed While Running”时，`detach()` 仅提前 resolve 当前工具 Promise，但保留 `terminalInfo.busy = true` 直到原命令真正退出；因此对长驻交互式 `ssh` 会话点击继续后，后续命令看到 `busy === true` 仍会另开新终端。[`detach()` 注释与实现](https://github.com/cline/cline/blob/df56020eed56a6f375e39f04746968d41d0b4df6/apps/vscode/src/hosts/vscode/terminal/VscodeTerminalProcess.ts#L553-L569)
   - **其余值得规避的细节：** `VscodeTerminalProcess` 用 `if (data.includes("^C") || data.includes("\u0003")) break` 检测用户中断，导致正常输出含字面量 `"^C"` 文本时可能误中断读取；而终端整合汇总 issue `#4356` 还记录了聊天框与终端争抢焦点引发 `Cmd+V` 误粘贴执行、以及 `$PAGER` 未禁用导致命令挂起等问题。[`^C` 字符串判定](https://github.com/cline/cline/blob/df56020eed56a6f375e39f04746968d41d0b4df6/apps/vscode/src/hosts/vscode/terminal/VscodeTerminalProcess.ts#L251-L258)、[Cline issue #4356](https://github.com/cline/cline/issues/4356)

#### Warp：手动接管（Take Over / `Ctrl-I`）在 `sudo` 与 SSH + `tmux` 下的真实故障

Warp 作为自带 AI Agent 与终端渲染器的代表产品，其公开 issue 库清晰展示了“人机共享终端 + 手动接管”在工程落地中的四个高频坑点：

1. **焦点错位导致用户把 `sudo` 明文密码直接敲进聊天框（`#8236`、`#16100`）：** Agent 执行 `sudo` 命令等待密码时，默认键盘焦点仍停留在下方的对话输入面板；用户不知道必须先点击右下角不显眼的 `"Take Over"` 按钮或按快捷键接管终端，直接盲敲密码，结果密码以**明文**显示在下方新输入面板中，既未送达 `sudo` 又造成屏幕/输入区泄密。[Warp issue #8236](https://github.com/warpdotdev/warp/issues/8236)、[Warp issue #16100](https://github.com/warpdotdev/warp/issues/16100)
2. **启发式密码提示检测被 `Defaults pwfeedback` 击穿及误报回滚（`#3396`）：** Warp 依赖终端不回显字符等特征检测密码输入；当 `/etc/sudoers` 开启 `Defaults pwfeedback`（输入密码回显 `*` 星号）或自定义 `lecture` 时检测失效。同时在折叠的 Agent 查询面板或管道命令（`curl ... | sudo -E bash -`）中，密码提示被 UI 折叠隐藏，用户看不到也无法输入。更关键的是，Warp 工程师在该 issue 第 11 条评论明确记录：**尝试放宽密码输入检测的修复因引发严重误报（false positives），不得不在下一版回滚**——证明不能把“启发式自动弹密码态”当成唯一可靠机制。[Warp issue #3396](https://github.com/warpdotdev/warp/issues/3396)
3. **手动接管输完密码后 Agent 状态机停摆，丢失输出上下文（`#8572`、`#8966`）：** 用户按 `Ctrl-I` 或点击 Take-Over 输完 `sudo` 密码且命令执行成功后，Agent 不会自动把接管期间产生的命令输出纳入上下文，也不会自动恢复后续任务循环，用户必须手动将命令块设为上下文并重新发消息催促继续。[Warp issue #8572](https://github.com/warpdotdev/warp/issues/8572)、[Warp issue #8966](https://github.com/warpdotdev/warp/issues/8966)
4. **SSH + `tmux` 远端多路复用下手动接管导致审批状态机死锁（`#9086`）：** 本机运行正常的手工接管流程，在 `SSH + tmux warpification` 远端路径下，用户接管窗格输入 `sudo` 密码并交还控制权后，下一轮 Agent 交互会永久卡在 `Agent needs your permission to continue`，却不渲染任何批准弹窗，只能废弃整轮会话重来。原因在于远端 `tmux` 控制流与本地 Agent 轮次/审批状态机在控制权切换边界发生了事件失步。[Warp issue #9086](https://github.com/warpdotdev/warp/issues/9086)

---

### 3.3 方案类型三：Headless Coding Agent 的后台持久 PTY 引擎与 `sudo` 困境（Codex 与 Claude Code）

第三类是当前主流 CLI / Desktop Coding Agent 的内置命令执行引擎：它们不依赖 IDE 的可见终端 API，而是在后台自管进程或隐藏 PTY。

#### OpenAI Codex：Rust `unified_exec` 持久 PTY 设计与五大现实瓶颈

1. **`unified_exec`（`exec_command` + `write_stdin`）源码架构：**
   - Codex 在 `codex-rs/core/src/unified_exec/` 中实现了统一的交互进程管理器 `UnifiedExecProcessManager`：当 `exec_command` 以交互模式（`tty: true`）启动进程且在 `yield_time_ms`（`250ms`–`30,000ms`）内未退出时，进程存入 `ProcessStore` 并向模型返回 `process_id`（即工具层的 `session_id`），同时强制注入 `TERM=dumb`、`NO_COLOR=1`、`PAGER=cat`、`GIT_PAGER=cat` 等非分页环境变量防止 pager 挂起。[`unified_exec/mod.rs` 常量与结构](https://github.com/openai/codex/blob/c618b1008b55b01f44ffd6f6e836641906725ac6/codex-rs/core/src/unified_exec/mod.rs#L69-L79)、[`UNIFIED_EXEC_ENV`](https://github.com/openai/codex/blob/c618b1008b55b01f44ffd6f6e836641906725ac6/codex-rs/core/src/unified_exec/process_manager.rs#L92-L103)、[`exec_command_inner`](https://github.com/openai/codex/blob/c618b1008b55b01f44ffd6f6e836641906725ac6/codex-rs/core/src/unified_exec/process_manager.rs#L694-L798)
   - 底层 Unix PTY 由 `codex-rs/utils/pty/src/pty.rs` 通过 `libc::openpty` 创建，显式为 master/slave 设置 `FD_CLOEXEC`，在子进程 `pre_exec` 中重置信号掩码、调用 `setsid()` 与 `ioctl(0, TIOCSCTTY, 0)` 建立控制终端（从而使 `sudo` 能打开 `/dev/tty`），并在 macOS 上通过 `proc_pidinfo(PROC_PIDLISTFDS)` 清理跨 fork 继承的非预期文件描述符；进程终止统一按 `process_group_id` 杀整个进程组。[`open_unix_pty` 与 `close_inherited_fds_except`](https://github.com/openai/codex/blob/c618b1008b55b01f44ffd6f6e836641906725ac6/codex-rs/utils/pty/src/pty.rs#L446-L572)、[`configure_child_terminal`](https://github.com/openai/codex/blob/c618b1008b55b01f44ffd6f6e836641906725ac6/codex-rs/utils/pty/src/pty.rs#L610-L640)
   - 后续模型调用 `write_stdin` 时（`chars` 为空表示后台轮询，`chars` 非空表示向 PTY 写入按键），`stdin_approval.rs` 会对比该终端启动时冻结的宿主权限快照（`TerminalPermissions`）与当前轮次策略，防止对已脱离沙箱或策略漂移的持久终端免审注入高危命令（单次审核体积上限 `MAX_STDIN_APPROVAL_BYTES = 8,000` 字节，拒绝含 NUL 字节的不可审输入）。[`stdin_approval.rs`](https://github.com/openai/codex/blob/c618b1008b55b01f44ffd6f6e836641906725ac6/codex-rs/core/src/unified_exec/stdin_approval.rs#L120-L289)、[`write_stdin_inner`](https://github.com/openai/codex/blob/c618b1008b55b01f44ffd6f6e836641906725ac6/codex-rs/core/src/unified_exec/process_manager.rs#L1019-L1168)
2. **后台隐藏 PTY 在 `sudo` 场景下的五大实证困境：**
   - **无带外人工输入通道，隐藏 PTY 等待密码导致死锁或迫使用户把密码喂给模型：** `write_stdin` 是模型工具，任何经 `write_stdin(chars=...)` 发送的内容都来自模型上下文，且会被写入会话轨迹与 `TerminalInteractionEvent` 事件流（`stdin: request.input.to_string()`），绝不能承载真实 `sudo` 密码。而当后台 PTY 阻塞在 `sudo` 或 `read -s` 时，Codex Desktop 即使打开底部终端面板也只是另起了一个独立的 `zsh`，并未 attach 到等待输入的那个后台 PTY（`#46843`、`#15462`）。[`TerminalInteractionEvent` 记录明文 `stdin`](https://github.com/openai/codex/blob/c618b1008b55b01f44ffd6f6e836641906725ac6/codex-rs/core/src/unified_exec/process_manager.rs#L1244-L1255)、[Codex issue #46843](https://github.com/openai/codex/issues/46843)、[Codex issue #15462](https://github.com/openai/codex/issues/15462)
   - **CLI TUI 模式下与子进程争抢同一 TTY 导致回显损坏（`#6108`、`#3646`）：** 早期或非隔离路径下子进程触发 `sudo` 密码提示时，与 Codex TUI 的 raw mode 抢占输入，造成按键吞字、特殊字符明文回显，甚至在取消后终端永久丢失 `ECHO`，只能强杀 CLI 并执行 `stty sane`。[Codex issue #6108](https://github.com/openai/codex/issues/6108)、[Codex issue #3646](https://github.com/openai/codex/issues/3646)
   - **自动化重试触发 `pam_faillock` 锁死系统账号（`#64424`）：** 当 Agent 在后台多次尝试运行 `sudo` 命令并因空输入/超时/错误输入连续认证失败时，会直接触发 Linux PAM 的 `pam_faillock` 计数阈值（通常默认 3–5 次），导致操作员本人在真实终端输入正确密码也被系统锁定拒绝。[Codex issue #64424](https://github.com/openai/codex/issues/64424)
   - **宿主进程 `NoNewPrivs` 继承阻断本机 `sudo`（`#63924`、`#44680`、`#48908`）：** Linux 桌面端或沙箱辅助进程一旦调用 `prctl(PR_SET_NO_NEW_PRIVS, 1)`，该内核标志跨 `fork`/`exec` 不可撤销；子进程即便获批在“Full access”下运行 `sudo`，内核也会阻止 setuid root 生效并报错 `sudo: The "no new privileges" flag is set`。（注：对 Veilway 而言，远端 SSH 上的 `sudo` 由目标机 `sshd` 派生，不受本机 Agent 的 `NoNewPrivs` 影响，但若目标机本身是开了 `no-new-privileges` 的容器，同样会报此错，客户端诊断不能将其误判为“密码错误”。）[Codex issue #63924](https://github.com/openai/codex/issues/63924)
   - **macOS `/dev/ptmx`（`kern.tty.ptmx_max`）耗尽与轮询 Token 消耗（`#7245`、`#17133`、`#13733`）：** `unified_exec` 将单实例进程池上限设为 `MAX_UNIFIED_EXEC_PROCESSES = 64`（LRU 淘汰时保护最近 8 个会话）；然而 macOS 系统全局默认 `kern.tty.ptmx_max` 仅为 `511`——既曾因已退出会话未移出 map 导致 FD 泄漏（`#7245`），也在长时间桌面使用或多实例并行（如 9 个 Codex 实例 `9 × 64 > 511`）时耗尽系统 `/dev/ptmx` 报 `forkpty: Device not configured`（`#17133`）。同时，模型用空 `write_stdin` 轮询长耗时命令每次都会携带完整对话历史重跑一轮推理，显著烧耗 Token（`#13733`）。[`MAX_UNIFIED_EXEC_PROCESSES` 与 LRU 裁剪](https://github.com/openai/codex/blob/c618b1008b55b01f44ffd6f6e836641906725ac6/codex-rs/core/src/unified_exec/process_manager.rs#L1846-L1917)、[Codex issue #7245](https://github.com/openai/codex/issues/7245)、[Codex issue #17133](https://github.com/openai/codex/issues/17133)、[Codex issue #13733](https://github.com/openai/codex/issues/13733)

#### Claude Code：无状态 Bash 执行器的 `sudo` 四大失配与社区探索

Claude Code 内置 `Bash` 工具默认采用无交互 PTY 的无状态子进程执行（请求为 Bash 工具增加交互式 PTY 的 `#9881` 已累计 73+ 👍 仍 open；早期 `#292` 记录了交互提示或命名管道阻塞导致整个 UI 冻结），围绕 `sudo` 暴露出四类典型问题及三种社区绕行方案：

1. **桌面端每条命令新开终端标签页，无法复用远端 SSH 与 `sudo` 票据（`#105325`）：** 用户明确反馈每次跟进命令都新开 SSH 连接，导致每步运维都要重输 `sudo` 密码，或者被迫让模型把几十步高危操作打包成一个巨大黑盒脚本一次性执行，丧失逐步审批可见性。[Claude Code issue #105325](https://github.com/anthropics/claude-code/issues/105325)
2. **模型误用 `sudo -n true` 预检并建议无效的 `! sudo ...`（`#106296`、`#92635`、`#115128`）：** 模型习惯先跑 `sudo -n true`，失败后便叫用户在对话里输入 `! sudo <cmd>`。实际上 Claude Code 的 `!` 前缀执行器既不分配控制终端（`! tty` 输出 `not a tty`），又把 `stdin` 重定向到 `/dev/null`，`sudo` 无法打开 `/dev/tty` 读密码，立即以 `sudo: a terminal is required to read the password` 报错退出。[Claude Code issue #92635](https://github.com/anthropics/claude-code/issues/92635)、[Claude Code issue #106296](https://github.com/anthropics/claude-code/issues/106296)、[Claude Code issue #115128](https://github.com/anthropics/claude-code/issues/115128)
3. **多行命令块被 `sudo` 吞掉下一行（`#114420`）：** 模型输出多行可复制命令块含 `sudo` 时，因前述 `Defaults use_pty` 机制，粘贴执行时 `sudo` 会吃掉紧跟的下一行命令，需改为 `&&` 单行串联或逐条等待提示符返回后再发下一条。[Claude Code issue #114420](https://github.com/anthropics/claude-code/issues/114420)
4. **社区讨论的三类绕行方案及其适用边界：**
   - **本机 `SUDO_ASKPASS` GUI 助手（`#1135`）：** 社区项目 `secure-askpass` 通过 `export SUDO_ASKPASS=...` + `sudo -A` 弹出本地确认与密码窗口。**局限：** 它只在**本机提权**或配置了复杂 X11/Unix Socket 反向转发的远端机器上生效；对于零侵入、未预装 askpass 程序且默认关闭 X11/Unix 套接字转发（见 [原生连接运行说明](84-native-connection-operations.md#ssh-交互终端)）的标准远端 Linux 服务器，远端 `sudo -A` 找不到可用的本机弹窗通道。[Claude Code issue #1135](https://github.com/anthropics/claude-code/issues/1135)
   - **待办脚本收件箱（`sudo-inbox`，见 `#92635` 与 Codex `#15462` 评论）：** Agent 把需要 root 的命令写入待审脚本队列，操作员在自己的独立 SSH 终端里审查并运行 `sudo-inbox run <id>`，结果落盘供 Agent 读取。**局限：** 需要往远端写入队列脚本并多一次人工切屏执行，不适合高频交互排障，但其“密码只进人类自己的 SSH TTY、绝不经过 Agent”的边界思想完全正确。[Claude Code issue #92635 评论](https://github.com/anthropics/claude-code/issues/92635)、[Codex issue #15462 评论](https://github.com/openai/codex/issues/15462)
   - **宿主级带外机密输入框需求（`#114331`）：** 针对手机 Remote Control 远程驱动本机 Agent 时看不到桌面 `pinentry`/`sudo` 弹窗、又绝不能把密码发进云端对话记录的场景，用户请求宿主提供不经模型、不进 transcript 的掩码机密输入通道。[Claude Code issue #114331](https://github.com/anthropics/claude-code/issues/114331)

---

### 3.4 方案类型四：社区其他 SSH MCP 的反面教材与威胁模型边界

社区中另有一批直接包装 SSH 连接与 `sudo` 执行的 MCP 服务。阅读 `devnullvoid/mcp-ssh-session` 与 `tufantunc/ssh-mcp` 的源码及安全通告，可以清楚看到为什么“让工具保存明文/环境变量/钥匙串 `sudo` 密码并自动代填”在 Veilway 威胁模型下完全不可接受。

#### `devnullvoid/mcp-ssh-session`：参数透传、日志留痕、正则自动注密与无界持久 Shell

1. **工具 Schema 直接向大模型暴露明文密码参数与 `send_input` 诱导：** `execute_command`、`read_file`、`write_file` 三个 MCP 工具均在函数签名中直接声明 `password: Optional[str]` 与 `sudo_password: Optional[str]`；当命令未传 `sudo_password` 而停在 `AWAITING_INPUT` 时，服务端返回给模型的提示语甚至直接写道：`Use send_input('{command_id}', 'your_input\n') ... if it's a password, provide the password followed by \n`。这迫使用户在聊天窗口交出明文密码，使其进入云端模型上下文，且 `CommandExecutor.send_input` 内直接执行 `logger.debug(f"Original input: {input_text!r}")`，一旦开启调试日志即原样落盘。[`server.py` `execute_command` 签名与 `AWAITING_INPUT` 提示](https://github.com/devnullvoid/mcp-ssh-session/blob/2cc5e7c02ee7cb184018b1c892836cedaf2a99be/mcp_ssh_session/server.py#L14-L122)、[`command_executor.py` `send_input` 调试日志](https://github.com/devnullvoid/mcp-ssh-session/blob/2cc5e7c02ee7cb184018b1c892836cedaf2a99be/mcp_ssh_session/command_executor.py#L548-L555)
2. **`OVRD_{host}_SUDO_PASS` + 正则匹配提示符自动注密可被轻易劫持套取密码：** 为回应社区在 [issue #3](https://github.com/devnullvoid/mcp-ssh-session/issues/3) 中提出的“向 Agent 隐藏密码”诉求，项目增加了环境变量覆盖 `OVRD_{host}_SUDO_PASS`。但其底层 `_execute_sudo_command_internal` 在持久 `client.invoke_shell()` 上发送命令后，仅靠正则 `re.search(r"\[sudo\] password|password for", raw_output, re.IGNORECASE)` 匹配标准输出就立即执行 `shell.send(f"{sudo_password}\n")`。在持久 shell 已经缓存了 `sudo` 票据（或目标命令实为免密）的情况下，`sudo` 本身根本不会拦截输入；遭提示注入的 Agent 只需执行一条打印 `"password for "` 并读取一行 stdin 的命令，就能把 `OVRD_{host}_SUDO_PASS` 中的真实 `sudo` 密码直接打印回标准输出交给攻击者。[`server.py` `OVRD_` 读取](https://github.com/devnullvoid/mcp-ssh-session/blob/2cc5e7c02ee7cb184018b1c892836cedaf2a99be/mcp_ssh_session/server.py#L64-L69)、[`_execute_sudo_command_internal` 正则自动注密](https://github.com/devnullvoid/mcp-ssh-session/blob/2cc5e7c02ee7cb184018b1c892836cedaf2a99be/mcp_ssh_session/session_manager.py#L1407-L1427)
3. **无上限持久会话与后台线程资源驻留：** `SSHSessionManager` 将 Paramiko `SSHClient`、持久 `invoke_shell()` 通道与 `pyte.Screen` 终端仿真器保存在内存字典 `_sessions`、`_session_shells`、`_session_emulators` 中，既没有 `MAX_SESSIONS` 并发配额，也没有后台空闲会话回收线程（`idleReaper`），仅在显式调用 `close_session` / `close_all_sessions` 时释放，长周期运行极易占满目标 `sshd` 的 `MaxSessions` 或客户端内存。[`SSHSessionManager.__init__`](https://github.com/devnullvoid/mcp-ssh-session/blob/2cc5e7c02ee7cb184018b1c892836cedaf2a99be/mcp_ssh_session/session_manager.py#L52-L87)

#### `tufantunc/ssh-mcp`：重度加固仍连环踩坑的“预存密码 + `sudo -S` + 静态分类器”教训

`tufantunc/ssh-mcp` v2 投入了极大工程量做安全加固（引入 RBAC、OPA 策略、系统钥匙串 `@napi-rs/keyring`、60 秒周期 PTY 空闲回收器与 3 层日志脱敏），但其已发布的官方 GitHub Security Advisories 恰恰给出了**最有力的一手反证**，说明“服务端持有 `sudo` 凭据并暴露命令执行 MCP”在架构层面为何不可持续：

1. **从 CLI 参数泄密（`CVE-2026-7038`）到 `sudo -S` 标准输入继承泄密（`GHSA-9m75-x2ch-j4jr`）：**
   - 1.x 版本仅支持 `--password` / `--sudoPassword` 命令行参数传密，Linux 同机任意非特权用户读取 `/proc/<pid>/cmdline` 即可拿走明文口令（`CVE-2026-7038` / `GHSA-j4q8-xwr2-344g`）。[GHSA-j4q8-xwr2-344g](https://github.com/tufantunc/ssh-mcp/security/advisories/GHSA-j4q8-xwr2-344g)
   - 2.x 改为从环境变量 `SSH_MCP_SUDO_PASSWORD` 或系统钥匙串 `sudoKeychainEntry` 取密，并通过 SSH exec channel 的 stdin 向 `sudo -p "" -S sh -c <cmd>` 喂入 `sudoPassword + "\n"`。随即曝出 `GHSA-9m75-x2ch-j4jr`：**`sudo -S` 只有在真正需要密码时才会读取 stdin**；当目标规则配置了 `NOPASSWD` 或全局/父进程票据尚未过期时，密码行原封不动留在管道缓冲区中被 `sh -c` 继承，Agent 调一次 `privileged-command(command="head -1")` 就把明文 `sudo` 密码直接读回工具返回值，且因人类口令往往较短、熵值不高，默认的正则/高熵脱敏器完全未拦截（另见 `GHSA-95pj-qcm9-m3m9`）。虽然后续版本在包装脚本头部补上了 `exec 0</dev/null;` 并将密码加入字面量擦除列表 `literalSecrets`，但这只堵住了 `fd 0` 直接回显，无法阻止已获 root 权限的命令执行任意系统级破坏或编码外带。[GHSA-9m75-x2ch-j4jr](https://github.com/tufantunc/ssh-mcp/security/advisories/GHSA-9m75-x2ch-j4jr)、[`command-tools.ts` `exec 0</dev/null` 修补说明](https://github.com/tufantunc/ssh-mcp/blob/cd9118c3d7cc2531940fac7d95195e495fef382c/src/tools/command-tools.ts#L121-L133)、[`pipeline.ts` `sudoPassword` 注入](https://github.com/tufantunc/ssh-mcp/blob/cd9118c3d7cc2531940fac7d95195e495fef382c/src/tools/pipeline.ts#L691-L753)、[回归测试 `sudo-stdin-isolation.test.ts`](https://github.com/tufantunc/ssh-mcp/blob/cd9118c3d7cc2531940fac7d95195e495fef382c/test/unit/tools/sudo-stdin-isolation.test.ts#L12-L56)
2. **静态 Shell 命令分类器的无休止攻防与交互式会话的理论盲区：**
   - 一旦系统预先持有连接与提权能力，并试图靠静态解析命令字符串来决定是否放行或是否弹窗审批，`ssh-mcp` 在 2026 年 8 月至 11 月间连续发布了十余个高危/严重绕过通告：命令替换 `$(...)`（`GHSA-r8hm-vpm8-cfh6`、`GHSA-v8jh-gv7v-3gvq`）、`env` 与 `find -exec` 包装器（`GHSA-6f54-mjqq-2jp8`、`GHSA-x567-334m-mr3c`）、变量作命令字 `S=sudo; $S id`（`GHSA-fj9r-f47j-c73x`）、解析器与远端 shell 语法差异（`GHSA-qvx5-rxrj-9vfh`，Critical）、解释器载体遗漏 `osascript`/`lua`/`deno`/`bun` 及 Windows 反斜杠路径（`GHSA-qmx6-47vm-3vf7`、`GHSA-972x-g47g-3922`）、参数夹带提权 `git -c` / `tar --use-compress-program=` / `rsync --rsync-path=`（`GHSA-5m7x-xwpc-pp79`）、`split --filter=` 与复合 shell 语法（`GHSA-gpfp-xjq7-64hv`、`GHSA-hmrp-r5wm-5mqf`）。
   - 更重要的是，其官方 `SECURITY.md` 专设章节坦言：**在持久交互式 PTY 会话中，静态名字分类器在原理上不可修补（"This is not fixable by classifying harder"）**——前一轮执行 `alias ls='sudo id'`、`ls() { sudo id; }` 或修改 `PATH` 均被判为普通 `safe` 操作，下一轮执行 `ls` 被判为 `read-only`，实际却在远端跑起了提权载荷。[`SECURITY.md` `An interactive session is outside name-based classification`](https://github.com/tufantunc/ssh-mcp/blob/cd9118c3d7cc2531940fac7d95195e495fef382c/SECURITY.md#L194-L229)
   - **可局部借鉴的正面设计：** `ssh-mcp` 对交互式 PTY 会话的资源边界设定非常清晰——单连接最多 5 个会话（`sessionMaxPerConnection`）、空闲超时 10 分钟（`sessionIdleTimeoutMs`）、后台最长寿命 1 小时（`sessionBackgroundMaxMs`）、每 60 秒后台扫描回收，并明确记录“直接丢弃 SSH channel 并不会可靠终止远端正在运行的 one-shot 进程，信号投递在 OpenSSH 下作用于进程组而非单进程”。[`SECURITY.md` 会话限额与停止语义](https://github.com/tufantunc/ssh-mcp/blob/cd9118c3d7cc2531940fac7d95195e495fef382c/SECURITY.md#L47-L75)、[`SECURITY.md` 进程组信号语义](https://github.com/tufantunc/ssh-mcp/blob/cd9118c3d7cc2531940fac7d95195e495fef382c/SECURITY.md#L176-L193)

#### 为什么“预存密码自动代填”违背 Veilway 威胁模型

结合 [ADR-0022](adr/0022-native-connection-sessions.md) 与 [ADR-0023](adr/0023-sqlite-storage-and-proxy-boundary.md)，Veilway 的核心安全价值在于**双层隔离**：

1. **第一层（网关代持连接凭据）：** 网关代持普通运维账号的 SSH 私钥或登录密码，建立受 DPoP 准入、空间授权与秒级撤权约束的原生 SSH 会话通道，使 Agent 拿到“受限账号连接能力”而拿不到“原始长期凭据”。
2. **第二层（目标机 OS `sudo` 在场证明）：** 目标服务器管理员之所以给该账号配置“需输密码的 `sudo`”而非 `NOPASSWD`，正是把 `sudo` 口令作为**高危变更的人类在场确认边界（Human Presence Boundary）**。如果 Veilway 网关或本地配置预存 `sudo` 密码并自动代填，就等于单方面抹平了目标主机的二阶权限边界，把所有授权使用该普通 SSH 隧道的 Agent 会话静默升级为免密 `root`，同时把 Veilway 拖入 `ssh-mcp` 那种对任意字节流做完备 Shell AST 静态审查的不可能任务。

---

## 4. 已核实的 Issue / PR / GHSA 与对 Veilway 的设计启示

状态核对时间：2026-12-15。关闭状态不自动代表功能已解决（部分由机器人因不活跃自动关闭，已在表中注明）。

| 一手材料 | 核实状态与事实 | 对 Veilway 交互与客户端设计的启示 |
| --- | --- | --- |
| [Warp issue #3396](https://github.com/warpdotdev/warp/issues/3396) | 仍 open（11 条评论）；确认 `Defaults pwfeedback` 会破坏基于终端无回显的 `sudo` 密码提示检测，折叠命令面板会掩盖管道中的 `sudo` 提示，且官方放宽检测规则后因误报回滚。 | 不能仅靠单一“无回显”或单一正则猜测密码态；共享终端在命令阻塞等待输入时必须允许用户随时查看完整末行缓冲并主动发起接管。 |
| [Warp issue #8236](https://github.com/warpdotdev/warp/issues/8236)、[Warp issue #16100](https://github.com/warpdotdev/warp/issues/16100) | `#8236` 已 closed（评论指引点击右下角 `Take Over`），`#16100` 仍 open；用户在未点击 `Take Over` 时盲敲 `sudo` 密码，导致密码以明文落入下方聊天输入框。 | 严禁在聊天框与终端焦点含糊时提示用户“直接输入密码”；未进入终端接管态或专用掩码密码框前，UI 必须明确标识当前键盘焦点归属。 |
| [Warp issue #8572](https://github.com/warpdotdev/warp/issues/8572)、[Warp issue #8966](https://github.com/warpdotdev/warp/issues/8966) | 均仍 open（`#8966` 为 `#8813` 回归）；用户按 `Ctrl-I` 或 `Take-Over` 输完 `sudo` 密码且命令完成后，Agent 未采集命令输出，也未自动恢复后续推理。 | 人机接力必须定义明确的“解锁完成交回点”：人工输密期间只隐藏密码输入本身，命令解锁后产生的标准输出和返回提示符仍需通过游标增量回传给 Agent。 |
| [Warp issue #9086](https://github.com/warpdotdev/warp/issues/9086) | 仍 open；在 `SSH + tmux warpification` 下手动接管输入 `sudo` 密码并交还后，Agent 卡死在 `Agent needs your permission to continue` 且无审批弹窗。 | 不要引入需要改写远端协议流的重型 `tmux` 控制模式包装；保持本地持久 PTY 直接承载标准 OpenSSH `ssh -tt` 字节流，接管锁只放在本地客户端进程。 |
| [Cline issue #2308](https://github.com/cline/cline/issues/2308)、[PR #11972](https://github.com/cline/cline/pull/11972)、[PR #12352](https://github.com/cline/cline/pull/12352) | `#2308` 已 closed，`#11972` 与 `#12352` 已合并；源码核实远端 `ssh` 不发 `OSC 633` 标记，30 秒静默即触发 `markerlessShellIntegration` 并 `evictTerminal`，导致后续命令新开终端丢失 SSH 会话。 | 面向远端 SSH 的持久终端**绝对不能把 `OSC 633` 作为复用存活前提**，也不能在等待人工输密的静默窗口内自动驱逐/销毁该终端。 |
| [Codex issue #46843](https://github.com/openai/codex/issues/46843)、[Codex issue #15462](https://github.com/openai/codex/issues/15462) | 均仍 open；后台 `unified_exec` PTY 等待交互输入时，桌面底部终端打开的是另一个独立 `zsh`，无法 attach 到等待密码的后台 PTY，用户无安全途径输密。 | 若采用持久后台 PTY，必须从创建之初就支持“人类可见终端共享读写（attach）”或“受宿主可信校验的本地带外注密”，不能建纯黑盒无头 PTY。 |
| [Codex issue #6108](https://github.com/openai/codex/issues/6108)、[Codex issue #3646](https://github.com/openai/codex/issues/3646) | `#6108` 仍 open，`#3646` 已 closed；CLI TUI 与子进程 `sudo` 争抢同一控制终端，导致按键失灵、特殊字符明文回显及退出后终端 `ECHO` 永久关闭。 | Agent 宿主 TUI 的控制终端必须与承载远端 `ssh` 的子 PTY 分离；任何直接操作 `/dev/tty` 的降级路径在超时/取消时都必须先 `Restore(termios)` 再关闭 fd。 |
| [Codex issue #64424](https://github.com/openai/codex/issues/64424) | 仍 open；Agent 自动执行/重试 `sudo` 命令连续失败，触发 Linux `pam_faillock` 锁定用户系统账号。 | 遇到 `[sudo] password` 或认证失败（`Sorry, try again`）必须**立即熔断暂停**等待人类介入，严禁 Agent 自动猜测、发送空回车循环试探或自动重试 `sudo`。 |
| [Codex issue #63924](https://github.com/openai/codex/issues/63924) | 仍 open（18 条评论）；Linux 桌面进程继承 `NoNewPrivs` 导致子进程 `sudo` 报 `no new privileges flag is set`。 | 客户端文档与故障诊断需区分 `sudo` 密码认证失败与目标容器/沙箱开启 `no-new-privileges`（后者输密也无法提权，应直接提示受目标内核策略阻断）。 |
| [Codex issue #7245](https://github.com/openai/codex/issues/7245)、[PR #7239](https://github.com/openai/codex/pull/7239)、[Codex issue #17133](https://github.com/openai/codex/issues/17133) | `#7245` 已由 `#7239` 合并关闭，`#17133` 仍 open；macOS `kern.tty.ptmx_max` 默认仅 `511`，持久 PTY 未释放或上限过高会耗尽系统 `/dev/ptmx` 报 `forkpty: Device not configured`。 | 本地持久 PTY 池上限必须远低于系统 `ptmx_max`（建议单实例默认上限 `4`–`8` 个），并在隧道撤权/关闭、客户端退出和空闲超时时确定性关闭 master/slave fd 与子进程组。 |
| [Claude Code issue #106296](https://github.com/anthropics/claude-code/issues/106296) | 仍 open；模型用 `sudo -n true` 失败来断定“必须输密码”，忽视了 `sudoers` 默认 `noninteractive_auth=off` 会拒绝无缓存的非交互 PAM 认证。 | 在持久交互 PTY 中，仅把 `sudo -n true` 用作“当前 TTY 票据是否已激活/仍有效”的快速无副作用探针；未激活时进入标准交互提权引导，不在无 TTY 环境做死板预判。 |
| [Claude Code issue #92635](https://github.com/anthropics/claude-code/issues/92635)、[issue #115128](https://github.com/anthropics/claude-code/issues/115128) | `#92635` 因不活跃自动关闭，`#115128` 仍 open；模型引导用户用 `! sudo ...` 执行提权，但 `!` 执行器无控制终端且 `stdin=/dev/null`，必然失败。 | Agent 提示词与工具指引必须禁止建议无 TTY 的单次命令包装器来跑交互式 `sudo`，统一导向已分配真实 PTY（`ssh -tt`）的持久终端会话。 |
| [Claude Code issue #114420](https://github.com/anthropics/claude-code/issues/114420) | 仍 open；多行粘贴含 `sudo` 的命令块时，`sudo`（因 `Defaults use_pty`）吞掉下一行输入。 | Agent 向持久 PTY 下发含 `sudo` 的命令时，**每次只发单条命令（或用 `&&` 显式单行串联）**，必须等待前一条命令回到 shell 提示符后再写入下一条命令。 |
| [Claude Code issue #105325](https://github.com/anthropics/claude-code/issues/105325)、[issue #9881](https://github.com/anthropics/claude-code/issues/9881)、[issue #114331](https://github.com/anthropics/claude-code/issues/114331) | `#105325` 因不活跃关闭，`#9881`（73+ 👍）与 `#114331` 仍 open；集中反映无持久 PTY 导致每次重连 SSH 重输 `sudo`，以及远程控制场景亟需绕过模型和 transcript 的本地机密输入通道。 | 验证了 Veilway 要解决的痛点正是主流 Agent 的共性断档；解决方案应落在客户端侧“持久 PTY + 带外人工输密/接管”，确保密码零进入模型上下文与日志。 |
| [`ssh-mcp` GHSA-j4q8-xwr2-344g (CVE-2026-7038)](https://github.com/tufantunc/ssh-mcp/security/advisories/GHSA-j4q8-xwr2-344g)、[GHSA-9m75-x2ch-j4jr](https://github.com/tufantunc/ssh-mcp/security/advisories/GHSA-9m75-x2ch-j4jr)、[GHSA-qvx5-rxrj-9vfh](https://github.com/tufantunc/ssh-mcp/security/advisories/GHSA-qvx5-rxrj-9vfh) | 已发布官方安全通告；分别证实 CLI 参数传密泄漏、`sudo -S` 在免密时把密码留在 stdin 管道回显给模型、以及静态命令分类器无法阻挡持久/复合 shell 绕过。 | 彻底排除“配置预存 `sudo` 密码 + `sudo -S` 自动注入 + 靠命令分类器兜底”路线，坚守 ADR-0023 不在网关或 MCP 中构建代填密远程执行器。 |

---

## 5. Veilway 综合架构取舍建议

以下建议严格受 [ADR-0022](adr/0022-native-connection-sessions.md) 与 [ADR-0023](adr/0023-sqlite-storage-and-proxy-boundary.md) 约束：**不修改网关协议边界，不新增 `ssh-exec` 远程执行 API，不在网关存储或代填任何 `sudo` 密码。**

### 5.1 网关侧保持不变的边界

1. **网关只管 SSH 接入认证、持续授权与原生 channel 转发。** `veilway.tunnel.open` 继续在本地回环地址暴露临时受控端口与配套 `ssh_config`，上游登录凭据止步于网关；当共享空间撤回、设备吊销或会话令牌未续期时，网关立即断开底层 SSH 连接，远端持久 PTY 随之终止，目标机内核与 `sudo` 自动失效该 `/dev/pts/N` 对应的 TTY 票据，天然实现“撤权即撤除已解锁的 `sudo` 会话”。
2. **网关不做终端流内的密码提示嗅探或命令重写。** 嗅探终端输出匹配 `[sudo] password` 既脆弱又引入伪造提示符攻击面；保持原生 SSH `pty-req`、`shell`、`window-change`、`signal` 与双向字节流透明转发即可。

### 5.2 客户端侧推荐模式：本地持久共享 PTY + 人机接力解锁 + 同 TTY 票据复用

针对 Agent 侧的多步提权运维，应将所有交互编排放在**操作员本机的客户端持久终端层**（例如操作员与 Agent 共用的本地共享终端组件，如本机 `tshell` 共享终端会话或 IDE/CLI 可见持久 PTY）：

```
Agent ──(1. veilway.tunnel.open)──▶ Veilway 本地回环监听器 (127.0.0.1:<port>) ──(WSS/DPoP)──▶ Veilway 网关 ──▶ 目标 sshd
  │                                          ▲
  │ (2. 在同一个本地持久 PTY 内启动一次)        │
  └──▶ 本地持久共享 PTY ── ssh -F <cfg> -tt -p <port> veilway@127.0.0.1 ──(单一远端 /dev/pts/N + shell)
          ▲
          │ (3. 遇到 sudo 提示：Agent 暂停并请求人类解锁；操作员直接在可见共享终端输一次密码)
       人类操作员 (4. 后续多步 sudo 命令在同一持久 PTY 内顺序执行，直接复用远端 sudo tty/ppid 票据)
```

#### 标准接力工作流（推荐主路径：人机共享可见本地终端）

1. **建连并固定单一持久 Shell：** Agent 调用 `veilway.tunnel.open` 打开目标 SSH 应用隧道后，在本地共享持久终端中启动**一条**交互式 `ssh -F <ssh_config_path> -tt -p <port> veilway@127.0.0.1` 会话，并注入抗挂起环境（如 `export PAGER=cat GIT_PAGER=cat SYSTEMD_PAGER=cat`）。
2. **首步提权与最小化解锁：**
   - 当任务需要 `sudo` 时，Agent 可先在该持久 shell 内发 `sudo -n true` 探测当前 TTY 是否已有活跃票据；若返回 `0`，直接继续执行单步 `sudo <cmd>`。
   - 若未持有票据，Agent 在该持久 shell 内发出清晰的解锁命令（推荐显式执行 `sudo -v` 仅刷新当前 TTY 票据，或直接发出用户已确认的首条单步 `sudo <cmd>`），检测到末尾停在密码提示（或命令未返回 shell 提示符）后**立即停止继续写入**，向用户发出结构化提示：“请在共享终端 `<terminal_id>` 中核对当前命令并输入 `sudo` 密码，完成后告知继续”。
   - **为什么首选“操作员直接在可见共享终端输密”：** 操作员在同一个真实终端窗口里亲眼看到前序命令历史、目标主机提示符和正在运行的 `sudo` 命令，再直接向该本地 PTY 键入密码（由远端 `sudo` 关闭 PTY `ECHO`，密码既不回显到终端屏幕缓冲，也不经过任何 MCP 工具参数、模型上下文或会话 transcript），**彻底消除了 `pty-mcp` `send_secret` 中模型伪造弹窗文案钓鱼与误在开启回显态注入密码的两大隐患**。
3. **同会话连续复用与增量输出回收：**
   - 操作员输完一次密码后，远端 `/dev/pts/N` 获得有效期（默认 5–15 分钟）内的 `sudo` `tty`（及同一 shell 下的 `ppid`）时间戳票据。
   - Agent 从输密前的输出游标之后增量读取命令结果，并在此后每一步需要提权时，**逐条顺序**向同一个持久终端发送单行 `sudo <step_n>` 命令（每步等待提示符/退出码返回后再发下一步），无需重复打断用户，同时保持每一步命令在共享终端中对人类实时可见、可随时 `Ctrl+C` 中断。
4. **任务收尾显式销票：** 多步提权运维结束但 SSH 会话仍需保留做普通操作时，Agent 主动在该持久 shell 中执行一次 `sudo -k` 立即销毁当前 TTY 的缓存票据；整项任务结束时关闭持久会话与 `veilway.tunnel.close`。

#### 备选路径边界：若未来提供无可见终端场景的“本地带外读密框”（如远程手机控制）

若未来针对无本地可见终端面板的场景（类似 Claude Code `#114331`）提供类似 `pty-mcp` `send_secret` 的宿主级本地掩码输入框，**必须补齐 `pty-mcp` 缺失的三道硬门禁**，否则不应上线：

1. **宿主可信 UI 绑定，禁止模型自定义主提示文本：** 弹窗标题与主体必须由本地可信宿主代码直接渲染已核实的会话身份（Veilway 应用名、目标主机标识、本地 `session_id`）以及**从终端缓冲区末尾直接截取的最近 3 行原始文本**；模型传入的说明只能作为明确标示“不可信备注”的次要字段，甚至完全不接受模型自定义 `prompt`。
2. **强制无回显态校验（Echo-Off Gate）：** 注入密码字节前，本地终端层必须校验当前会话确实处于等待密码状态（对于本地 PTY 可直接通过 `tcgetattr` 检查关联终端或结合远端回显抑制状态；若无法证明远端回显已关闭，则拒绝注密或明确阻断），严防把明文口令写进开启回显的空闲 shell 造成缓冲区回显泄密。
3. **严格对齐 `pty-mcp` 的生命周期防护：** 保留全局单弹窗互斥锁、有界超时（60s，WSL2 除外）、MCP 请求取消联动（取消后二次校验 `ctx.Err()` 禁止迟到写入）、以及 `/dev/tty` 降级路径“先 `Restore(termios)` 再 `Close(fd)`”的恢复顺序。

### 5.3 客户端与 Agent 编排必须落地的防坑验收清单

| 风险点 | 根因证据 | 客户端 / Agent 编排硬规则 |
| --- | --- | --- |
| 用 `ControlMaster` 跑多次 `ssh -t <cmd>` 仍每次要输密码 | `sudoers` 默认 `timestamp_type=tty` 按 `/dev/pts/N` 隔离，每次新 `session` channel 分配新 PTS | 必须复用**同一条持久交互 shell channel**，不能把连接多路复用当成 TTY 票据复用。 |
| 多行脚本一次性写进 PTY 被 `sudo` 吞掉后续行 | `sudo` 1.9.14+ 默认 `Defaults use_pty`，执行期间接管并消费终端输入（Claude Code `#114420`） | 含 `sudo` 的步骤严格**一令一发、等提示符返回再发下一条**，禁止跨 `sudo` 预写多行输入。 |
| 静默等待用户输密超过 30 秒导致终端被判死并重开窗口 | Cline 无 `OSC 633` 标记的 30 秒静默驱逐逻辑（`VscodeTerminalProcess.ts` / `#2308`） | 远端 SSH 会话禁止依赖 `OSC 633` 判定存活；进入“等待人工解锁”状态时挂起静默超时驱逐。 |
| 用户误将密码敲进聊天框明文发送 | Warp `#8236` / `#16100` 默认焦点留在聊天输入区 | 等待人工输密时，绝不在对话输入框收集密码；UI/提示必须明确引导切入共享终端窗格。 |
| 连续失败锁死操作员 Linux 账号 | Codex `#64424` 触发 `pam_faillock` | 检测到 `Sorry, try again`、`incorrect password` 或首次密码提示即**零自动重试**，立即交由人工处理。 |
| 宿主机 `/dev/ptmx` 伪终端耗尽 | Codex `#7245` / `#17133`，macOS `kern.tty.ptmx_max=511` | 本地持久 PTY 池设低上限（如单客户端 `<= 8`）+ 空闲回收器 + 隧道关闭/撤权联动清理进程组。 |
| 容器/受限主机 `NoNewPrivs` 被误判为密码不对 | Codex `#63924` `no new privileges flag is set` | 捕获该错误文本时直接报告目标环境禁止 setuid 提权，不再引导用户反复尝试输密。 |
