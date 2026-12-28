# 通用 SSH 交互认证与 JumpServer

2026-12-25 · **已实现并通过本地回环验证，真实 KoKo 待联调** · [架构决策 ADR-0031](adr/0031-ssh-interactive-auth.md)

## 快速开始

1. 使用本地账号登录控制台，在个人应用中选择 **新增应用 → SSH** 或 **JumpServer**。已有的普通 SSH 应用默认关闭交互认证。
2. 填写服务器地址、端口和登录凭据。JumpServer 填写 KoKo 的 SSH 地址与平台账号，默认端口为 2222。根据实际部署调整端口，并通过可信渠道核对 KoKo 的主机指纹。
3. 新建 JumpServer 应用只配置一次平台登录。保存后在[资产管理](93-jumpserver-inventory.md)中登录 Web API 自动同步或手工导入资产，再逐项授权，或直接打开个人终端。旧版单目标和菜单应用继续可用。
4. 按上游要求选择交互策略。JumpServer 默认 **必须人工回答**。点击 **保存并连接**，在弹窗逐轮回答。检测只登录到配置的 SSH 端点，不执行资产命令。
5. 对 Agent 连接，在 SSH 客户端实际接入后到 **SSH 验证** 核对并逐轮回答，或使用接入端提示的控制台地址。本人可在资产管理页面或旧菜单应用中选择 **打开终端**，完成本次验证后操作菜单。两种场景都可能要求再次输入新的动态码。

**部署要求**　网关、管理台和接入端应使用配套版本。等待表只驻留于当前网关进程，反向代理需把隧道、管理请求与终端 WebSocket 发往同一实例，保留正确的 Host 和 Origin，允许升级 WebSocket，并关闭这些接口的请求体和响应体日志。网关重启后未完成的验证失效。

## 使用个人 TOTP 凭证

1. 在个人空间的 **凭证 → 新建凭证 → 动态验证码（TOTP）** 里输入绑定认证器时提供的 Base32 设置密钥、粘贴 `otpauth://totp/…` 链接，或导入设置二维码图片。图片只在本机浏览器解析。不要输入当前六位验证码、访问密钥或恢复码。设置密钥和二维码都应保密。
2. 默认使用 SHA1、6 位、30 秒，也支持 SHA256、SHA512、8 位和 15 至 120 秒周期。请与上游设置保持一致。保存后可在凭证页查看、复制当期动态码。关闭或切出页面后停止刷新。已保存的密钥无法回读。
3. 编辑 **JumpServer → 基本 → TOTP 验证**，按下表选择。使用生成模式时选中相应的个人凭证。更改应用的 TOTP 设置后需要重新检测连接、重新授予资产访问权限，如有定时计划还需重新设置。仅在凭证库中创建凭证不会修改应用。

| TOTP 验证 | 发生 OTP 请求时 | 可用的 SSH 验证策略 |
| --- | --- | --- |
| 手动输入（默认） | 本人输入验证码 | 两种均可 |
| 自动生成，人工确认 | 核对目标并点击确认，网关当场生成并提交 | 两种均可 |
| 自动生成并提交 | 网关在明确的 OTP 请求中提交一次，已授权的 Agent 连接也可触发 | 仅按服务器要求 |

**安全边界**　密码和 TOTP 密钥同时存入同一个网关会降低两个因素的独立性。只有你可以在凭证页查看动态码。Agent 无法获取密钥或验证码。自动模式只适用于受信任的 JumpServer，遇到其他问题、审批或无法识别的提示，仍需本人在控制台处理。网关时间须与 JumpServer 保持同步。详见 [ADR-0035](adr/0035-totp-credentials.md)。

## 引擎接口

[SSH 交互认证引擎](../crates/veilway-connect/src/ssh_interaction.rs)支持[三种交互策略](../crates/veilway-domain/src/connection.rs)。

接入方为每次登录创建一个实现 `SshChallengeResponder` 的响应器，用 `SshInteraction::new(policy, &responder)` 构建选项，并调用 [connect_ssh_with_interaction](../crates/veilway-connect/src/lib.rs)。默认网络时限为 10 秒，交互总时限为 120 秒，可通过 `with_timeouts` 分开设置。常规连接错误和交互错误分别由 `SshLoginError::Connection` 与 `SshLoginError::Interaction` 表示。供调用方参考的完整示例见[回环测试](../crates/veilway-connect/tests/interactive.rs)。

响应器只接收最终目标的非空问题轮次。回答按提示逐项返回，混合轮次中空提示的位置须对应空回答。主动拒绝返回 `SshInteractionError::Cancelled`。调用方可在撤权或客户端离线时取消整个登录 future，响应器应在自身 future 被丢弃时注销等待项。当前 [russh 0.65.4 在等待回答时暂停读取 SSH 消息](https://github.com/Eugeny/russh/blob/v0.65.4/russh/src/client/encrypted.rs#L249-L271)，此时远端断线可能到提交回答或交互超时才被发现。

## 用户会看到什么

用户在“新增应用”里选择 **SSH** 或 **JumpServer**。两个入口共用登录凭据、主机指纹、交互认证、路由和会话设置。JumpServer 在应用内提供资产选择和授权。用户只在 Veilway 控制台回答登录问题。

| 任务 | 登录后目标 | Agent 权限 |
| --- | --- | --- |
| 普通 SSH 主机要求私钥加动态码 | 应用中固定的主机和用户名 | 继续使用该应用已允许的原生 SSH 通道 |
| JumpServer 直连生产 Web01 | 固定的 KoKo、平台用户、资产 UUID 和资产账号 | 首版只开放该目标的非交互式 `exec` |
| JumpServer 登录后看菜单 | 由本人在 KoKo 终端内选择资产 | 仅人类操作，Agent 无法发现或接管菜单应用 |

例如用户让 Codex 查看 Web01 的日志。打开隧道仅创建本机监听器。第一次有 SSH 客户端接入且通过本机身份校验后，网关才发起登录。用户在控制台看到“请求连接生产 Web01”，核对设备、堡垒机、目标资产和账号，选择验证方式并输入动态码。若还需等待 JumpServer 审批，页面继续显示等待状态。原命令只在上游接受认证后才有机会执行，失败不会自动重放。

## 1. 三个职责与一条连接

~~~mermaid
sequenceDiagram
    participant A as 原生 SSH 客户端
    participant G as Veilway 网关
    participant S as SSH 服务端或 KoKo
    participant U as 本人浏览器
    A->>G: 经本机隧道连接并证明临时密钥
    G->>G: 校验授权、固定目标和首次审计
    G->>S: 核对主机指纹，提交首个认证方法
    S-->>G: 部分成功，允许 keyboard-interactive
    G->>S: 在原连接开始交互
    loop 每轮认证问题
        S-->>G: 一组有序问题
        G-->>U: 显示待验证请求和可信目标摘要
        U->>G: 核对后提交本轮回答
        break 本人拒绝或等待超时
            G->>S: 关闭未完成的认证
            G-->>A: 终止本次连接
        end
        G->>S: 复核授权后按原顺序回答
    end
    S-->>G: SSH 最终认证结果
    G->>G: 复核授权、交互策略和审计
    alt 全部通过
        G->>S: 请求允许的 SSH 通道
        S-->>G: 返回通道结果和数据
        G-->>A: 转发原生 SSH 通道数据
    else 拒绝、过期或断线
        G-->>A: 关闭连接，返回安全原因码
    end
~~~

| 层 | 输入与输出 | 代码落点 |
| --- | --- | --- |
| SSH 协议 | 输入已校验的登录目标、首个认证方法和可选的异步问答接口。输出已认证的连接或类型化失败。 | [veilway-connect](../crates/veilway-connect/src/ssh_interaction.rs) |
| 认证协调 | 为一次连接、检测或菜单登录创建等待项，把问题送给正确的浏览器会话，处理取消、超时、撤权和结果通知。 | [验证协调器](../crates/veilway-transport/src/ssh_challenges.rs)、[连接生命周期](../crates/veilway-transport/src/connection_lifecycle.rs) |
| 应用配置 | 标准 SSH 直接使用配置的用户名。JumpServer 将结构化资产信息转换成 KoKo 登录名，约束可用通道。 | [应用定义](../crates/veilway-transport/src/native_connection/ssh.rs)、[应用表单](../web/src/features/applications/ApplicationForm.vue) |

协议层只需一个抽象接口 `respond(round, deadline) → answers | cancelled`。每轮保留问题顺序与回显标记，答案使用禁止调试输出的敏感类型。协调层持有用户、设备、目标和当前授权的上下文，实现该接口。命令行、管理页和厂商名都不进入 SSH 协议循环。

代码按以下职责划分。

- `veilway-domain` 定义交互策略与应用约束，保留 [SshAuthentication](../crates/veilway-domain/src/connection.rs) 表达首个认证方法。
- `veilway-connect` 定义 `SshChallengeResponder` 和单轮请求、回答类型。发起连接时传入本次专用的响应器，跳板默认不传。依赖方向从网关到连接库。协议测试可用内存响应器，无需数据库和浏览器。
- `veilway-transport` 在构建连接前把应用配置转换为不可变的登录参数和通道策略。只有 JumpServer 模板的转换逻辑理解资产 UUID、KoKo 用户名和菜单。认证协调器在检测和实际连接两条路径中复用。

后续接入另一种堡垒机时，如果差异仅在用户名格式和目标约束，只需添加模板转换与测试。若出现新的 SSH 认证方法，再扩展协议状态机。

## 2. 配置契约

保留 `ssh-tunnel` 的配置版本 1，扩展可选字段。沿用 `primary` 凭据绑定，不增加 OTP 凭据类型。下面是应用 `config` 的示意片段，省略真实指纹、凭据绑定和路由。

~~~json
{
  "host": "jump.example.com",
  "port": 2222,
  "user": "ouka",
  "authentication": "private_key",
  "interactive_auth": "require_input",
  "interactive_timeout_seconds": 120,
  "ssh_reuse": false,
  "profile": "jumpserver",
  "jumpserver": {
    "mode": "inventory"
  }
}
~~~

普通 SSH 使用相同的交互字段，省略 `profile` 和 `jumpserver`。例如使用现有私钥，设置 `interactive_auth=if_requested`，其余配置保持原样。

| 交互策略 | 首个方法直接成功 | 服务器要求继续交互 |
| --- | --- | --- |
| `off`（存量与普通 SSH 默认） | 放行 | 维持现有拒绝行为 |
| `if_requested`（按服务器要求） | 放行 | 必须完成服务器要求的所有轮次 |
| `require_input`（必须人工回答） | 关闭连接 | 至少提交一次有效的非空人工回答，且上游最终成功 |

**该选项控制交互行为。** 选择验证方式、确认等待审批和提供 OTP 都可能是人工回答。页面会显示本次 SSH 登录结果，不能据此宣称上游验证了两个独立因素。要求每次 MFA 的部署须在 JumpServer 或目标 SSH 服务端强制配置，并在验收时检查其认证记录。

约束由服务端在保存、检测和实际准入时统一检查。

- `profile` 缺省为 `standard`，禁止同时携带 JumpServer 字段。JumpServer 模板默认写入 `require_input`，也可显式选择 `if_requested`。未知枚举、配置冲突、必填字段丢失均拒绝，已有 JumpServer 不允许换成标准 SSH 或切换直连和菜单模式，变更时须新建应用。
- 标准 SSH 沿用密码、私钥、证书。JumpServer 首期支持平台密码或私钥。服务端要求公钥后再提交密码、以交互为首个认证方法、改密或跳板逐跳 MFA 时，返回“不支持该认证顺序”，不尝试其他凭据。
- 首期限定本地账号的个人应用与个人凭据。启用交互前检查已有共享关系，共享操作也反向检查应用状态，二者在同一事务中互斥。无明确本人映射的 OIDC、共享访问和代答暂不开放。原有普通 SSH 共享不变。
- 交互式应用可使用已有的非交互跳板与代理。排除其作为[普通跳板快照来源](../web/src/lib/application-route.ts)，同步处理复制、编辑、导入、检测和旧页面提交，禁止静默丢弃交互策略或将菜单转为普通 SSH。

## 3. SSH 状态与时间预算

[非交互入口](../crates/veilway-connect/src/lib.rs)在部分成功时仍然拒绝登录。按 [RFC 4252 §5.1](https://www.rfc-editor.org/rfc/rfc4252.html#section-5.1) 与 [RFC 4256 §3](https://www.rfc-editor.org/rfc/rfc4256.html#section-3)，在已校验指纹的同一条连接中处理以下分支。

1. 使用配置的首个方法一次。直接成功检查交互策略。普通拒绝立即结束。仅在 `partial_success=true`、后续方法包含 `keyboard-interactive` 且策略允许时启动交互。
2. 使用 [russh 0.65.4 的 start / respond 接口](https://docs.rs/russh/0.65.4/russh/client/struct.Handle.html#method.authenticate_keyboard_interactive_start)。每个 `InfoRequest` 分配新轮次。零问题返回空数组，一个空提示保留一个空回答，均不计人工输入。其余问题按原序、等数量作答，多轮共享总时限。
3. 只在 SSH 返回最终 `Success`、交互策略满足、当前授权仍有效且建立审计写入成功后才开放通道。上游拒绝、未知后续方法、协议异常、用户取消或截止时间到都关闭原连接。不得将问题写入 SSH 数据流，也不自动重试登录、验证码或原命令。

每次登录最多 8 轮、每轮 8 个问题、每轮显示文本合计 8 KiB、单个回答最多 1 KiB。超过上限拒绝，避免截断后改变含义。每次登录最多一个待答轮次，每人最多 8 个进行中的请求或菜单终端，并受应用连接数限制。注册表最多 2048 项，包含最多保留 60 秒的终态。

| 阶段 | 时间边界 |
| --- | --- |
| 本地身份、拨号、指纹、首个方法 | 继续使用[连接预算](../crates/veilway-transport/src/connection_budget.rs)，默认 10 秒。指纹发现不触发答题。 |
| 从首次进入交互到最终答复 | 使用单调时钟，默认 120 秒，允许 15–300 秒。包含等待浏览器、所有轮次及上游审批。刷新、续期、换题均不重置。 |
| 最终授权和审计 | 新建短时限，仍受有效授权与会话寿命限制。不能沿用[认证前的旧截止时间](../crates/veilway-transport/src/native_connection.rs)。 |

交互等待期间保留心跳、设备撤销、应用或凭据变更检查、授权到期、客户端断开、网关停机及已配置的空闲和总寿命上限。若较短上限先到，以其为准。启用交互时，检测与实际连接都使用[独立网络和问答时限](../crates/veilway-transport/src/native_connection/ssh.rs)，[接入端](../tools/agent-dpop-client/tunnel.mjs)会延长 TTY 启动等待。服务端自身的登录时限可能更短。

## 4. 浏览器验证

### 验证请求如何找到本人

网关单进程维护有界、仅内存的等待表。每次认证有独立的随机 UUID（响应中的 `id`，与 `connection_id` 或 `check_id` 相同），绑定用途、发起用户、应用及配置版本、凭据版本、固定目标、主机指纹和截止时间。三种用途互斥。

- **实际连接**绑定 [AuthorizedConnection](../crates/veilway-persistence/src/applications.rs) 的发起用户、设备身份、Agent 运行会话、连接会话和授权来源。续期保持同一连接，不能改绑到别的用户或会话。
- **保存或重新检测**绑定当前浏览器账号、管理会话、应用和 `check_id`。不虚构设备或 Agent 身份。检测成功立即释放测试连接，不能抵扣未来 Agent 的认证。
- **个人菜单**绑定发起终端的管理会话和一次性 WebSocket 连接编号。断开浏览器终端即关闭该通道。

管理台提供“SSH 验证”。仅在本人已登录的页面显示待办，按需拉取详情。通知只带“有待验证连接”和非秘密定位信息。接入端根据网关的 `veilway-ssh-interactive: 1` 和 `veilway-connection-id` 在 stderr 输出提示。设置 `VEILWAY_OPEN_BROWSER=1` 可自动打开受信网关固定路径 `/ssh-verification#connection=…`。页面支持先登录再定位，打开或刷新不会提交答案。定位信息本身没有授权能力。不得使用上游提供的网址或复用设备配对码。

浏览器展示样例（服务器问题按轮次变化）：

~~~text
需要验证 SSH 登录                         剩余 01:42
来源   已登记设备 workstation · Codex（客户端报告）
用途   Agent 连接 · 生产 Web01
目标   jump.example.com:2222  ·  SHA256:…
账号   平台 ouka  →  Web01 / deploy  ·  资产 ID …2bb9

来自 SSH 服务端的问题                     第 2 轮
请输入动态验证码    [ •••••• ]

[拒绝并断开]                              [提交本轮回答]
~~~

固定目标来自网关的配置快照。客户端标签和服务端文字分区显示，前者不能证明具体进程身份。服务端内容只作有界纯文本，清理控制字符和双向覆盖符，禁止 HTML、自动链接与浏览器自动提交。已授权的 TOTP 生成与提交在网关完成。即使上游要求回显，也遮蔽所有自由输入。无法理解的提示允许拒绝。界面不要求填写 Veilway 登录密码、恢复代码或动态码种子。

### 管理接口

以下路径相对 `/api/v1/account/ssh-challenges`，走[浏览器鉴权中间件](../crates/veilway-transport/src/admin_auth.rs)，使用本地 `HumanActor`、已验证管理会话、写请求的 Origin/CSRF 校验和管理审计。所有响应设置 `Cache-Control: no-store`。Agent JWT、设备签名或知道编号均不能代答。

| 操作 | 行为 |
| --- | --- |
| `GET /` | 列出当前账号未结束的请求摘要，不含原始问题和答案。 |
| `GET /{id}` | 核对本人身份和时限后返回用途、目标摘要、状态、轮次及本轮问题。等待上游时不返回旧问题。 |
| `POST /{id}/answer` | 只接收 `round` 与有序 `answers`。复核身份和当前权限，原子消费该轮，返回 204，页面继续等上游结果。 |
| `POST /{id}/reject` | 核对归属后关闭整个认证流程，撤销尚未消费的回答，返回 204。 |

每轮从 `waiting` 原子切换到 `submitting`，随后进入下一轮或终态。实际连接的首次提交绑定同一管理会话，检测从开始即绑定。其他账号统一返回 404，过时轮次、重复提交或其他浏览器会话冲突返回 409，已清理的请求不可恢复。网络丢失响应时先刷新状态，不重发答案。

仅在内存中传递一次性回答。等待者发送给 SSH 前再次检查时限、授权和取消信号，取消优先。请求结束、上游断开、登出已绑定管理会话、超时或网关重启时清理等待项并关闭未完成连接。只保留短时无敏感结果供页面读取。关闭网页无需猜测用户意图，可在时限内重开同一会话。浏览器登录只能证明会话有效。若 Agent 可控制同一浏览器，应改用独立设备完成验证。

**记录边界。** 仅记录连接或检测编号、阶段、时长与安全结果码，例如 `ssh_interaction_timeout`、`ssh_interaction_cancelled`、`ssh_interaction_required`。网关不把认证问题和回答写入数据库、URL、录制、实时活动流、MCP 或客户端配置。运维方还需确保反向代理与追踪服务不采集请求体。使用完立即释放回答并尽量清理可控缓冲区。浏览器和 SSH 库可能有临时副本，不承诺所有内存可物理擦除。

## 5. JumpServer 模板

新应用采用 [多资产清单](93-jumpserver-inventory.md)。本人可打开菜单或指定目标，Agent 仅能连接显式授权的资产账号。旧应用配置保留。

### 固定资产直连

`host:port` 指向 KoKo，固定的指纹也属于 KoKo。KoKo 再按 JumpServer 权限连接资产。网关无法据此独立验证最终服务器的主机密钥。

首版由网关按 [KoKo v5.1.1 的直连规则](https://github.com/jumpserver/koko/blob/v5.1.1/pkg/auth/ssh.go#L234-L265)将平台用户、资产账号、规范化资产 UUID 组合为 `平台用户#资产账号#资产UUID`。用户和账号拒绝空值、分隔符、控制字符与空白。沿用[当前 SSH 用户名 64 字节上限](../crates/veilway-domain/src/connection.rs)，保存时预检完整长度并明确提示。超长账号先拒绝，后续可单独扩展复合登录名类型。用 IP 查找资产时建议先在 JumpServer 取得 UUID，避免同 IP 多资产。

- 依据 [KoKo 认证流程](https://github.com/jumpserver/koko/blob/v5.1.1/pkg/auth/user_auth.go#L121-L248)，支持选择验证方式、回答 OTP 与确认是否继续等待审批。用户逐轮选择，服务端决定结果，不自动选择首项或确认审批。提示语只用于显示，不用于判断是否登录成功。
- Agent 直连首期使用 [KoKo 非交互路径](https://github.com/jumpserver/koko/blob/v5.1.1/pkg/handler/server_ssh.go#L218-L285)，要求唯一资产、唯一可自动登录账号和 SSH 协议。网关在通道层仅允许非空、无 PTY 的原生 `exec`。拒绝 shell、PTY、SFTP 子系统、转发及其他未开放请求。禁止退回资产菜单。该限制不等于只读，也不能阻止具备权限的远端命令传输数据。命令权限仍由上游执行。
- 旧版接入端可能仍提示 `sudo` TTY 或交互终端用法。新版应按可选通道能力字段显示合适的原生命令提示。无论接入端版本，服务端均实施相同限制。若目标依赖交互登录或命令审批而无法用 `exec`，明确提示用户改用人工通道。

### 登录后选择资产

菜单是登录后的 PTY，独立于 SSH 认证问题。本人从已认证的管理页面启动独占终端，使用平台用户名登录，进入菜单后手动选择资产。禁止配置固定资产字段。用户可见提示为“该终端可访问平台账号获准的多台资产”。

[终端接入](../crates/veilway-transport/src/ssh_challenges/menu.rs)由 `POST /api/v1/workspaces/{slug}/applications/{id}/ssh-menu` 启动。应用须已启用且当前版本检测成功。原浏览器会话在 30 秒内使用返回的 `connection_id` 连接 `/api/v1/account/ssh-menu/{connection_id}`。网关校验同源并原子消费编号。文本帧传递连接状态及窗口尺寸，只有 `ready` 后才收发二进制 PTY 数据。浏览器断开、管理会话失效、凭据或配置变更、达到已配置时限均结束终端。

服务端从 Agent 目录、详情、隧道准入和续期路径排除菜单应用。网关保留菜单会话的开始、认证通过和关闭管理审计，不记录按键或菜单画面，也不从终端文字推断资产身份。资产选择和操作明细请查 JumpServer 审计。清单应用的同一接口可传入 `{"asset":"本地记录 UUID"}` 打开个人直连终端。需要自动化时，请在清单内单独授权。

## 6. 保存检测、实际连接与复用

**检测。** 普通非交互应用保留现有同步 `/check`。交互应用由管理页使用 `POST /api/v1/workspaces/{slug}/applications/{id}/ssh-checks` 启动异步检测，返回 202 和 `check_id`。同路径下 `GET /{check_id}` 读取阶段、本人验证请求编号及终态，`DELETE /{check_id}` 取消。旧同步接口遇到需交互的应用直接提示升级控制台，不发起无人可答的登录。等待过程不持有数据库事务。

- 同一应用同一时刻只接受一个检测。等待状态只属于检测任务。首次检测完成前应用保持草稿。[异步检测](../crates/veilway-transport/src/ssh_challenges/checks.rs)结束前核对任务归属，并使用[现有版本检查](../crates/veilway-transport/src/applications.rs)核对应用配置和凭据修订。失败写安全原因，过时结果不得覆盖新配置。
- 成功检测只证明本次针对配置端点的 SSH 认证通过。JumpServer 显示“堡垒机登录成功，资产权限在实际使用时校验”。这允许当前版本按原规则进入连接准入。检测不执行探测命令，不宣称目标资产已验证。KoKo 可能在随后打开通道时才拒绝资产或账号，保留原生失败，不自动换目标。
- [保存并连接](../web/src/features/applications/ApplicationForm.vue)、[列表复检](../web/src/features/applications/useApplications.ts)、[换钥后复检](../web/src/features/applications/SshHostKeyReview.vue)共用同一套异步状态处理。仅当前版本明确成功时显示成功。检测与真实连接可能各需要一次动态码，表单预先说明。

**实际连接。** [本地监听器](../tools/agent-dpop-client/tunnel.mjs)每接受一个 TCP 客户端就创建一条独立隧道。协议仍为 `ssh`，保留现有数据和 EOF 帧，不往字节流插入通知。握手响应头只能预告“可能需要交互”，此时还不知道上游是否会要求挑战。控制台按实际问题显示待办，旧客户端和无桌面环境可手动进入。连接关闭时只返回安全原因码和已有连接编号。

**复用。** 默认使用 `ControlMaster no`。开启“复用 SSH 连接”（`ssh_reuse=true`）后，[接入端](../tools/agent-dpop-client/tunnel.mjs)会检查本机 OpenSSH 支持情况。兼容的非 Windows 客户端使用私有监听器目录下的 `ControlPath`、`ControlMaster auto` 和 `ControlPersist 30`。最后一个通道关闭后最多保留 30 秒。路径过长或客户端不支持时回到独立连接。菜单模式不支持复用。

复用只允许同一监听器、同一用户、设备、运行会话、应用版本和资产。控制套接字放在该监听器独占的受保护目录，禁止全局池。每个通道继续检查策略。撤权、超时、隧道关闭或上游断开时关闭整条连接及其通道，清理本地控制套接字。连接失效后不自动执行未确认的命令。无可靠复用支持时明确提示“新建 SSH 连接可能再次验证”。

## 7. 测试与上线验收

已在本地临时 SSH 服务上验证密码、私钥和 OpenSSH 用户证书后继续多轮问答，覆盖纯空轮、空白答案、错误回答、未开放交互、超时和取消。另验证跳板不会调用最终目标的响应器。[管理面测试](../crates/veilway-transport/tests/auth/ssh_browser.rs)覆盖账号与会话隔离、并发作答、超时、变更、退出和菜单终端。[真实隧道测试](../crates/veilway-transport/tests/auth/ssh_interactive_tunnel.rs)使用签名 WebSocket、两侧 SSH 客户端和模拟 KoKo 服务端。[浏览器用例](../web/tests/browser/ssh-verification.spec.ts)使用模拟 API 与 WebSocket。还有[本机 OpenSSH 复用测试](../tools/agent-dpop-client/test/tunnel.test.mjs)。另用本地编译的网关、生产版前端、无头 Chrome 和临时 SSH 服务进行了联调，覆盖多资产应用、500 行导入、授权与撤销、三次独立验证、指定资产终端与菜单的输入回显及断开。这些测试不连接实际 JumpServer。

下表列出目标部署的验收场景，尤其需要确认 KoKo 的交互次序、资产权限、并发通道和审计。

| 顺序 | 验收场景 | 可检查的结果 |
| --- | --- | --- |
| 1. 通用协议 | 密码或公钥部分成功、零问题、单个空提示、同轮多问题、连续多轮、错误答案、直接成功 | 回答次序和数量正确。只有最终成功且策略满足才返回连接。原有三种认证与非交互跳板回归通过。 |
| 2. 浏览器 | 同一设备同时连接两台主机、两个标签同时回答、换账号、旧轮次、拒绝和断线 | 每轮仅一次提交生效，答案不会串用。设备凭据无法代答。等待者取消后不可再提交。 |
| 3. 超时与检测 | 等待超过原先 10 秒、上游超时、检测中换钥或改配置、同版本重复检测 | 在新时限内能继续。超时释放资源，过时结果不写入，三个检测入口均不误报成功。 |
| 4. 真实隧道 | 等待期间撤销设备、停用凭据、关闭 SSH 客户端、网关重启、审计失败 | 不开放新通道，不残留任务或连接额度。会话有可解释的终态，未建立连接没有成功时间。 |
| 5. KoKo 直连 | 选方式、OTP、等待审批、账号不唯一、无资产权限、平台允许但资产拒绝 | 只请求指定资产。禁止菜单回退和额外通道。实际命令结果、退出码、JumpServer 和 Veilway 两侧记录可核对。 |
| 6. 隐私与兼容 | 用合成问题和验证码检查成功、失败、取消路径，搭配旧版 Agent | 日志、SQLite、录制、错误响应和 MCP 中没有测试秘密。旧 SSH 应用无需改配置。 |
| 7. 复用和终端 | 同一连接多通道、关闭时清理。本人菜单登录、切换资产、退出 | 分别验证后才开放复用和人类终端。按应用 ID 直接请求菜单隧道也必须被拒绝。 |

上线前用测试账号确认实际 JumpServer 与 KoKo 版本、允许的首个认证方法、交互轮次、登录超时、自动登录资产账号、非 PTY 命令策略和多通道行为。记录版本和脱敏结果，不能从源码推断用户环境已兼容。若需回退，先停用新增应用并结束会话，再回退程序，禁止将交互配置自动改成普通 SSH。
