# 应用访问策略与操作审计

同类应用可使用[权限模板](95-permission-templates.md)统一配置操作组、审批和 AI 风险复核。

应用所有者在「应用 → 编辑 → 访问策略」限定 Agent 通过这个应用能执行的操作。在「日志 → 操作审计」查看一次操作为何被拒绝、是否发给上游、执行结果是否已知。连接详情中也有同一条连接的操作记录。

## 用高权限数据库验证只读

1. 在个人空间新建 MySQL 或 PostgreSQL 应用，设置上游、业务库、凭据和可信 TLS。选择强制只读。保留草稿时可以暂不选择表。
2. 手动填写表列，或保存连接后加载目录。假设业务库 `shop` 有 `orders(id, status, private_note)`，只勾选 `id` 与 `status`。如允许 Agent 查看获准表的结构，再打开目录选项。
3. 核对共享范围和权限变动，保存并检测连接。检测通过、策略非空且应用启用后才可使用。新权限覆盖个人和全部共享来源。修改配置后须重新检测。
4. 通过这个应用打开原生隧道。用返回的临时连接参数依次执行下表中的操作。写入对照只在可丢弃的测试数据上做。生产库无需提供 root 来验证配置。
5. 在日志中按应用和「拒绝」过滤，打开记录核对操作 ID、策略版本、拒绝原因和「未发送到上游」。自动化验收同时对照数据库服务端记录。

| SQL | 期望 |
| --- | --- |
| `SELECT id, status FROM orders WHERE id = 1` | 只返回获准列 |
| `SELECT * FROM orders` | 网关展开为登记列。后来新增的列不会自动放行 |
| `SELECT COUNT(*) FROM orders` | 允许统计获准表 |
| `SELECT private_note FROM orders` | 拒绝越权列 |
| `UPDATE orders SET status = 'changed' WHERE id = 1` | 写入在网关停止 |
| `SELECT id FROM orders FOR UPDATE` | 不支持锁定读，拒绝 |

## 六类应用

| 应用 | 可以授权的操作 | 需要注意 |
| --- | --- | --- |
| MySQL | 指定业务库的普通 InnoDB 基表和列，受限文本及预编译读取 | 目标为官方 MySQL 8.4，验证 TLS、实例和会话环境 |
| PostgreSQL | 指定业务库下 `public` 的普通永久 heap 基表和列，简单查询及部分扩展协议 | 支持 14–18 的检查范围，实测 18.7。UTF-8，拒绝 RLS、继承、分区、视图及用户定义类型等 |
| Redis | 一个逻辑库、明确的只读命令、一个或多个字面键前缀 | 多键必须全部符合。按键授权，不对哈希字段做隔离 |
| HTTP | 一个固定目标下的方法和精确路径组合，可选查询参数名和 JSON 顶层字段名 | 参数值和业务副作用由目标接口决定。不要将任意 SQL、脚本或通用 RPC 入口当作只读接口 |
| SSH | 固定命令，或单独控制任意 exec、Shell、PTY、SFTP 和各类转发 | 任意 exec 或 Shell 都可能获得完整远端账号能力。固定命令仍须审查其实际行为 |
| JumpServer | 固定目标，或资产清单中获准的具体资产账号，再叠加应用的固定命令 | 受限模式禁止交互。人工菜单独立，不能给 Agent 建隧道。资产清单内的命令规则在应用级共用 |

### SQL

网关在上游登录后执行固定的会话初始化和目录校验。业务查询使用限定语法，解析后绑定库、表、列和参数类型，再生成 SQL。允许单表显式列、受限 `*`、`COUNT(*)`、简单比较、排序及有界 `LIMIT`。支持 `SELECT 1`。开启目录后可查看受控的 `SHOW TABLES`、`DESC orders` 以及对应协议的当前库。写入、DDL、授权、任意函数、多语句、自由设置、事务控制、关联、子查询和未支持的语法均拒绝。

- MySQL 检查实际实例、字符集、排序规则、只读环境和列类型。许可不能只靠语句以 SELECT 开头，[MySQL SELECT 文档](https://dev.mysql.com/doc/refman/8.4/en/select.html)列出了其他可能的语句行为。推荐 mysql CLI 批处理或 mysql2 的 query / execute。
- PostgreSQL 使用只读事务、锁定目标表后复核目录、固定搜索路径与内置类型和操作符。拒绝依赖行安全的表，因为[超级用户可以绕过 RLS](https://www.postgresql.org/docs/current/ddl-rowsecurity.html)。支持 psql 文本、node-postgres 文本参数及命名语句复用。二进制参数、命名 portal、游标、自定义启动选项和独立取消包不在受限支持集内。使用网关和服务端超时。
- 只读策略不提供行级隔离。读权限也允许复制获准数据。上游必须可信。管理员变更结构前应停用应用并清退连接，完成后重新检测。检测到目录签名漂移会阻止继续使用原授权。不要依赖目录签名抵抗恶意 DBA 并发替换对象。
- SQL 和 Redis 均须启用上游 TLS。结果上限为 1–1000 行或元素、1024–8388608 字节、1000–10000 毫秒。超限可能在执行后才被发现，结果不会部分交付。大范围查询仍会占用数据库资源。
- 不支持的驱动初始化可能导致连接中断。优先使用下面已验收的客户端。旧透明驱动矩阵见[原生连接运维](84-native-connection-operations.md)。

### Redis

选择逻辑库 0–65535 中的一个，须在服务器上存在。键按字节匹配 1–64 个区分大小写的字面前缀。例如 `orders:` 可以匹配 `orders:42`。不使用通配符。类似 [Redis ACL 的命令与键限制](https://redis.io/docs/latest/operate/oss_and_stack/management/security/acl/)，两项必须同时满足。

可选命令为 `GET MGET TYPE EXISTS HGET HMGET HGETALL HEXISTS HLEN TTL PTTL STRLEN LLEN SCARD ZCARD`。流水线逐条判断。任一键越界会拒绝整条 MGET 或 EXISTS。受控处理本地 PING、QUIT、HELLO 和同库 SELECT。切库、再认证、全局枚举、脚本、事务、订阅、管理和未识别命令禁止转发。

### HTTP

按客户端请求的精确路径配置，区分大小写和末尾斜线。每条规则选择一种方法，可选 GET、HEAD、POST、PUT、PATCH、DELETE。再与原有目标、路径、方法、标头和大小限制共同生效。只登记确实需要的接口。生产服务建议使用 HTTPS。

查询参数按名称区分大小写，不能重复。仅 POST、PUT、PATCH 可登记 JSON 字段，正文必须为扁平对象，值限标量或 null。允许的名称不是必填项。拒绝重复键、嵌套对象、数组、方法覆盖和歧义编码。仅保留允许的请求头并由网关注入上游凭据。拒绝重定向、升级和不支持的编码。受限模式最多接收 256 KiB 请求正文和 8 MiB 响应，应用配置可继续降低上限。检测连接不会调用登记的业务接口。

### SSH 与 JumpServer

- 诊断应用选择「固定命令」。每行一条完整命令，例如 `/usr/bin/id` 或 `/usr/bin/uname -a`。最多 64 条，每条最多 256 字节，参数间用单个空格。只接受完全匹配的命令，禁止额外参数、变量、重定向和拼接。向目标发送已登记的字节与 EOF。禁止标准输入、信号、环境注入、Shell、PTY、SFTP、代理和端口转发。
- 固定命令可执行写入。优先选择受信任、不可由目标账号修改的绝对路径程序，避免解释器、可交互工具及命令中的密钥。获准 Agent 可看到命令清单。可叠加目标端 [OpenSSH 强制命令和转发控制](https://man.openbsd.org/sshd_config)。
- 普通 SSH 可选择禁用或允许任意 exec，再单独授权其他通道。这类授权记录通道建立和结果，不能逐行判断交互 Shell 指令，不能限制 SFTP 到某个目录。逐条限制操作时可使用受控交互式 Shell 或固定命令。新建普通 SSH 若沿用基础权限，需要显式确认。
- JumpServer 的直连和资产清单模式均支持固定命令和受控交互式 Shell。清单还要求选中资产账号已授权 Agent。现有登录验证及 MFA 继续执行。取消资产授权会中断相关 Agent 连接。本人使用的[控制台终端和菜单](92-ssh-interactive-auth.md)具有独立身份边界。参见[资产与授权](93-jumpserver-inventory.md)。

### 受控交互式 Shell 验收

1. 编辑 SSH 或 JumpServer 应用，在「访问策略」选择受限 SSH，再把远程命令切换到「受控交互式 Shell」。使用只读诊断模板，存储用量设为拒绝，系统信息设为人工审批。保存、检测并启用。既有固定命令应用保持原权限。
2. 确认来源空间已启用协议活动录制和终端输出录制。使用本版本 Agent 打开隧道，按返回的 controlled shell 提示使用 OpenSSH 的 `-tt` 参数，不附加命令。独立 exec 用 `-T`。只有经网关建立的 Agent 连接应用这套规则。
3. 在 `veilway>` 下输入 `help`，再分别输入 `id`、`df -h`、`uname -s`。第一条业务操作直接执行，第二条本地拒绝，第三条等应用所有者到「日志」页面顶部审批。选择「允许一次」后重复输入仍需审批。「允许 10 分钟」仅复用当前连接、同一规范化命令和同一风险级别的批准。修改参数后重新判定。以 `exit` 结束。
4. 在「日志 → 原生连接会话」中打开刚结束的连接。时间线展示审核摘要、逐命令决定、审批人和输出。终端回放展示提示符、提交的行、拒绝、等待审批、标准输出和错误、退出状态和窗口尺寸变化。可下载 .cast。旧记录不补录。仅启用终端录像时仍可从录像列表播放。

每行最多 512 字节，可使用可打印 ASCII、退格和回车。各行独立执行，不保留工作目录、环境变量和管道。服务操作仅允许名单中的完整 .service 单元。状态检查关闭附带日志，查看日志需另行授权。只读诊断禁止重启。安全运维要求至少登记一个单元，重启始终要人工批准。自定义模板需明确拒绝或审批重启。未识别的语法和受禁组均在网关拒绝。目标主机须提供可信的登录环境与对应的系统程序。

```json
{
  "kind": "ssh_restricted", "exec": "controlled", "commands": [],
  "allow_shell": true, "allow_pty": true,
  "controlled": {
    "template": "diagnostic", "services": [],
    "deny": ["storage"], "approve": ["system"], "ai": false
  }
}
```

网关进程可配置 `VEILWAY_REVIEW_URL`（完整的 OpenAI 兼容 Chat Completions 端点，HTTPS 或回环 IP 的 HTTP）、`VEILWAY_REVIEW_MODEL` 和可选的 `VEILWAY_REVIEW_KEY`。按应用启用 AI 复核。出站仅含分类、强制审批标志、请求计数和既往拒绝次数。低风险保留原规则，中风险转人工，高风险拒绝。模型未配置、响应格式异常或 4 秒超时转人工。禁用模型并不会取消强制审批。网关不向模型发送操作原文、目标、输出或凭据。

控制台使用 `GET /api/v1/workspaces/{slug}/operation-reviews` 读取本人的待审批请求，对 `POST /api/v1/workspaces/{slug}/operation-reviews/{id}` 提交 `decision`，取值为 `once`、`ten_minutes`、`reject`。审批最多等待 60 秒，以连接和授权生命周期为上限。关闭连接或重启服务后审批失效。最小操作审计保留决定类型，授权详情按来源空间的活动录制权限和保留期读取。

## 配置和 API

控制台使用现有应用接口。以下均为 `config.access_policy` 的值，与应用连接参数、凭据绑定和 `policy.enabled` 分开。新建供 Agent 使用的应用时必须选择一种模式。需要沿用基础权限时必须明确传入 `{"kind":"transparent"}`。存量应用仍可读取无该字段的配置。受限应用不能通过覆盖表单删除策略或原地降级。

```json
{
  "kind": "mysql_query_only",
  "database": "shop",
  "tables": [{"name": "orders", "columns": ["id", "status"]}],
  "allow_catalog": true,
  "limits": {"rows": 100, "response_bytes": 1048576, "timeout_ms": 5000}
}
```

PostgreSQL 将 kind 改为 `postgres_query_only`。数据库名称必须与连接配置相同。最多 128 张表，共 2048 个显式列。SQL 空表清单仅可作为草稿。

```json
{
  "kind": "redis_query_only",
  "database": 0,
  "key_prefixes": ["orders:"],
  "commands": ["GET", "MGET", "TTL"],
  "limits": {"rows": 100, "response_bytes": 1048576, "timeout_ms": 5000}
}
```

```json
{
  "kind": "http_routes",
  "routes": [
    {"method": "GET", "path": "/api/orders", "query": ["id"], "body_fields": []},
    {"method": "POST", "path": "/api/search", "query": [], "body_fields": ["term"]}
  ]
}
```

```json
{
  "kind": "ssh_restricted",
  "exec": "fixed",
  "commands": ["/usr/bin/id", "/usr/bin/uname -a"],
  "allow_shell": false,
  "allow_pty": false
}
```

- 以下路径均以 `/api/v1/workspaces/{slug}` 开头。修改受限应用时提交当前 `expected_config_version`。编辑冲突应刷新后重新核对。凭据轮换后重新检测。
- `POST /applications/{id}/access-policy/catalog` 只供个人所有者使用。传入 `{"expected_config_version":1}`，以真实版本替换 1。目录只取结构，不读取业务行。
- `POST /applications/{id}/check` 检测保存的配置。交互 SSH 走现有 `/ssh-checks` 流程。策略版本、凭据和检测 ID 必须匹配才会发布。旧连接还没退出时先等待清退，再检测。
- `GET /operation-audits?decision=deny&protocol=mysql&limit=50` 列出当前来源空间内的拒绝。可用 `id`、`application_id`、`session_id`、`runtime_session_id`、`user_id`、`device_id`、`operation`、`reason`、`outcome`、`policy_revision`、`since`（Unix 秒）及 `offset` 过滤。每页最多 100 条。JumpServer 协议为 ssh，按应用区分。
- MCP 应用发现与原生连接参数展示可用能力摘要。Agent 无权修改控制面。检查同一目标的其他应用和转发路径，单个应用的权限只覆盖经它建立的连接。

## 审计与故障

### 查看协议活动

在「日志 → 原生连接会话」打开新连接，或从「操作审计」展开记录后选择「查看连接」。在「活动时间线」点击「查看完整内容」。多帧录制可以播放、暂停和拖动进度，大记录按段读取，跨段报文可能显示为原始字节。支持文件写入选择器的浏览器可流式导出完整数据流，其他浏览器可下载可见片段。无法解码的内容按十六进制显示。

| 应用 | 录制与回放 |
| --- | --- |
| MySQL / PostgreSQL | 受限查询保留 SQL、预处理模板和返回给客户端的协议报文，解析为列名、结果行及执行状态。预处理不展开绑定值。认证报文和上游内部目录查询不录制 |
| Redis | 记录命令摘要、已读取的业务响应及本地成功命令回复。保留 RESP 原始字节，可显示数组、空值和错误 |
| HTTP | 记录原始请求正文和凭据回显检查通过的响应正文，包括错误状态下的正文。保留方法、路径、参数名和状态码。排除请求头和注入凭据 |
| SSH / JumpServer | 记录命令、标准输出、标准错误、已知退出状态。输出经现有凭据过滤。交互式 Shell 的下行录像使用独立开关，不采集原始击键 |

透明数据库和 Redis 连接在认证后以整条连接为单位录制下行数据，点击「查看完整服务端响应流」读取。流水线、推送和异步消息可能无法唯一对应某个请求。强制模式按操作 ID 关联。拒绝时可以查看已经录制的请求和拒绝原因，未发送的请求没有上游响应。路由提前拒绝、授权限制、凭据回显拦截、超限或中断时只可能保留网关实际读入且通过相关检查的部分。操作结果以操作审计为准。

在「录制策略」按来源空间配置。新作用域默认开启摘要，完整正文需另行勾选，SSH 终端录像也需单独开启。摘要可能包括 SQL 和命令文本。摘要长度只影响时间线预览。正文单独分块加密，按需读取，沿用最低查看角色与保留期。正文可能包含个人数据、业务秘密或用户自行提交的令牌。下载的文件为明文，请限制访问并关注录制目录可用空间。关闭协议活动录制后仍写入操作审计。历史摘要无法补录原文。参见 [ADR-0041](adr/0041-recording-limits.md)。

### 操作审计

记录按来源空间的最低角色和保留期管理。关闭可选活动录制仍会写入。日志含操作 ID、连接内序号、应用、操作者、设备、运行会话、策略版本、操作类别、原因和结果。操作记录不存 SQL、命令原文、键、请求值、凭据、结果行和上游错误正文。另行开启的终端录像及上游自有日志需要分别管理。策略快照本身包含授权对象，不能填写秘密。

| 状态 | 含义 |
| --- | --- |
| deny / not_sent | 网关未发送被拒绝的业务请求。登录、目录校验等固定维护操作另计 |
| allow / success | 已得到成功结果。另查交付中断标志 |
| allow / upstream_denied | 通过网关检查，上游拒绝 |
| allow / result_limit | 响应超限，未交付数据 |
| allow / dispatched 或 interrupted | 已派发或处理被中断，不能据此推断业务成功 |
| allow / unknown | 有前置决定但没有持久化终态。对可能产生副作用的操作，核对上游后再决定是否重试 |

网关在发送业务请求前写入授权决定。写入失败不发送。数据库和受限 HTTP 交付前还要保存结果并复核授权。SSH 是流式通道，撤权会停止后续交互，无法撤回已执行的命令和已发出的数据。连接认证失败、协议损坏或写库失败可能只留下连接级错误。默认按设备、应用和全局限制操作速率。应监控磁盘空间、锁等待和未知结果。

### 拒绝原因

在「日志 → 操作审计」的列表或「原生连接会话 → 活动时间线」的请求下方直接查看拒绝说明。两处按同一操作 ID 读取决定，保留原因码和「未发送到上游」状态。模板关联信息仅说明当时使用的配置，拒绝来源以请求旁的说明为准。

| 界面来源 | 如何判断 |
| --- | --- |
| 应用权限 | 协议检查未通过，或独立规则禁止该操作。例如字段 `public.orders.private_note` 未获授权、只读应用禁止写入 |
| 权限模板 | 显示当时命中的操作组及可取得的模板名称和版本。例如「订单只读」v1 禁止“查看库表结构” |
| 应用附加限制 | 绑定模板时为此应用单独收紧的规则。两处都明确禁止同一操作组时显示「权限模板与应用附加限制」 |
| 人工审批、AI 风险复核 | 区分人工拒绝、超时、取消、队列已满和 AI 拦截 |
| 网关检查 | 协议错误、连接资格撤销、限流等原因 |

审计和活动接口可返回 `denial_detail`。新的 MySQL、PostgreSQL 资源拒绝可记录第一个未授权的数据库、模式、表、字段或目录权限。标识符单独加密保存，未授权对象名只代表请求中的名称，不能用来确认数据库里是否存在该对象。关闭活动录制仍可保留这一说明。受敏感信息保护的请求不提取名称。

旧记录只用原策略版本和可用的完整活动摘要核对，保持历史数据不变。审计列表每页最多额外读取 8 MiB 的旧活动文件。原记录缺失、已截断、脱敏、解密失败或超过预算时，只显示可确认的原因。参见 [ADR-0040](adr/0040-denial-details.md)。

## 升级与验证

迁移 0058 不会将旧摘要设置自动升级为正文授权。保留已有的显式终端设置，未保存策略的作用域使用新默认值。既有文件按原查看权限和到期日保留。录制开关对新连接生效。如需立即停止采集，请同时关闭已有连接。

每个个人作用域或共享空间默认共用 1024 MiB，范围为 1 至 1048576 MiB。以加密文件字节数计算用量。降低配额不会主动删除旧文件。超限时尽力模式停止写入受影响的流并计入丢弃，严格模式报告录制失败。最小操作审计仍独立写 SQLite。为其他作用域、数据库和系统预留磁盘空间。

1. 停止旧网关，备份 SQLite、一致的密钥材料、旧程序和前端。迁移 0055 给既有应用写入当前版本的基础权限快照，不会自动将旧应用改为只读。用新程序执行 `--migrate` 或正常启动。文件库只支持一个活动网关，保留数据库旁的 `.veilway-gateway.lock`。
2. 升级管理页面、Agent 和直调创建 API 的脚本。逐应用检查并切换。存在宽权限旧应用时，先停用并核实共享来源，防止另一条授权仍能访问相同目标。
3. 故障时先停用应用。恢复历史规则应按新版本重新检测。切勿用旧版网关服务已启用强制策略的库。离线恢复备份时先确认不会重新开放旧授权。早期分支迁移演练中，旧程序拒绝打开已应用操作策略迁移的测试库。

## 可重复验收

使用非 root 操作系统账号、Rust、包含 node:sqlite 的 Node、OpenSSL、OpenSSH、MySQL 8.4 发行包、PostgreSQL 服务端工具和带 TLS 的 Redis。确认它们的本地依赖可用。所有测试使用临时目录、回环地址和合成数据。不要提供生产连接信息。

```sh
npm ci --prefix tools/agent-dpop-client
npm ci --prefix tools/agent-dpop-client/test/fixtures/mysql-drivers
export VEILWAY_MYSQL_BASEDIR=/opt/mysql-8.4
export VEILWAY_POSTGRES_BASEDIR=/opt/postgresql/18
export VEILWAY_REDIS_BASEDIR=/opt/redis/bin
make operation-policy-check
```

受控 Shell 的 OpenSSH 浏览器验收可单独运行，在下列命令中按实际情况设置 Chrome 渠道和发行包路径。测试创建独立网关并自动清理，保留的截图和回放使用合成数据。

```sh
VEILWAY_TEST_SSH_GUARD=1 VEILWAY_TEST_SSH_WEB=1 VEILWAY_TEST_BROWSER_CHANNEL=chrome \
  VEILWAY_WEB_DIST="$PWD/web/dist" VEILWAY_TEST_SCREENSHOTS="$PWD/target/controlled-proof" \
  node tools/agent-dpop-client/test/mysql-tunnel-fixture-live.mjs
```

数据库的可选浏览器检查需要先构建控制台，指定 `VEILWAY_WEB_DIST`、`VEILWAY_TEST_MYSQL_WEB=1` 和 Playwright 可用的 Chromium 或 `VEILWAY_TEST_BROWSER_CHANNEL=chrome`。如设置 `VEILWAY_TEST_SCREENSHOTS`，只将合成测试页面保存到该目录。

| 隔离环境 | 实际验证 |
| --- | --- |
| MySQL 8.4.13，mysql CLI，mysql2 3.24.6 | 同一 TCP root 可写和授权。文本及预编译越权未进入 general log。共享撤权、目录漂移、审计两阶段故障、连接详情及目录选择 |
| PostgreSQL 18.7，psql，pg 8.16.3 | 同一超级用户可写。文本、参数、复用、越权零上游语句、缩权、超限及漂移 |
| Redis 8.0.5 | 同一无限制账号可写。RESP2/3、跨键拒绝、流水线、数据库和结果上限，对照上游计数 |
| 本地 HTTPS 服务 | 同一令牌可删除。方法、路径、查询参数、重复 JSON 字段、重定向和响应上限，对照实际收到的请求 |
| OpenSSH 客户端和本地模拟 SSH 目标 | 固定命令原样匹配、标准输入隔离、受控终端拒绝、模型不可用时的浏览器审批、回放与 .cast 导出 |
| 模拟 JumpServer SSH 端点 | direct / inventory、交互 MFA、命令和通道拒绝、受控终端逐行审批、限时复用、录像、资产授权回收。未连接生产堡垒机 |

持续并发回归见 [SQLite 并发写入与撤权压测](97-sqlite-soak.md)。部署环境的容量、第三方安全评审和指定生产 JumpServer 版本的兼容性需单独验证。架构取舍见 [ADR-0036](adr/0036-operation-enforcement.md)。
