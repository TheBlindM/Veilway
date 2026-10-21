# SSH / Redis / MySQL 连接路由

实施检查点：2026-09-30。应用插件仍按需安装；Core 的共享传输与受控协议 broker 不暴露为 Agent 工具。

## 1. 信任边界

```text
Agent: 固定 action + 业务参数
  → session / capability / JSON Schema
  → 独立应用插件（仅持有 broker alias）
  → Core broker 选择 workspace 已绑定连接并解析凭据
  → 可选 HTTP CONNECT / HTTPS CONNECT / SOCKS5 / SOCKS5 over TLS → 0–4 个 SSH jump → 上游
```

SSH 部署当前是已有 Core 固定 action `deploy.image.pull`，不是 shell 工具；Redis 的
`project.cache.get` 来自 `plugins/redis` 独立 artifact。Core 仅提供固定 `redis.get` wire
operation，不依赖 Redis 应用插件或第三方 Redis SDK。新增应用不应向 Core 注册任意命令执行器。
MySQL 的 `orders.recent.list` 同样来自独立的 `plugins/mysql` artifact；Core 的 `mysql.read`
使用 SQLx 执行管理员批准的声明式只读计划，不接收插件或 Agent 提交的 SQL。

连接路由由管理员配置，不接受 Agent 或插件提供 host、port、proxy、jump、数据库、凭据引用
或 namespace。安装/启用不等于授权：仍须 workspace binding、pack 和 capability grant。

## 2. SSH

创建 `POST /api/v1/workspaces/{slug}/ssh-targets` 时必须提供 `host_key_sha256`。目标及每个
跳板均在密码/公钥认证前验证 SHA256 公钥指纹；没有 TOFU 或接受任意主机密钥的回退。
现有目标的默认空指纹会阻断连接，管理员可在部署页面 Edit connection，或使用：

```http
PUT /api/v1/workspaces/ops/ssh-targets/prod-gpu-1/connection
Authorization: Bearer <admin-token>
Content-Type: application/json
```

```json
{
  "host_key_sha256": "SHA256:<目标公钥的43字符摘要>",
  "authentication": "private_key",
  "credential_ref": "ssh-target-key",
  "connection_route": {
    "proxy": {
      "url": "socks5s://proxy.internal:1080",
      "tls_ca_ref": "proxy-ca",
      "credential_ref": "proxy-prod"
    },
    "jump_hosts": [{
      "endpoint": {"host": "bastion.internal", "port": 22},
      "user": "deploy",
      "credential_ref": "ssh-bastion",
      "authentication": "private_key",
      "host_key_sha256": "SHA256:<跳板公钥的43字符摘要>"
    }]
  }
}
```

示例指纹是占位符，必须替换；不要把未经可信渠道核验的网络探测结果直接当作可信指纹。
更新替换整条连接路由，省略 `connection_route` 表示恢复直连。只有对应 workspace/name 被修改。
目标的 `authentication` / `credential_ref` 在更新请求中均可省略，省略时保留原值，不会把旧客户端
的指纹更新变成密码认证降级；两字段可在同一数据库更新中切换。创建时省略认证方式、旧目标
迁移及旧跳板 JSON 均默认 `password`，未知认证值会被拒绝。

- `proxy.url`：一个代理 URL，scheme 决定协议和是否加密：`http://`（HTTP CONNECT 明文）、`https://`（HTTP CONNECT over TLS）、`socks5://` / `socks5h://`（SOCKS5 明文，域名由代理解析）、`socks5s://` 或 `socks5+tls://`（SOCKS over TLS）。无代理用 `null`。
- URL 只接受 `scheme://host:port`，不能带 path、query、userinfo；IPv6 用方括号（`socks5s://[::1]:1080`）；省略端口时按 scheme 取 80/443/1080。
- `proxy.tls_ca_ref`：可选私有 CA 引用，只作用于 `https://` / `socks5s://` 代理跳；未设置时使用系统信任根。证书校验始终开启，不提供跳过校验的开关。
- `proxy.credential_ref` 可省略；若设置，对应 secret 为 `username:password`。拒绝认证降级。
- `jump_hosts` 按顺序执行；最多 4 个，不允许重复 host:port。每跳有独立的 `authentication` 与 `credential_ref`。
- 使用 `http://` / `socks5://` 时 gateway→proxy 是明文，必须使用可信私网；`https://` / `socks5s://` 由 TLS 保护，但代理之后到目标的网络段不会因此自动加密。
- 整条建连链路最多 30 秒，部署最多 120 秒；执行中的命令取消后先发送 TERM，保留路由最多 3 秒等待目标退出，然后释放 SSH session。清理是 best-effort，不保证网络中断时远端退出，详见 [取消验收](13-invocation-cancellation-verification.md)。
- registry password 经 SSH channel stdin 发送，绝不放进 shell command；Docker 配置使用每次调用独立的临时目录，退出清理。
- registry authority 支持 hostname/IPv4 及可选端口（1–65535），例如 `registry.internal:5000`；不接受 scheme、userinfo 或 path。当前镜像引用字符集不支持 IPv6 registry authority。
- prepare/login/pull 非成功退出会返回 MCP tool error，并记录 error 审计；公开消息只说明失败阶段，不透传 registry stderr。正常返回的 `status: pulled` 仅用于真实成功退出。
- `authentication:password` 对应密码；`authentication:private_key` 对应未加密的 OpenSSH/PEM 私钥文本，或下述加密 OpenSSH 私钥包；整个 secret 最大 64 KiB。私钥保存在凭据后端，不进入连接 JSON、表单或 Agent 参数。
- 认证方式无自动回退：错钥、解析失败、未配口令的加密私钥、超限材料直接失败；密码模式误引用 OpenSSH/PEM 私钥或 JSON 密钥包也会在发送认证前拒绝，包括 Unicode 转义的合法密钥包。
- 目标与跳板可独立选择 `password`、`private_key` 或 `certificate`。逐跳验证主机身份后再签名，不转发 SSH agent；agent forwarding 及加密 PKCS#8/传统 PEM 口令格式尚未实现。
- 环境凭据 provider 默认不缓存，可通过 `VEILWAY_SECRET_CACHE_TTL_SECONDS=0..300` 设置有界缓存，到期重新读取进程环境。修改宿主 shell 不会改变运行中服务的环境；可切换到已注入的另一凭据引用，或重启带新环境的服务。Vault provider 每次重新读取材料；动态凭据签发、续租、撤销与证书自动续签仍未实现。

### 加密 OpenSSH 私钥

认证仍选择 `private_key`，不增加新的 Agent 参数或认证降级模式。将下面的 JSON **作为单个
secret 的字符串内容**存入已有凭据后端，并让目标/跳板的 `credential_ref` 指向它：

```json
{
  "private_key_pem": "-----BEGIN OPENSSH PRIVATE KEY-----\n<加密私钥正文>\n-----END OPENSSH PRIVATE KEY-----\n",
  "passphrase": "<该私钥的口令>"
}
```

这不是管理 API 的 body，也不是 workspace binding 的字段；不要把示例中的占位内容当成
有效密钥。密钥和口令通过同一引用原子选取，避免分别轮换时短暂错配；两者共处一个 secret，
不构成额外的认证因素，凭据后端的访问控制和加密存储仍是必要边界。

- 仅接受上述两个字段，拒绝缺失、重复或未知字段；口令为 1–1024 字节。
- 加密包要求 OpenSSH 格式及 bcrypt KDF，轮数 1–64、salt 不超过 64 字节；超限在解密前拒绝。
- 解密在独立阻塞任务中执行，不占用异步网络执行线程；整个连接仍受 30 秒 deadline 约束。bcrypt 开始后不能中途取消，因此参数先验限制仍然必要。
- 不加密的私钥继续使用原始文本格式；不接受把未加密私钥装入带口令的 JSON 后静默忽略口令。
- SSH 执行输出会清理完整凭据、密钥和口令组件的精确回显。该措施是纵深防御，不是任意秘密内容扫描器；业务输出不应存放或返回 secrets。

### OpenSSH 用户证书

管理员在目标或指定跳板选择 `authentication: certificate`，`credential_ref` 指向一个严格
JSON secret；不要将证书或私钥放入管理 API、连接路由或 Agent 的调用参数：

```json
{
  "private_key_pem": "-----BEGIN OPENSSH PRIVATE KEY-----\n<私钥正文>\n-----END OPENSSH PRIVATE KEY-----\n",
  "certificate_openssh": "ssh-ed25519-cert-v01@openssh.com <用户证书正文>",
  "ca_key_sha256": "SHA256:<可信签发CA公钥的43字符摘要>"
}
```

若私钥是加密 OpenSSH 格式，同一包必须加上 `passphrase`；其 KDF、口令与大小限制沿用
上一节。未加密私钥不允许附带一个被静默忽略的口令。拒绝重复、未知或缺失字段。

- `ca_key_sha256` 是管理员通过可信渠道预先确认并写入凭据后端的**用户证书签发 CA**，不能从待验证证书中自动学习；它不替代连接配置中的**SSH 服务器主机密钥** `host_key_sha256`。
- Core 核验签名、CA 指纹、有效期、证书类型为 User、证书公钥与私钥匹配。principals 非空时必须包含配置的 SSH 用户；空列表遵循 OpenSSH 的 all-principals 语义，但不能改变管理员配置的用户名。
- 证书和全部 critical options 原样参与 SSH 认证；上游 SSH 服务还必须独立授权 CA、执行 critical options 和撤销策略。Core 的本地验证不绕过服务端限制，也不负责证书签发、续签或维护撤销列表。
- 证书错误或服务端拒绝不会回退到普通公钥/密码；密码、普通私钥模式也不接受证书包。目标与每个跳板可使用不同 CA 和密钥。
- 迁移 0011 扩展认证模式，保留既有目标的凭据引用、路由、指纹、镜像范围、workspace 外键及唯一约束；旧配置不自动切换到证书。
- Agent 仍只看到业务动作和业务参数；部署页面和跳板编辑器仅管理认证方式与凭据引用，不上传证书材料。当前真实 SSH 证书认证回归使用 Ed25519；这不代表所有密钥算法均已实测。

## 3. Redis 按需插件

构建：`cargo build -p veilway-plugin-redis --release`。生产安装仍走现有签名包、digest/SBOM
验证和 catalog 准入；不能以提交 manifest 代替包验证。详情见 `plugins/redis/README.md`。

签名 manifest 声明 credential alias `cache` 和 broker operation `redis.get`。管理员绑定：

```http
POST /api/v1/workspaces/ops/plugin-bindings/com.veilway.redis
Authorization: Bearer <admin-token>
Content-Type: application/json
```

```json
{
  "packs": ["cache-reader"],
  "credential_refs": {"cache": "redis-project"},
  "connections": {
    "cache": {
      "protocol": "redis",
      "endpoint": {"host": "cache.example.com", "port": 6379},
      "key_prefix": "project-a:",
      "database": 0,
      "tls": true,
      "route": {"proxy": null, "jump_hosts": []}
    }
  }
}
```

Redis 的 `route` 与 SSH 的 `connection_route` 使用相同结构，可以组合代理和多级跳板。
连接配置持久化在 workspace binding 中；恢复、升级、回滚会重新验证。该配置不会序列化进
Plugin RPC context，也不进入 MCP tools/list。管理 UI 的通用 binding 表单支持 connections JSON。

凭据后端保存 `redis-project` → `ACL用户名:密码`；本地环境变量名为
`VEILWAY_SECRET__REDIS_PROJECT`。建议 Redis 账号本身也仅允许目标 namespace 的读取权限。
Veilway 不代替 Redis 上游 ACL，也不自动配置 Redis 账号。

Agent 仅调用：

```json
{
  "jsonrpc": "2.0", "id": 1, "method": "tools/call",
  "params": {"name": "project.cache.get", "arguments": {"key": "build_status"}}
}
```

对应固定 `GET project-a:build_status`。Key 后缀仅允许 1–128 个 ASCII 字母、数字、`_`、`-`，
不能包含冒号、glob、路径或命令。namespace 必须非空且以冒号结束，按 workspace 配置；
需要更细粒度授权时使用 capability 的 `key` resource constraint。

响应为 `{"found":true,"value":"..."}`，缺失是 `{"found":false,"value":null}`，与空字符串区分。
仅接收 UTF-8 string，最大 16 KiB；错误正文不透传；包含本次 Redis 认证密码的值在 Core 阻断。
应选择不存储 secrets 的业务缓存 namespace，而不是让 Agent 浏览通用密钥库。

TLS 默认启用并校验 endpoint 的证书与主机名，失败不会降级。缺省使用公共 CA 根集合；
内网 CA 和双向 TLS 可在同一个 Redis connection 对象中增加：

```json
{
  "tls": true,
  "tls_ca_ref": "redis-private-ca",
  "tls_client_identity_ref": "redis-client-identity"
}
```

- `tls_ca_ref` 对应 PEM CA bundle，**替换**该连接的公共根集合，不扩大全局信任。
- `tls_client_identity_ref` 对应 secret 字符串，其内容为 JSON：`certificate_chain_pem`（叶证书在前）和 `private_key_pem`（未加密 PKCS#8 / PKCS#1 / SEC1 PEM）。私钥不写进 binding、manifest、前端、Agent 参数或审计。
- 每份材料最多 64 KiB，证书链最多 16 张，私钥最多 16 KiB；拒绝空材料、多个私钥、键证不匹配和额外 identity 字段。
- CA/identity 引用只由管理员绑定，Core 在每次调用重新解析；无身份缓存，后端更新材料后新调用即生效。证书吊销列表/OCSP 不在本实现范围。
- `tls:false` 与 CA/identity 引用不能同时存在，避免静默忽略 TLS 配置。

仅在受控开发环境或明确可信链路中显式设置 `tls:false`；经过 SSH 跳板并不自动加密最终
跳板到 Redis 的网络段。配置私有 CA 不绕过 endpoint 名称校验，也不提供 skip-verify 选项。

本阶段无 `SET`、`DEL`、`SCAN`、`KEYS`、Lua、任意命令、原生端口代理、cluster 重定向或连接池。
Redis 实际只执行固定 AUTH、按绑定选择的可选 SELECT、GET；MOVED/错误不触发任意地址重连。

## 4. 自动化验证

```bash
cargo test -p veilway-connect --test routes
cargo test -p veilway-ssh --test executor
cargo test -p veilway-server --test deploy_image_pull
cargo test -p veilway-server --test redis_broker
cargo test -p veilway-server --test redis_tls
cargo test -p veilway-plugin-redis --test agent
cargo test -p veilway-plugin --test redis_manifest
cargo test -p veilway-plugin --test process_host
cargo test -p veilway-persistence --test ssh_authentication_migration
```

覆盖真实本地 TCP / HTTP CONNECT / SOCKS5 / SSH 握手、双跳、密码、Ed25519 私钥和用户证书认证、指纹错误拒绝认证、SSH stdin
凭据、MCP Schema 越权拒绝、Redis 命名空间隔离、绑定恢复与禁用即时撤权。默认 Redis 测试
使用可注入畸形响应的本地协议 fixture；默认 SSH 测试的 Docker 命令行为由 fixture 模拟。
另有三项显式启用的 [真实 SSH → Docker 验收](12-ssh-docker-verification.md)，已运行成功。
它们真正执行认证、push/pull 和镜像摘要检查，不把默认的 ignored 状态记为通过。

真实 Redis Agent 集成测试可复用同一套断言，并额外验证 ACL 密码轮换、旧凭据拒绝、更新
凭据恢复访问及禁用用户立即失效：

```bash
VEILWAY_TEST_REDIS_SERVER=/absolute/path/to/redis-server \
  cargo test -p veilway-plugin-redis --test agent -- --nocapture
```

测试只启动新的 loopback Redis 子进程，使用独立临时目录、ACL 和禁用持久化配置；不连接
已有 Redis、不安装系统服务，退出会终止子进程。环境变量只接受绝对可执行文件路径，
不能用于指定现有数据库地址。2026-09-30 已用 Redis 8.0.5 兼容性基线实际运行，八条
HTTP CONNECT / SOCKS5 × 密码 / 未加密 Ed25519 私钥 / 加密 OpenSSH 私钥 / 用户证书 SSH 跳板 → Redis 的 MCP 集成测试均通过。证书跳板使用加密私钥。该固定测试版本不是
最新版本声明或生产选型建议。额外的四条 Agent 测试使用 rustls 本地协议 fixture，分别验证
私有 CA + mTLS + SOCKS5 + 上述四种 SSH 跳板凭据、绑定恢复以及证书参数不能被 Agent 覆盖；不把该 fixture
称为真实 Redis TLS daemon。证书负例覆盖错误 CA/主机名、未信任证书、缺客户端身份、
键证不匹配及超限材料。真实 Docker pull 见上述独立验收；rootless 容器沙箱仍未验收。

SSH Agent 的默认 22 项回归还覆盖管理员原子切换模式/凭据引用、旧客户端更新不降级、错误私钥、
无口令加密私钥拒绝、非法 JSON 包/口令/KDF 参数、超限材料、错误主机指纹、密钥包误配密码时
不发送材料，以及输出中完整密钥包和单独组件的精确回显脱敏。Redis 加密跳板测试同样覆盖
错口令与密码模式误配，并拒绝 Agent 注入 `passphrase` / `passphrase_ref`。迁移回归从实际
0010 以前的 SQLite schema 和旧跳板 JSON 升级，验证原凭据/路由保留且默认密码模式。
另外从 0011 前的数据库升级，验证既有密码/私钥目标的全部配置和 workspace 约束保留。
证书回归包括未加密/加密私钥、目标与跳板使用不同 CA、错误主机指纹先于认证被拒绝、
签名篡改、过期/尚未生效、错误 CA/principal/type、键证不匹配、未知字段、上游拒绝
issuer/critical option，且无公钥或密码回退。

Redis 证书负例还复现并修复了 workspace 凭据错误误计为共享 runtime 熔断的问题；
三次配置失败后，修复绑定的调用及另一 workspace 均可立即成功。未授权 broker 请求、
畸形协议、进程崩溃与 runtime deadline 的防护仍由 ProcessPluginHost 回归验证。

插件调用的总 deadline 区分已授权的 Core broker 等待与插件 RPC 等待：上游连接/凭据等待
耗尽时限后，取消 broker future 并丢弃当前进程的 continuation，但不把该 workspace 的
上游故障累计为共享插件的崩溃。插件 invoke/resume 自身不响应时仍累计故障并触发熔断；
此区分不放宽签名 manifest 的 deadline，也不允许复用超时后的 RPC 流。

调用方取消正在执行的 invocation 或 health 检查时，作用域清理立即释放当前进程与管道，
下一次调用重新启动实例；不能仅解锁并复用尚有 RPC 响应或 broker continuation 的进程。
ProcessPluginHost 回归覆盖三次 broker 取消后的跨 workspace 恢复、invoke/resume/health
三个 RPC 阶段的取消，以及慢 resume 仍然触发熔断。取消只保证本地任务/连接清理，
不等于撤销已经在远端发生的写入；写操作仍须遵循各自的幂等、状态核对和补偿契约。

Redis Agent 套件另增一项取消回归（合计 13 项）：经真实独立插件、MCP 路由、HTTP CONNECT /
SOCKS5 和 SSH 跳板，到一个在 AUTH 阶段停住的 TCP fixture。每种路由连续取消三个
服务端请求处理 future，逐次确认上游读到 EOF，再验证另一 workspace 访问成功、停用
可排空在途计数并撤销工具可见性。该历史测试仅验证服务端 future 取消；后续新增
第 14 项 MCP `notifications/cancelled` 回归，覆盖两种代理、取消审计和插件恢复，见
[取消验收](13-invocation-cancellation-verification.md)。外部客户端断开 HTTP 的传播和远端回滚仍未由这些测试证明。
启用真实 Redis 模式时，恢复访问部分连接独立临时 Redis daemon，停滞部分仍为故障 fixture。

本机曾出现独立插件 initialize 的 10 秒启动超时，之后原始命令及完整测试已通过，
但根因尚未确认，详见 [启动调查记录](10-plugin-runtime-startup-diagnostics.md)；不能据重跑通过宣布问题关闭。

## 5. MySQL 固定业务读取

安装与完整 binding 示例见 [MySQL 插件说明](../plugins/mysql/README.md)。`orders` alias 的
连接由管理员固定 endpoint、database、view、columns、必填等值 filters、order_by 和 max_rows，
复用本文件的 `route`。连接/计划/凭据引用不序列化到 Plugin RPC，更不进入 Agent 的工具 schema。

只读请求使用预编译参数和 read-only transaction，拒绝 SQL 表达式、跨库限定名、缺失/额外过滤
参数或超限行数。账号仍须仅具备目标视图的 SELECT 权限；网关不是数据库授权的替代品。
默认 MySQL TLS 校验目标原始 hostname（不是代理、跳板或本地 socket 名称），支持可选私有
CA 与 mTLS 引用。注意 SQLx 的自定义 CA **追加**到公共信任根，不等同 Redis 的独占自定义根。

SQLx 的公开连接接口没有任意 stream 注入能力，因此 Core 用私有目录中的一次性 Unix socket
接合已有 routed stream；校验连接方 UID/PID，仅 Core 自身可连接，不开放 TCP 中继端口。
无可用 peer PID 的平台拒绝访问，不回退到无认证端口；Windows 适配尚未实现。每次调用的
30 秒 deadline、连接/任务释放、双向流量上限同样覆盖代理与跳板，且不取消端到端 TLS。

两项 MySQL Agent 回归已通过签名独立插件 → 管理绑定 → MCP → HTTP CONNECT/SOCKS5 → SSH →
mTLS 协议 fixture，覆盖 workspace 数据库隔离、绑定恢复、越权参数拒绝、审计与停用撤权。
另有 broker 层 TLS 错误/不降级、预编译参数与取消清理验证。默认模式仍为协议 fixture。
2026-09-30 增加并实跑 `VEILWAY_TEST_MYSQL_IMAGE` 模式，两条 Agent 链路在固定 digest 的
MySQL 8.4.11（arm64）上通过：`caching_sha2_password`、`REQUIRE X509`、仅授权视图而非底表、
密码轮换/旧凭据失败/更新恢复、单个视图撤权与另一 workspace 保持可用、账号锁定。
测试容器仅监听 loopback，随机命名并在退出时清理自身及匿名数据卷，不连接已有数据库。
另新增第三项 Agent 回归：MCP 取消等待 greeting 的调用，经两种代理/跳板的上游
收到 EOF，产生脱敏取消审计，其他 workspace 不受影响，重新绑定后可恢复。取消
只证明当前等待和路由被释放，不意味着上游查询/外部副作用已回滚，详见
[取消验收](13-invocation-cancellation-verification.md)。
完整命令及环境边界见插件说明；其他数据库版本、原生客户端与 rootless sandbox 不由此推断通过。
