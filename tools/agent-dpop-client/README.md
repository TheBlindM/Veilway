# Veilway Agent

Veilway keeps upstream SSH keys, passwords and API credentials in the gateway.
This package is a Node.js 22+ MCP stdio adapter with browser device pairing.
The console exports a stable, gateway-hosted launcher that downloads the
`@veilway/agent` package directly from the configured gateway and verifies the
SHA-256 digest published in that gateway's release metadata—no public npm
registry dependency is required.

Use the console's exported configuration with the gateway origin in
`VEILWAY_URL` and your public account ID in `VEILWAY_USER_ID`.
Enterprise OIDC administrator deployments export a workspace configuration instead.
Connections to a gateway on another machine require HTTPS with certificate
verification, including on a LAN. Loopback HTTP is allowed for local development.
For a private CA, trust its root certificate in the browser and set
`NODE_EXTRA_CA_CERTS` to the root PEM file in the Agent or MCP launch environment.
No installation code, client key, JWT or private key is included in the MCP configuration.

```json
{
  "mcpServers": {
    "veilway": {
      "command": "npx",
      "args": ["--yes", "--package", "<gateway launcher URL>", "veilway-launcher", "connect"],
      "env": {
        "VEILWAY_URL": "https://gateway.example.com",
        "VEILWAY_USER_ID": "<account UUID from the console>"
      }
    }
  }
}
```

Select your operating system on the console's MCP page. The Windows JSON runs
`cmd /c npx`. Copying this public configuration to another computer registers a
different installation with its own P-256 key.
A private identity file is never a shareable MCP configuration.

## Updates

Replace an older MCP configuration that points directly to a digest-specific
Agent package with the launcher configuration once. The launcher reuses the
existing device identity and runs the locally selected Agent package.

The Agent checks for updates on MCP startup and every five minutes. Update
notices appear in MCP logs on clients that display them. `veilway_status`
reports the available release and its digest. Run the launcher from a terminal
with the same gateway URL and state directory as the MCP configuration:

```sh
VEILWAY_URL=https://gateway.example.com npx --yes --package '<launcher URL>' veilway-launcher update '<release digest>'
```

Use the launcher URL from the console. On PowerShell, set `$env:VEILWAY_URL`
before running `npx`. Restart the MCP connection to use the selected release.
Current calls and SSH tunnels can continue until you restart. If the new
release fails to initialize, run the same launcher command with `rollback`
in place of `update '<release digest>'` and restart the MCP connection again.
Rollback selects the most recent release that initialized MCP successfully.
If the gateway no longer serves the launcher URL in an older configuration,
copy the current configuration from the console.

## Commands

- `veilway connect` (also the default): MCP stdio. Initialization does not wait
  for login. First startup opens the pairing browser automatically;
  `veilway_status` shows the current state. An explicit `veilway_login` reopens a
  pending request or starts a fresh pairing after device revocation or expiry.
- `veilway login`: open the system browser with the pairing code already filled in,
  then wait for approval. Sign in to the console if necessary; sign-in returns
  to the same request. After revocation or expiry, the command requests a new device.
- `veilway login --force`: replace the local identity even if it is still active,
  a pairing request is pending, or the identity file is unreadable.
  This does not revoke the previous device; manage it in the console.
- `veilway status`: show local registration metadata, not an online-status claim.
- `veilway devices`: show the locally registered installation for this profile.
  Manage all registered computers in the console's Devices page.
- `veilway logout`: clear the local identity. The gateway device remains registered
  until explicitly revoked in the console.
- `veilway tty <attach|exec|revoke> --tty-config <path>`: coordinate a local
  persistent elevated SSH PTY session bound to an open SSH tunnel (`parameters.tty_config_path`).
  `exec` probes the session's `sudo` ticket, opens a visible local terminal window
  once for human password entry when needed, and reuses that same remote PTY across
  subsequent `sudo` commands; closing the window, pressing `Ctrl+D` while idle, or
  running `revoke` immediately runs `sudo -k` and terminates the elevated PTY.
  Set `VEILWAY_OPEN_TERMINAL=0` in headless environments to use the returned manual
  `tty attach` command instead.
- `veilway onboard scan` and `veilway onboard stage (--all | --input <file> | --json <json> | --stdin) [--no-wait] [--no-unlock]`:
  blind-scan local SSH clients (OpenSSH, Termius, T-Shell, Tabby, FinalShell, WindTerm)
  returning only redacted topology, short-lived handles and salted credential
  deduplication tags to stdout, then stage selected handles and encrypted
  secrets over DPoP to the gateway for browser confirmation into Personal Scope.

`VEILWAY_CLIENT_TYPE` is optional display metadata that overrides automatic host
Agent detection (bundle ID, host environment, parent runtime, and MCP `clientInfo`;
defaults to `mcp` or `veilway-cli`). Authorization uses the account and device
identity.
`VEILWAY_STATE_DIR` is an optional absolute directory for isolated test profiles.
Default storage uses the platform state/config directory and isolates each
gateway and account. Unix files/directories use 0600/0700; Windows uses current-user ACLs.
These protect against other users, not malicious processes running as this user.
Set `VEILWAY_OPEN_BROWSER=0` in headless environments to use the returned URL
instead. Browser launch failures do not cancel registration or block MCP
initialization. Concurrent windows automatically open only one tab per request.
Only the public pairing code is carried in the URL fragment, never the private
pairing credential, JWT or device key. Opening the page never approves access.

Private key material is stored locally and never uploaded. The short-lived private
pairing credential is removed when registration is complete.

## Authentication and concurrency

The gateway requires the matching signed-in account to approve the pairing code.
Devices use the account's personal applications and the applications shared to
its active spaces, including applications added later. Every active shared-space member may use
those applications, including database writes and SSH execution. Editors also
create, bind and edit applications; owners manage members and the space.
There is no per-device application selection or per-operation grant.
Public workspace/installation IDs cannot authorize requests. An Installation
gets access only after approval and sender-bound consumption.

Local state is written atomically. A crash-released loopback listener serializes
registration/state updates. Processes reuse the same identity; polling scheduling
is shared, but JWTs, nonce caches and MCP sessions are per process. Each process
has a distinct server-side runtime session; token renewal keeps that runtime ID.
No daemon is required.

Short-lived RS256 JWTs are obtained using the Installation's P-256 possession
proof. Each gateway request carries a new ES256 DPoP proof. TLS verification,
nonce processing, URI/method/token binding and rejection of credential redirects
remain enabled. Business calls are not automatically retried after uncertainty.

Installation revocation rejects already issued JWTs and future token requests.
Lost keys require new browser approval. Device names and hostnames are not
proof of an uncloneable physical machine.

The old `VEILWAY_CONNECTION_CONFIG`/installation-code registration is removed.

Changing workspace membership or sharing takes effect for every new invocation.
Removing a member withdraws access granted through that space. The same device
can still use personal applications and applications available through other spaces.
Existing test installations from workspace-based pairing need the new configuration
and one new browser pairing after upgrade.

## Verification

Run `make shared-space-live-check` from the repository root for a disposable
five-account gateway test. It covers joining, real MCP tunnel access to an HTTPS
upstream, revocation, overlapping sharing sources and approval. The fixture uses
its own SQLite database and local upstream.
It removes its gateway, devices and data when it exits.

### 原生应用连接

在个人作用域新建应用、绑定凭据并执行连接检查。已配对设备运行
`veilway tunnel <application-id>` 打开回环端口。使用共享来源时添加
`--share <share-id>`，也可通过 `veilway_tunnel_open` 的 `share_id` 参数指定。
MCP 返回的 `handle` 可交给同一进程的 `veilway_tunnel_close`。

每个监听器有独立的临时客户端凭据。SSH 继续使用 `parameters.ssh_config_path`，
其他协议使用 `parameters.client_config_path`（HTTP 隧道还在同一 `0600` 私有目录额外生成 `parameters.aws_credentials_path` 供标准 S3/云 SDK 直接挂载）。CLI 启动时也会打印配置路径。
关闭隧道会断开活跃连接并清理配置。使用保护该文件的本机账号运行客户端，
并把本机明文回环链路限制在可信环境中。升级后需同时使用支持本机鉴权的网关和 Agent。

连接失败时，终端的 stderr 会显示网关可提供的原因及请求或连接编号。使用 MCP 时，可调用
`veilway_tunnel_list` 查看当前进程中每个隧道最近一次失败的 `last_failure`，用其中的
`connection_id` 在有权限的控制台查看连接记录。意外断网时客户端只能报告传输中断。
HTTP 客户端可从网关错误响应读取 `error.request_id` 和 `error.details.connection_id`。

| 协议与实测版本 | 本地客户端参数 |
| --- | --- |
| Redis 7.0.15，redis-cli RESP2 / RESP3 | `REDISCLI_AUTH="$(cat '<client_config_path>')" redis-cli -3 -h 127.0.0.1 -p <port>`。RESP2 用 `-2`。 |
| PostgreSQL 17.4，psql / Node.js pg 8.16.3 | `PGPASSFILE='<client_config_path>' psql "host=127.0.0.1 port=<port> user=veilway dbname=local sslmode=disable gssencmode=disable"`。 |
| HTTP/1.1，curl / HTTP & S3 SDK | `curl --config '<client_config_path>' 'http://127.0.0.1:<port>/<path>'`；或对原生 S3/云 SDK 传入 `AWS_SHARED_CREDENTIALS_FILE='<aws_credentials_path>' aws --endpoint-url 'http://127.0.0.1:<port>' ...`（亦支持 `Veilway-Tunnel-Token` 头）。保持自动跟随重定向关闭。 |
| SSH，OpenSSH 客户端 | 用 `ssh -F <ssh_config_path> -T -p <port> veilway@127.0.0.1 <command>`。MCP 返回 `parameters.ssh_config_path`，CLI 在启动时打印该路径。 |

HTTP 请求默认上限 8 MiB，响应默认 32 MiB（流式路径最高可配置 1 GiB，网关内存缓冲签名路径单请求上限 64 MiB）。响应只支持 identity 编码。
网关拒绝已注入凭据的可识别回显。下载中断时客户端应把文件视为不完整。
SSH 本机需要 OpenSSH 的 `ssh` 和 `ssh-keygen`。适配器为每个监听器生成临时客户端密钥，
通过独立的 OpenSSH 配置固定网关主机公钥。网关使用已保存的凭据登录配置好的目标，并校验目标及跳板的主机指纹。
每条 SSH 连接可承载多个会话通道，通过原生客户端执行命令、打开交互 shell，或在应用显式启用 `allow_sftp` 时使用 SFTP（未知子系统默认拒绝）。使用以下方式打开终端，或在末尾附加命令以通过 PTY 执行单条命令。

```sh
ssh -F <ssh_config_path> -t -p <port> veilway@127.0.0.1
```

普通账户可以在本机终端按目标机的 sudo 策略输入密码。连接保留终端尺寸变更、数据、EOF、信号和退出结果。
当 Agent 需要连续执行多步需要密码的 `sudo` 操作时，保持当前隧道开启，先通过普通非交互 `ssh` 将多行配置或脚本写入远端私有目录（如 `~/.veilway-staging/`，目录 `0700`、脚本 `0600`），再调用随隧道返回的本地持久 TTY 入口：

```sh
node '<tty_cli_entry>' tty exec --tty-config '<tty_config_path>' -- 'sudo /bin/bash ~/.veilway-staging/<task>.sh'
```

首次需要密码时会自动拉起本机可见终端窗口（或通过 `tty attach --tty-config '<tty_config_path>'` 手动接入）供用户输入一次 `sudo` 密码；密码直接经本地终端无回显发往远端 PTY，不经过模型上下文或日志。同一持久 PTY 会话内的后续 `sudo` 步骤会自动复用远端 `sudo` 票据，并在可见终端中实时显示输出（运行中按 `Ctrl+C` 可中断当前命令；空闲时按 `Ctrl+D`、关闭终端窗口、执行 `tty revoke` 或关闭隧道均会立即执行 `sudo -k` 并结束提权会话）。
交互 shell 和 SFTP 使用连接的空闲期限、会话期限和流量背压。应用可启用命令输出字节透传供使用 exec 传输二进制协议的客户端使用。
应用开启本地端口转发后，可使用 OpenSSH 的 `-L`、`-D`、`-W`，实际连接由目标 sshd 建立。
撤权、超时、取消和超出每流输出上限时，网关结束连接并尽力向运行中的上游命令发送 TERM。

### 个人 MySQL 原生连接

在个人作用域创建 MySQL 原生连接应用，绑定含上游用户名的密码凭据，启用应用并执行连接检查。私有证书需要在应用配置提供 CA PEM。应用标识可从应用详情 URL 或 API 响应取得。

在已配对设备运行 `veilway tunnel <application-id>`，使用其打印的客户端配置路径。

```sh
mysql --defaults-file='<client_config_path>' --protocol=TCP --ssl-mode=DISABLED
```

所有者可在控制台将 MySQL 应用共享到多个空间。成员的已有设备会在 `applications_list` 中发现同一应用及其 `connection_sources`。共享空间应用卡会展示带来源的命令 `veilway tunnel <application-id> --share <share-id>`。个人来源直接使用应用 ID。连接记录同时保存实际执行用户、设备、资源所有者和所选来源。

网关通过 MySQL 的 `caching_sha2_password` 挑战验证本机客户端。业务数据在本机段仍走回环，跨机器经 WSS 到网关。网关使用独立的上游 TLS 和数据库凭据。用完按 Ctrl+C 关闭。


| 客户端 | 本地连接参数 |
| --- | --- |
| mysql 8.4.11 | 使用上面的命令 |
| Node.js mysql2 3.24.6 | `{ host: "127.0.0.1", port, user: "veilway", password, compress: false }` |
| Python MySQL Connector/Python 9.7.0 | `mysql.connector.connect(host="127.0.0.1", port=port, user="veilway", password=password, ssl_disabled=True, use_pure=True, compress=False)` |
| SQLAlchemy 2.0.49 + PyMySQL 1.1.2 | `create_engine(URL.create("mysql+pymysql", username="veilway", password=password, host="127.0.0.1", port=port), connect_args={"ssl_disabled": True})` |

SDK 的 `password` 从上述客户端配置的 `password` 字段读取。避免将凭据传给模型或放在命令行参数中。

如需显式选择数据库，将数据库名填入驱动的 `database` 参数。mysql2 使用 `execute()`，Connector/Python 使用 `cursor(prepared=True)` 来发送服务端预编译语句。mysql2 的多语句结果需要应用显式设置 `multipleStatements: true`。

隧道两端均关闭 MySQL 协议压缩。连接池可以复用已认证的会话。需要重新认证时应丢弃旧物理连接，通过本地端口新建连接。驱动的 `changeUser` / `COM_CHANGE_USER` 不受支持。

每次连接记录应用、设备、开始和结束时间、字节流量、结果与断开原因；协议操作时间线是否按主密钥加密录制由所在作用域的会话录制策略控制（见 [ADR-0026](../../docs/adr/0026-connection-session-audit-and-recording.md)）。

#### 复跑 MySQL 驱动与握手验证

使用 Node.js 22.19+ 或 24.5+，安装 Node 依赖和 Python 驱动，并指定解包后的 MySQL 8.4 目录。测试会启动隔离的 MySQL 和真实网关，并在结束后清理。版本下限由测试使用的 [Node.js TLS API](https://nodejs.org/api/tls.html#tlssetdefaultcacertificatescerts) 决定。

```sh
cargo build --locked -p veilway-server
npm ci --prefix tools/agent-dpop-client
npm ci --prefix tools/agent-dpop-client/test/fixtures/mysql-drivers
python3 -m venv .scratch/mysql-drivers-venv
.scratch/mysql-drivers-venv/bin/python -m pip install -r tools/agent-dpop-client/test/fixtures/mysql-drivers/requirements.txt
VEILWAY_MYSQL_BASEDIR=/path/to/mysql-8.4 \
  VEILWAY_TEST_MYSQL_MATRIX=1 \
  VEILWAY_TEST_MYSQL_SHARED=1 \
  VEILWAY_TEST_PYTHON="$PWD/.scratch/mysql-drivers-venv/bin/python" \
  node tools/agent-dpop-client/test/mysql-tunnel-fixture-live.mjs
```
