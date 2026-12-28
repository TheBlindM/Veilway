# 原生连接代理运行说明

> PostgreSQL 控制面存储相关段落已过时，见 [ADR-0023](adr/0023-sqlite-storage-and-proxy-boundary.md)。当前只维护 SQLite；旧 PostgreSQL 迁移、测试和部署记录不是当前支持承诺或待办。上游 PostgreSQL 应用代理不受影响。

## 本机 Docker 启动

在 Docker 主机执行 `docker compose up --build -d`，打开 `http://127.0.0.1:8080` 完成首个账号的初始化。Compose 使用单一 `/data` 持久卷保存 SQLite 数据库、Agent 签名密钥和 SSH 网关主机密钥；凭据主密钥仅通过 `VEILWAY_MASTER_KEY` 环境变量注入，绝不落盘到 `/data`（见 [ADR-0025](adr/0025-keyring-rotation-and-vault-ssh-ca.md)）。通过 `docker compose up -d --force-recreate` 可重建容器并沿用卷。断开的客户端通过新连接恢复访问。

网关收到 `SIGTERM` 或 `SIGINT` 后停止接受新连接，结束 MCP SSE 和原生隧道。HTTP、隧道收尾和终态审计共享 5 秒停机预算。接入端会尽力收到 `gateway_shutdown`，健康的 SQLite 可写入对应结束记录。若收尾超过预算，进程会记录告警并退出，缺少结束事件的连接仍显示“结束未记录”。

创建个人应用，绑定上游凭据，执行连接检查。需要共享时，从所有者的个人应用卡选择共享空间。配对时使用控制台提供的账户身份和网关地址。客户端参数和本地复验入口见 [Agent 指引](../tools/agent-dpop-client/README.md#原生应用连接)。

## 经可信 HTTPS 接入

**跨机器接入默认使用客户端信任的 HTTPS，局域网也一样。** 本机开发可以用回环 HTTP。Veilway 的 Compose 将后端发布在 `127.0.0.1:8080`，由同一台网关主机的反向代理提供 HTTPS。

已有企业 HTTPS 入口时可以直接复用。将 `VEILWAY_PUBLIC_ORIGIN` 设置为用户实际访问的 HTTPS 地址，包括非默认端口。代理转发整个站点，保留原始 `Host`、`Origin` 和路径，支持 WebSocket Upgrade，空闲超时设为超过 45 秒。网关以配置的 origin 为 DPoP 校验依据。

### 无公网域名的内网部署

用网关主机的固定内网 IP 或内网 DNS 名称作为访问地址。Caddy 可以用内置私有 CA 为这个地址签发和续期证书。下面以固定 IP `192.168.1.20` 为例。部署时替换成网关的实际内网 IP。 [Caddy 私有 CA](https://caddyserver.com/docs/automatic-https#local-https)

1. 在仓库的 Compose `.env` 中设置 `VEILWAY_PUBLIC_ORIGIN=https://192.168.1.20`，再执行 `docker compose up -d`。如果配置了 `VEILWAY_HOST_PORT`，反向代理的回环上游端口也用该值。
2. 在网关主机运行 Caddy。把下面的配置保存成 `Caddyfile`，用 `caddy validate --config ./Caddyfile --adapter caddyfile` 检查，再应用到独立的 Caddy 实例。防火墙上的 TCP 443 只允许需要接入的内网网段。Caddy 的 `reverse_proxy` 会处理 WebSocket 升级。 [Caddy 服务启动](https://caddyserver.com/docs/running) · [反向代理](https://caddyserver.com/docs/caddyfile/directives/reverse_proxy)

   ```caddyfile
   {
       auto_https disable_redirects
   }

   https://192.168.1.20 {
       bind 192.168.1.20
       tls internal
       reverse_proxy 127.0.0.1:8080
   }
   ```

   使用内网 DNS 名称时，将该名称解析到网关的固定 IP，并同步替换 `VEILWAY_PUBLIC_ORIGIN` 和 Caddy 站点地址中的 IP。`bind` 使用网关内网接口的 IP。

3. 从 Caddy 数据目录的 `pki/authorities/local/root.crt` 取得公开根证书，经可信渠道分发给客户端。保留 Caddy 数据目录并保护 CA 私钥，重启后可继续使用同一 CA。客户端将根证书加入浏览器使用的信任库，并在启动 Agent 前设置 `NODE_EXTRA_CA_CERTS=/absolute/path/to/veilway-root.crt`。通过 MCP 配对时，把同一个变量加入 MCP 启动环境。 [Caddy 根证书](https://caddyserver.com/docs/running#local-https-with-systemd) · [Node.js 私有 CA 设置](https://nodejs.org/api/cli.html#node_extra_ca_certsfile)
4. 在客户端执行 `curl --fail --cacert /absolute/path/to/veilway-root.crt https://192.168.1.20/readyz`。通过后，从同一 HTTPS 地址打开控制台，复制 Agent 配置并完成设备配对，再用已配对的 Agent 打开隧道，运行一次真实应用请求。

部署 Agent 可以生成 Caddyfile、配置 Compose 的 origin，并从客户端做证书和连接检查。管理员负责确认实际地址和证书来源，在需要接入的设备上建立根证书信任。

> [!CAUTION]
> **主密钥异机备份提醒（人工与自动化 Agent 部署必读）：** `VEILWAY_MASTER_KEY` 绝不会写入 `/data` 数据卷，一旦遗失将导致所有已加密凭据与 `.vwrec` 录像永久无法解密。若由自动化 Agent 代为生成 `.env` 并部署，Agent **必须在交付汇报中显式提醒管理员立即异机备份主密钥**（注明 `.env` 路径与本机查看命令，严禁在对话或日志中直接打印明文主密钥）。

固定 IP 和内网 DNS 名称均在隔离 Docker 网络中实测。独立客户端容器通过可信 HTTPS 登录并完成真实 Agent 配对，经 Caddy WSS 和本地端口查询 MySQL 8.4.11。撤回共享后，活跃连接断开，新连接被拒绝，连接记录显示撤权。缺少私有根证书时客户端拒绝连接。第二台独立机器上的浏览器登录、Agent 配对、WSS 原生连接和撤权断开仍待验收。

## 请求目标与限额

- 内网 SSH、数据库和 HTTP 服务可直接填写 IP 或域名。网关解析应用配置中的目标、代理和跳板，固定本次连接使用的 IP，并保留原逻辑主机名供 TLS 验证。连接可达性由网关的部署网络决定。
- 网关保护云元数据、链路本地地址以及已识别的自身管理、数据库和凭据服务端点。
- 同一网关默认允许 256 条并发连接，单用户 32 条，单设备 16 条，单应用默认 8 条。应用的建连和认证期限默认为 10 秒。非 SSH 应用的默认空闲期限为 120 秒，默认最大会话寿命为 900 秒。设备会话到期也会断开连接。
- SSH 应用默认不设置空闲期限和最大会话寿命。应用可分别设置空闲或总时长上限。已有应用保留已保存的值，可在高级设置中将相应字段清空。配置的空闲期限按客户端与网关之间的 SSH 流量计算。网关与 SSH 目标和各跳板独立进行保活，间隔 5 秒，连续未回应的上限为 10 次。
- SSH 接入端在短期设备会话令牌到期前为同一个 Agent 运行会话申请新令牌。网关验证新旧令牌、设备和当前应用授权后延续原连接。授权未能续期时，现有令牌到期即关闭原连接。
- 每条连接与应用配置版本、已绑定凭据版本和选定访问来源关联。已提交管理变更会唤醒活跃会话，网关也每秒复核当前授权。断线后由客户端建立新连接。
- 透明模式的 PostgreSQL 启动和取消请求先使用独立的有界额度。已建立连接占满应用额度时，当前设备仍能向原后端发出取消请求。
- 控制台新建 MySQL、PostgreSQL、Redis 默认选择[网关强制只读](94-operation-policy.md)，要求经验证的上游 TLS。升级前创建的应用保留原权限。下文关于关闭数据库 TLS 和完整驱动兼容性的说明仅适用于透明连接。HTTP 可按方法、路径和字段进一步限制。
- MySQL、PostgreSQL 和 Redis 应用默认启用并校验上游 TLS。关闭「使用 TLS」时，上游必须允许该账号使用非 TLS 连接，SSH 路由照常生效。MySQL 使用 `caching_sha2_password` 完整认证时，在应用中填入已确认的 MySQL 服务端 RSA 公钥（PEM）。
- HTTP 应用通过上游地址的 `http://` 或 `https://` 选择是否使用 TLS。私有 CA 和客户端证书适用于 HTTPS 上游。

## 上游 SSH 登录验证

启用[交互认证](92-ssh-interactive-auth.md)后，首个认证方法仍使用建连期限。后续多轮问答共享独立的 15–300 秒时限，默认 120 秒。收到提示后请在控制台的 SSH 验证页核对目标并作答。仅打开本机监听器不会触发上游认证。

[JumpServer 多资产应用](93-jumpserver-inventory.md)须先授权具体资产账号，Agent 携带本地记录 ID 建连，和旧版固定资产模式一样仅允许无 PTY 的非空命令。菜单应用须由本人在控制台打开，不提供 Agent 隧道。

## 普通 SSH 交互终端

以下交互能力仅适用于相应通道已获准的应用。[固定命令模式](94-operation-policy.md#ssh-与-jumpserver)关闭交互、PTY、文件传输、转发和标准输入，受限连接也拒绝设置环境变量。

通过 CLI 或 MCP 打开 SSH 隧道后，在本机终端使用返回的 OpenSSH 配置和端口运行 `ssh -F <ssh_config_path> -t -p <port> veilway@127.0.0.1`。目标机处理终端、交互命令及 sudo 密码验证。用户可在终端自行输入密码。

当 Agent 在非免密 `sudo` 账号上执行多步特权运维时，客户端在同一隧道目录内提供受本地 `0600` 令牌保护的持久 TTY 会话入口（`parameters.tty_config_path` 与 `parameters.tty_cli_entry`）：Agent 先通过普通 `ssh` 将多行脚本写入远端私有目录（如 `~/.veilway-staging/`），再通过 `node <tty_cli_entry> tty exec --tty-config <tty_config_path> -- <command>` 在同一远端持久 PTY 中顺序执行。首次提权会自动拉起本机可见终端窗口供用户输入一次 `sudo` 密码（无桌面或设置 `VEILWAY_OPEN_TERMINAL=0` 时返回手动 `tty attach` 命令），后续 `sudo` 步骤直接复用该远端 TTY 的缓存票据并在该窗口实时显示输出；运行中按 `Ctrl+C` 可中断当前命令，关闭该可见窗口、空闲时按 `Ctrl+D`、调用 `tty revoke` 或关闭隧道均会立即发送 `sudo -k` 并终止该持久 PTY。网关侧协议边界保持不变，该持久 `Shell` 通道同样仅录制下行脱敏输出而不采集上行密码字节。

附带命令时启动一次 exec，`-t` 仍可为该命令请求 PTY。应用的命令执行时限可设至 28,800 秒，从向目标发出单次 exec 请求时开始计算。到期时网关结束该通道。同一连接上的 shell 和其他通道可继续使用。网关转发目标的请求结果、终端尺寸、数据和退出状态，日志记录连接会话元数据。显式配置的连接时限、撤权和授权到期适用于整条连接。

一条连接可同时承载多个 shell、exec 或受控子系统通道，OpenSSH 可通过 `ControlMaster` 复用连接。环境变量由目标机的 `AcceptEnv` 规则决定。应用开启「允许 SSH SFTP 文件传输」（`allow_sftp`）后，SFTP 和默认使用 SFTP 的 OpenSSH SCP 可以使用同一套隧道参数（客户端用 `-P` 指定本地端口）；非 `sftp` 的未知 SSH 子系统请求在通道层一律默认拒绝（fail-closed），且不影响同一连接上的其他并发通道。

- 应用开启「按字节透传 SSH 命令输出」后，exec 的 stdout 和 stderr 按原始字节转发，适用于 `scp -O`、rsync 等在 exec 上传输二进制协议的客户端。此模式对命令输出使用流量背压与会话期限，不执行每流输出上限或凭据文本遮蔽。已授权的 `sftp` 子系统数据按原始字节转发。
- 应用开启「允许 SSH 本地端口转发」后，OpenSSH 可使用 `-L`、`-D`、`-W`。转发由已验证的目标 sshd 建立，并受目标的 `AllowTcpForwarding`、`PermitOpen` 和账号权限约束。
- 「允许 SSH 远程端口转发」支持 `-R`，包括让目标 sshd 分配端口的 `-R 0:客户端可达地址:服务端口`。OpenSSH 收到实际端口后可以用 `ControlMaster` 管理转发。反向监听位于最终目标，绑定范围由其 `GatewayPorts` 和 `PermitListen` 决定。
- 「允许 SSH Unix 套接字转发」支持 `-L` 连接目标 socket 和 `-R` 在目标创建 socket 监听。目标的 `AllowStreamLocalForwarding`、文件权限和路径规则均有效。
- 「允许 SSH 密钥代理转发」支持 `-A`。目标会话可通过客户端的 `ssh-agent` 请求签名。「允许 SSH X11 转发」支持 `-X` 和 `-Y`，需要客户端 X 服务及目标 sshd 的 X11 支持。
- SFTP 文件传输、远程端口、Unix 套接字、密钥代理和 X11 转发默认关闭。开启后使用新 SSH 连接加载配置。

## SSH 主机身份

网关在 `VEILWAY_DATA_DIR`（默认 `.veilway`）自动创建并读取 Ed25519 主机密钥 `ssh-host-key`。
运行用户需能读取该文件，首次启动时还需能写入目录。部署重启时沿用此目录。替换网关主机密钥后，关闭并重新打开 SSH 隧道，从经过认证的网关取得新公钥。
目标和跳板使用各自配置的主机指纹。已有 SSH 应用通过迁移切换为 `ssh-tunnel`，并沿用应用 ID 和共享绑定。

## 访问记录

控制台活动页按连接来源展示原生连接会话、结束状态和字节数。可选协议活动和终端录像采用独立加密文件。[受限应用](94-operation-policy.md)的逐操作决定与结果单独保存在 SQLite，关闭活动录制也会执行。操作记录不含 SQL 或命令文本、参数、键值、结果行或认证数据。

并发预算拒绝在活动记录中显示限额范围。已建立的会话在连接列表中显示空闲超时、达到会话寿命或网络异常等结束原因。

基础权限和强制模式都支持协议活动录制。开启后，数据库与 Redis 业务响应、HTTP 请求和响应正文以及 SSH 和 JumpServer 命令输出进入独立加密文件。请按敏感业务数据管理录制目录，监控磁盘用量。受限连接的活动通过操作 ID 关联[操作审计](94-operation-policy.md#查看协议活动)。记录上限和写入失败有计数。会话活动与操作审计按来源空间的最低角色与保留期管理。

## 实测范围

下表为基础权限模式的兼容记录。强制策略有独立的[协议与客户端验收矩阵](94-operation-policy.md#可重复验收)。

| 入口 | 真实网关上的实测组合 |
| --- | --- |
| MySQL 8.4.11 | mysql CLI、mysql2 3.24.6、Connector/Python 9.7.0、SQLAlchemy 2.0.49 / PyMySQL 1.1.2。验证类型和会话、共享和成员撤回、设备与运行时撤销、轮换、并发、空闲、最长寿命及日志失败。 |
| 出站路由 | MySQL 经 HTTP CONNECT、HTTPS CONNECT、SOCKS5、SOCKS5 over TLS、单跳和双跳 SSH、HTTP CONNECT 后双跳 SSH。验证代理证书和主机名、第二跳认证、两跳超时清理及解析变化后重拨固定地址。 |
| HTTP/1.1 | Node.js 26.3.1 fetch。HTTPS 上游的 Header、Bearer、Query、Basic 与 mTLS，Basic+mTLS 经 HTTPS CONNECT，1 MiB 上传下载，返回状态、重定向、提前截断、凭据回显及等待响应头时撤权。共享访问由真实 MCP stdio 本地端口发起。 |
| Redis 7.0.15 | redis-cli RESP2/RESP3、AUTH、HELLO AUTH、SELECT、pipeline、1 MiB 响应、上游 TLS、命名 ACL、HTTP CONNECT、错误握手、TLS/认证超时、凭据轮换、共享撤回及设备撤销。 |
| PostgreSQL 17.4 | psql 及 Node.js pg 8.16.3，SCRAM 与上游 TLS，事务、NULL、预编译、COPY 和大结果。应用限额为一条时仍可取消。验证两个集群上的并发取消、跨应用隔离和切换目标后旧键失效。 |
| SSH | 系统 OpenSSH 通过 MCP 隧道运行 shell、命令和子系统。验收涵盖多会话、SFTP/SCP、本地与远程端口转发、Unix 套接字、密钥代理、X11、sudo、密码和私钥、SSH 跳板、stdin EOF、stdout/stderr、退出状态及运行中撤权。 |
| 网关 TLS | 同机独立 HTTPS 入口转发到真实网关，验证证书、DPoP 目标、Host、WSS、断网和新连接恢复。 |

真实协议测试入口为 [Agent 原生连接 fixture](../tools/agent-dpop-client/test/mysql-tunnel-fixture-live.mjs)。共享 HTTP 验收可执行 `make shared-space-live-check`。按需要单独开启 `VEILWAY_TEST_MYSQL_ROUTES`、`VEILWAY_TEST_MYSQL_JUMPS`、`VEILWAY_TEST_MYSQL_JUMP_BOUNDARIES`、`VEILWAY_TEST_MYSQL_BUDGETS`、`VEILWAY_TEST_HTTP_NATIVE`、`VEILWAY_TEST_HTTP_ROUTED`、`VEILWAY_TEST_NATIVE_SSH` 或 `VEILWAY_TEST_REMOTE_EDGE`。与 `VEILWAY_TEST_NATIVE_SSH=1` 同时设置 `VEILWAY_TEST_LONG_IDLE_SSH=1` 可验证真实 OpenSSH 经 CONNECT 和两跳静默 121 秒后仍能返回结果。设置 `VEILWAY_TEST_SSHD` 为本机 `sshd` 的绝对路径，可在 SSH 验收中加入真实 OpenSSH 服务端。Redis 和 PostgreSQL 分别通过 `VEILWAY_REDIS_BASEDIR` 和 `VEILWAY_POSTGRES_BASEDIR` 指向本地隔离测试二进制。PostgreSQL 双集群回归单独开启 `VEILWAY_TEST_POSTGRES_CUTOVER`。拨号层的解析变化回归可执行 `cargo test -p veilway-connect --locked prepared_route_dials_original_address_after_dns_changes`。

Linux arm64 镜像及 Compose 均已用独立空卷验证首次建号和重建后登录。持久卷中的签名密钥在重建前后保持一致，加密凭据由环境变量注入的 `VEILWAY_MASTER_KEY` 解密（不落盘到 `/data`）。镜像上的真实 HTTP 共享测试验证配对、撤权，以及重建后账号、凭据、应用、共享、设备和连接记录可用。Docker Desktop 可通过 `VEILWAY_TEST_CONTAINER_IMAGE=veilway:local node tools/agent-dpop-client/test/shared-space-live.mjs` 复验。另有 `scripts/container-smoke.sh` 验证镜像与持久卷启动路径。

独立机器实测及完整交付门禁仍待完成。

内建协议重构通过工作区 Rust 所有目标编译检查、前端 118 项单测及生产构建。SQLite 已在现有数据副本上验证迁移，保留应用配置、凭据引用、分组与设备身份。PostgreSQL 已验证空库迁移。

## 接入数据库协议

在 `native_connection/` 新增协议模块并实现 [TCP 协议 trait](../crates/veilway-transport/src/native_connection/tcp.rs)。协议模块负责连接检查、上游认证、本地握手响应和协议错误。共享会话处理限额、撤权、字节转发和访问记录。

在 trait 实现中提供应用类型和凭据字段，再登记内建类型和 TCP 实现。用真实原生客户端验证连接检查、认证、业务请求和断线行为。
