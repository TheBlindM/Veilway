# MCP 调用取消与 SSH 清理验收（2026-09-30）

## 已实现的行为

- Direct 业务工具、Discovery `tools/call → execute_action` 和兼容 `execute_action` 方法
  共享在途 Invocation 生命周期。Agent 用 `notifications/cancelled` 和 `params.requestId`
  取消自己的业务调用；`initialize` 不在可取消集合内，查询类元工具没有强制中断。
- 索引以 Workspace + Agent Session + 原始类型的 request ID 隔离。数字 `7` 与字符串
  `"7"` 不同；其他会话、未知/已结束 ID、格式不正确的取消通知均不改变执行。
  同一会话的重复在途 ID 被拒绝；最多 128 条/会话、4096 条/gateway，字符串 ID
  最多 256 字节。完成或 future 被丢弃后清除登记，不保留可误伤下一次请求的取消状态。
- 已授权的执行 future 被取消后，走原有错误审计：`status:error`、
  `error_code:INVOCATION_CANCELLED`，保留 capability/contract/implementation 关联。
  此代码不可自动重试。管理审计 API 现在返回已持久化的 `mcp_request_id`。
- 取消通知和被取消的请求都没有 JSON-RPC 响应体；HTTP adapter 以空体 202 结束。
  取消原因不写日志/审计，也不回显，以免 Agent 在 reason 内误放凭据。没有 id 的业务
  工具消息不执行。授权和输入验证仍必须完成，取消不是越过授权的入口。

实现语义依据 MCP 2025-06-18 的
[Cancellation](https://modelcontextprotocol.io/specification/2025-06-18/basic/utilities/cancellation)；
按仓库当前协商版本实现，不把更晚规范当作已经支持。

## SSH 路由和真实进程

原来的 executor 在取消时仅断开 SSH，实际测试证实目标没有收到终止信号。现在每个
执行中的命令拥有 channel 及整条代理/跳板连接：被丢弃或 120 秒执行时限到期时，
发送 SSH TERM，最多保留 3 秒让目标报告退出/关闭并执行 trap，然后释放连接。
已报告退出的命令不再发送 TERM。该清理任务是 best-effort，不表示外部副作用已回滚。

两条显式启用的原生测试已在本机 OpenSSH 9.8p1 / LibreSSL 3.3.6 运行通过：

1. 服务端 future abort → SOCKS5 → SSH jump → 原生 OpenSSH 目标。
2. MCP 取消通知 → HTTP CONNECT → SSH jump → 原生 OpenSSH 目标。

使用随机临时 host key、独立临时 authorized_keys、公钥认证和随机回环端口，没有修改
系统 sshd 配置、用户 authorized_keys 或启动系统服务。Core 的固定脚本实际执行；
Docker 边界是一个受控阻塞可执行文件（登录把测试密码写入私有配置，然后停在 pull），
**不是实际 Docker 拉取**。测试先确认配置文件和阻塞进程存在，再取消；fixture Drop
前必须观察到进程退出、整个 `/tmp/veilway-docker.*` 私有目录删除。

真实 Docker 成功/登录失败/拉取失败的独立验证见 [真实 Docker 验收](12-ssh-docker-verification.md)。
原生测试不设置 ForceCommand（该路径与普通 command 的 signal 行为不同），不能据此
声称 forced-command、任意 shell、所有 SSH 产品或远程镜像应用都已验证。

## Redis 独立插件

新增 MCP 取消用例通过真实签名插件安装、Plugin RPC、Core broker、HTTP CONNECT /
SOCKS5 和 SSH 跳板，在外部 RESP 对端的 AUTH 等待阶段取消。每种代理连续取消三次：

- 对端实际读到 EOF，代理/跳板路由释放。
- 三次审计都是取消错误，不包含 reason 或密码。
- 修复本 Workspace 连接后成功读取；其他 Workspace 仍可读取其独立 namespace。
- 取消不会被当成共享插件故障而熔断；停用插件可以排空在途计数、移除可见工具。

这条故障注入测试的停顿端是协议 fixture；健康端可由
`VEILWAY_TEST_REDIS_SERVER` 切换到真实 Redis。不能把协议 fixture 的取消称作真实
Redis 服务端命令回滚。Redis 工具仍只有固定 GET 业务能力，不暴露任意命令。

## MySQL 独立插件

新增 `mysql_agent_cancellation_releases_stalled_handshakes_and_recovers` 已通过，
覆盖 HTTP CONNECT / SOCKS5 + SSH 跳板，每种路由连续取消三个等待 server greeting
的调用。外部 TCP 对端必须实际收到 EOF；管理 API 必须返回三条取消审计，不能
包含自由文本 reason 或密码。其他 Workspace 的 mTLS 读取仍成功；修复原 Workspace
绑定后恢复读取；停用插件排空调用并撤销工具可见面。健康端可切换到固定 digest 的
真实 MySQL，默认使用 mTLS 协议 fixture。

这验证的是握手等待阶段的连接/driver relay/插件 continuation 释放；不据此声称
MySQL 长查询已被 KILL、事务在任意网络故障下完成回滚，或上游写入能够撤销。

## 复现命令

```sh
cargo test -p veilway-server --test deploy_image_pull
cargo test -p veilway-plugin-redis --test agent
cargo test -p veilway-plugin-mysql --test agent
VEILWAY_TEST_SSHD=/absolute/path/to/sshd \
  cargo test -p veilway-server --test deploy_image_pull native_ssh_pull -- --ignored --nocapture --test-threads=1
cargo test --workspace --quiet
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all -- --check
```

原生测试必须显式指定可启动当前用户会话的 sshd，不可用时失败而不是静默跳过。
默认测试有 25 项 SSH Agent 回归、5 项 opt-in ignored（3 Docker + 2 原生 SSH），
Redis Agent 14 项。是否通过以当前命令实际结果为准。
MySQL Agent 现在为 3 项。MySQL broker 并发参数解析故障已通过单独的
[测试依赖修补](14-mysql-protocol-fixture-verification.md) 解决；插件初始化超时的
[调查](10-plugin-runtime-startup-diagnostics.md) 仍保留，不因定向测试通过而关闭。

## 尚未证明的保证

2026-09-30 本轮最终复核：

- 最新 `cargo test --workspace --quiet` 通过：SSH Agent 25 项默认回归、Redis Agent
  14 项、MySQL Agent 3 项均包含在内；显式 opt-in 用例仍按设计 ignored。
- `cargo clippy --workspace --all-targets -- -D warnings`、格式检查与前端
  `pnpm build`（vue-tsc/Vite）通过；russh 的 future-incompatibility 提示仍存在。
- 固定 MySQL 8.4.11 digest 的真实模式 3 项通过（26.66 秒）；其中取消的停顿端
  仍为受控 TCP fixture，取消后恢复/隔离查询的健康端是真实 MySQL/mTLS。
- `VEILWAY_TEST_REDIS_SERVER` 指向本机 Redis 8.0.5 的模式 14 项通过（34.28 秒）；
  四个 mTLS 场景仍走 TLS 协议 fixture，故障注入端仍为受控 RESP 对端，不混称
  为全部真实 Redis TLS 认证。
- 两项显式原生 OpenSSH 取消测试通过（1.05 秒）。测试退出后未发现本轮
  MySQL 标签容器、临时 Redis daemon 或 native SSH 实例残留。

此前同入口发生过插件 initialize 超时；最新全量通过不是该间歇问题已修复的证据。
上述结果仅覆盖所列场景，下列保证仍未证明：

- HTTP 客户端断开是否必然取消 Axum handler；future-abort 测试不等于网络断开测试。
- 网络中断、服务进程 SIGKILL、runtime shutdown、目标忽略 TERM 或清理超过 3 秒时的
  远端最终清理。尚无持久化恢复/远端任务 reconciliation，不能承诺零残留。
- 执行已产生的镜像/其他外部副作用回滚；取消不意味着安全重试。
- rootless Docker/Podman、持久化容器归属、自定义 sandbox profile、凭据短租约/轮换/
  Infisical、OCI catalog index、生产身份/存储/审批/长任务和前端完整 E2E。

整体任务目标保持进行中；本检查点不将完成范围缩减为这些通过的取消用例。
