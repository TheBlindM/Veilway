# 数据库直通真实实例验收

日期：2026-10-20。状态：**执行器链路已通过真实实例；HTTP/MCP 全链路和 TLS 未覆盖**。
范围：[`mysql.exec`](../crates/veilway-mysql/src/executor.rs) 与 [`redis.exec`](../crates/veilway-server/src/redis_protocol.rs) 的直通执行器，用 Docker 中的真实 MySQL/Redis 验证。

## 1. 运行方式

测试自己启动 disposable 容器（随机 loopback 端口、结束自动 `docker rm -f`），也可以连已有实例。

```bash
docker pull mysql:8.4
docker pull redis:7.0-alpine

VEILWAY_TEST_MYSQL_IMAGE=mysql@sha256:6ea90827b1100f8f2ae306a539f86d2c264a26ed435a2a9f75551dd5c3aeb242 \
  cargo test -p veilway-mysql --test live -- --nocapture

VEILWAY_TEST_REDIS_IMAGE=redis@sha256:c9d92d840fd011c908f040592857c724ae6d877f2aba5c40ad963276507386b2 \
  cargo test -p veilway-server --test redis_live -- --nocapture
```

- 镜像必须 digest 固定，`docker run --pull=never`，不会隐式拉取或漂移。
- 端口由 Docker 分配（`127.0.0.1::3306` / `127.0.0.1::6379`），不会和本机已有服务冲突。
- 账号/密码是测试内置的一次性 fixture，不读取操作者凭据。
- 不设变量时测试打印跳过信息并返回，普通 `cargo test` 不需要 Docker。

已有实例模式（调试用）：

```bash
VEILWAY_LIVE_MYSQL=1 VEILWAY_LIVE_MYSQL_PORT=13306 \
VEILWAY_LIVE_MYSQL_USER=veilway VEILWAY_LIVE_MYSQL_PASSWORD=veilway-pass \
  cargo test -p veilway-mysql --test live

VEILWAY_LIVE_REDIS=1 VEILWAY_LIVE_REDIS_PORT=16379 VEILWAY_LIVE_REDIS_PASSWORD=veilway-pass \
  cargo test -p veilway-server --test redis_live
```

## 2. 换机器可复现性

| 依赖 | 要求 |
| --- | --- |
| Docker | 任意带 CLI 和 daemon 的 Docker Desktop / Engine；测试未用 Docker API，只调用 `docker run/exec/port/rm` |
| 镜像 | 提前 `docker pull` 对应 digest；`mysql:8.4`、`redis:7.0-alpine` 是官方多架构镜像，同一 manifest digest 会按本机架构解析 |
| 系统 | 测试文件为 `cfg(unix)`；macOS / Linux / WSL 可用，Windows 原生构建会跳过 |
| 网络 | 只需要 loopback；不要求外网（镜像已就绪时） |

仍然存在的机器差异：Docker 存储驱动、可用内存（MySQL 首启约 300–500 MB）、镜像是否已按本机架构拉取。测试会等待 MySQL 就绪最多 90 秒。

## 3. 用例与结果

测试代码：[`crates/veilway-mysql/tests/live.rs`](../crates/veilway-mysql/tests/live.rs)、[`crates/veilway-server/tests/redis_live.rs`](../crates/veilway-server/tests/redis_live.rs)。

### MySQL（`live_mysql_direct_sql_round_trip`）

| 步骤 | 预期 | 结果 |
| --- | --- | --- |
| `DROP TABLE IF EXISTS` / `CREATE TABLE` | 直通执行，无 DDL 拦截 | 通过 |
| 两条 `INSERT` | `affected_rows = 2` | 通过 |
| `SELECT ... ORDER BY id` | `row_count = 2`，数字列是数字、字符串列是字符串 | 通过 |
| `UPDATE ... WHERE id = 2` | `affected_rows = 1` | 通过 |
| 查询不存在的表 | `UPSTREAM_UNAVAILABLE`，错误文本不含密码 | 通过 |
| `DROP TABLE` 清理 | 成功 | 通过 |

### Redis（`live_redis_command_round_trip`）

| 步骤 | 预期 | 结果 |
| --- | --- | --- |
| `SET veilway:live alpha` | `result = "OK"` | 通过 |
| `GET veilway:live` | `result = "alpha"` | 通过 |
| `HSET veilway:hash field value` | `result = 1` | 通过 |
| `HGETALL veilway:hash` | 数组回复 `["field", "value"]` | 通过 |
| `DEL` 两个键 | `result = 2` | 通过 |
| 不存在的命令 | `UPSTREAM_UNAVAILABLE`，错误文本不含密码 | 通过 |

本次结果记录于 2026-10-20：Docker 29.4.3、MySQL 8.4.11 aarch64、Redis 7.0.15；容器在测试结束后已清理。

## 4. 未覆盖

- HTTP/MCP 全链路：创建应用、设备授权、`applications.invoke` 到真实库。
- TLS / mTLS、代理与 SSH 跳板（fixture 已覆盖协议层，未接真实库）。
- 大结果截断、30 秒超时、并发与连接复用。
- 连接检测、凭据轮换后的故障演练。

## 5. 结论

直通执行器可以在真实 MySQL 8.4 与 Redis 7.0 上完成 DDL/DML/命令转发、结果投影和错误脱敏；测试自带容器，换机器只需 Docker 和预拉取镜像。全链路验收与 TLS/跳板矩阵仍需单独补。
