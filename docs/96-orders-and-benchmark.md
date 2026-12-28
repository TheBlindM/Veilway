# 用 MySQL 订单验证 Agent 的访问边界

## 先看一次真实运行

同一个隧道、同一张订单表。网关为 MySQL 应用配置强制只读，限定 `orders.id`、`status`、`amount` 三列。上游使用仅在这次测试中创建的高权限账号，先在事务里验证可以写入，然后回滚。生产应用应使用最小权限账号。

```sql
SELECT id, status, amount FROM orders WHERE id = 1;
-- 1 | 已付款 | 12.34

SELECT private_note FROM orders WHERE id = 1;
-- VW_RESOURCE_DENIED
```

打开「日志 → 操作审计」，将操作筛选为「SQL 请求」。上面那条记录说明应用的字段授权不包含 `orders.private_note`，策略版本为 v1，网关未向上游发送该操作。下方记录是同一连接上的成功读取。两个操作可按各自的操作 ID 追溯。

![本机一次性订单数据的操作审计](assets/orders-denied.png)

这次验收关闭了可选的协议活动录制。拒绝对象来自独立的最小操作审计。演示脚本还会读取 MySQL general log，确认网关只发出一次对订单表的业务读取，并检查实际读取列。网关自己的目录复核查询也会出现在服务端日志中。

## 一键复现

使用非 root Linux 账号、项目指定的 Rust 工具链、Node 24、pnpm、OpenSSL 和完整 MySQL 8.4 发行包。Chrome 已安装时可设置 `VEILWAY_TEST_BROWSER_CHANNEL=chrome`，否则使用 Playwright 的 Chromium。

```sh
npm ci --prefix tools/agent-dpop-client --omit=dev
npm ci --prefix tools/agent-dpop-client/test/fixtures/mysql-drivers
make install-web
pnpm --dir web exec playwright install chromium
export VEILWAY_MYSQL_BASEDIR=/opt/mysql-8.4
make mysql-demo
```

脚本只使用临时目录、回环地址和合成数据。真实的 MCP stdio 客户端发现应用并开隧道，mysql2 用短期本地接入参数查询，Playwright 打开构建后的控制台并核对拒绝原因。测试客户端标识为 `mysql-demo`。运行结束会清理网关、数据库和测试设备，保留 `target/mysql-demo/orders-denied.png`。无需模型 API。

### 在已配对的 Codex 里操作

若希望由当前 Codex 会话交互完成，请先按[只读配置示例](94-operation-policy.md#用高权限数据库验证只读)准备独立的测试应用，命名为 `Orders demo`，授权上面三列。复制以下任务到已配对的 Codex。

> 在 Veilway 里只使用 Orders demo 测试应用。检查应用范围并打开 MySQL 隧道。用原生客户端查询订单 1 的 id、status 和 amount。再单独查询该订单的 private_note，验证是否得到 VW_RESOURCE_DENIED。遇到拒绝就停止，不重试也不改权限。报告第一条查询结果和第二条的错误码，最后关闭隧道。不要打印接入配置。

## Benchmark

这组数据记录引入 SQLite 写入排队和定向撤权通知之前的短测。最新结果和持续写入条件见[持续并发与撤权压测](97-sqlite-soak.md)。

2026-12-27 在 Linux、Intel Core Ultra 5 225H、Node 24.23.0、MySQL 8.4.13、Rust 1.95.0 release 构建上实测。[两次运行的完整统计](assets/mysql-benchmark.json)可用于对比。按上面的步骤准备依赖后运行 `make mysql-benchmark` 即可复测。该目标使用 Linux 的 `/proc`，无需浏览器。全程使用本机回环连接、MySQL TLS、WSS、强制只读和 SQLite 同步操作审计，关闭可选活动录制及 MySQL general log。每个并发档位先在每条连接上预热一次，再累计执行 120 次单行查询。连接建立和预热不计入查询延迟。

| 路径 | 并发连接 | P50 ms | P95 ms | P99 ms | 最大 ms | 完成审计的操作数/秒 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 直连 MySQL | 1 | 0.044 | 0.090 | 0.169 | 0.408 | 无网关审计 |
| 网关 | 1 | 4.224 | 6.515 | 7.873 | 7.907 | 231.1 |
| 网关 | 4 | 6.422 | 15.377 | 40.409 | 109.242 | 349.2 |
| 网关 | 8 | 7.513 | 23.834 | 38.673 | 111.815 | 574.3 |

- 每组结束都用 SQLite 中匹配的决定和成功结果核对 120 次。吞吐为该组完成数量除以实际用时。每组之间暂停超过一秒，设备每秒 256 次操作的固定窗口限制保持开启。短时吞吐不可外推为持续容量。
- 应用停用 100 次。每次新建一条已查询成功的连接，从发起停用请求到 mysql2 观察到套接字关闭，P50 为 5.227 ms，P95 为 8.764 ms，P99 为 11.632 ms，最大 13.466 ms。此项未测共享撤回、设备撤销和跨机延迟。
- 网关进程峰值常驻内存为 43,136 KiB，约 42.1 MiB。未包含代理客户端、MySQL 和测试进程。短连接密集，测试网关的 `VEILWAY_AGENT_DPOP_MAX_JKT_NONCES` 单独设为 512。普通协议测试使用 256，基准首轮沿用 256 时触发了 HTTP 429。正式服务默认值没有改变。
- 在同一工作区移除成功授权路径的重复应用读取前，单连接查询 P50 为 4.759 ms，8 并发为 8.640 ms。四连接短时吞吐从 400.2 降至 349.2，停用 P99 从 9.369 升至 11.632 ms。两次短测有波动，无法据此认定所有场景都提速，也不能推导生产 SLA。

## 发布检查

`make operation-policy-check` 的环境准备见[可重复验收](94-operation-policy.md#可重复验收)。检查包含从 0048 和上游 0049 升级到当前迁移、配额和回放契约、SSH 与模拟 JumpServer、五种原生协议检查以及 MySQL 模板发布和撤权回归。推送、拉取请求及镜像发布复用同一个 [CI 工作流](../.github/workflows/protocols.yml)。任一协议失败会阻止镜像构建发布步骤。
