# 连接与认证代理：开源源码、协议边界与审计取舍

调研日期：2026-11-18。用途：为 [连接代理改造方案](80-connection-proxy-refactoring-plan.md) 提供实现依据。允许完全重构，不以旧 API、旧执行器、旧插件契约或旧审计模型的兼容性为约束。

本次实际阅读源码、项目自身文档、变更记录和具体 issue/PR；没有运行这些项目。源码结论以表中固定提交为准。issue 中的复现和测试结果属于报告者或维护者的证据，不代表本项目已经复现。以下“Veilway 建议”是结合这些证据的设计判断。

## 1. 影响架构的结论

1. **首期保留控制面与会话元数据，暂缓 SQL、命令和结果正文审计。** Envoy 把 TCP 建连、周期统计、关闭记录独立于应用协议解析；Agent Vault 也把代理事件与正文分开。这足以支撑首期访问追踪、吊销验证和故障排查，但不能声称知道每条 SQL 做了什么。[Envoy TCP 日志实现](https://github.com/envoyproxy/envoy/blob/fdd02e6b8cbc7fe7e0b6c628e87623a8cb09da50/source/common/tcp_proxy/tcp_proxy.cc#L1506)、[Agent Vault 事件结构](https://github.com/Infisical/agent-vault/blob/16ec8d5a5db38be9d2c77fe9c19c7fd7125246ba/internal/brokercore/logging.go)
2. **不做语句策略时，认证后字节转发是成立的模式。** Secretless 的 TCP connector 返回已认证连接，服务层擦除检索到的凭据后直接双向 `io.Copy`。因此不必为了“也许将来审计”在首期实现 SQL 解析器或万能过滤器。[接口](https://github.com/cyberark/secretless-broker/blob/23b436dc098a4ba2641882cdcad3879dbce54d10/pkg/secretless/plugin/connector/tcp/tcp.go)、[转发实现](https://github.com/cyberark/secretless-broker/blob/23b436dc098a4ba2641882cdcad3879dbce54d10/internal/plugin/connectors/tcp/proxy_service.go#L107)
3. **未来 SQL 审计可以局部加入，但不是增加一个日志回调就完成。** PG 扩展查询涉及 `Parse/Bind/Execute/Sync`，MySQL 的预编译执行也不是 `COM_QUERY`。应现在留好会话上下文和解密后双向流的边界，以后在对应协议模块增加观察器；无需现在承担语句关联、结果关联与持久化正文的成本。[PG 协议](https://www.postgresql.org/docs/current/protocol-flow.html#PROTOCOL-FLOW-EXT-QUERY)、[MySQL 预编译执行](https://dev.mysql.com/doc/dev/mysql-server/8.4.10/page_protocol_com_stmt_execute.html)
4. **Warpgate 是 Rust 握手与会话控制参考，不能当作“全 ORM 透明”的成品实现。** 官方明确 MySQL 只支持文本协议、不支持 prepared statements；固定提交的命令循环也会拒绝未实现命令。这与“不转换字段值”是两个不同维度。[官方支持矩阵](https://warpgate.null.page/protocol-support/)、[命令循环](https://github.com/warp-tech/warpgate/blob/7ebeb145c561bc510624376141020d2df6fad8ab/warpgate-protocol-mysql/src/session.rs#L330)

## 2. 阅读版本与许可边界

以下提交用于可重复查阅；维护信息是调研当日的仓库快照，不承诺未来支持或安全性。许可证记录指所查文件，不代替引入具体代码时的依赖及通知检查。

| 项目 | 固定提交 | 所查许可 | 维护证据与借鉴范围 |
| --- | --- | --- | --- |
| Warpgate | `7ebeb145c561bc510624376141020d2df6fad8ab` | [Apache-2.0](https://github.com/warp-tech/warpgate/blob/7ebeb145c561bc510624376141020d2df6fad8ab/LICENSE) | [仓库元信息](https://api.github.com/repos/warp-tech/warpgate)：未归档，2026-11 有提交；借鉴 Rust 握手、capability 映射和撤权会话管理。 |
| Secretless Broker | `23b436dc098a4ba2641882cdcad3879dbce54d10` | [Apache-2.0](https://github.com/cyberark/secretless-broker/blob/23b436dc098a4ba2641882cdcad3879dbce54d10/LICENSE) | [仓库元信息](https://api.github.com/repos/cyberark/secretless-broker)：未归档；[v2.0.0 发布记录](https://github.com/cyberark/secretless-broker/releases/tag/v2.0.0)包含安全边界调整；最贴合“连接认证后转发”。 |
| PgBouncer | `ac3bb6d748cefc9470c2c66e061549a59a072ce3` | [ISC](https://github.com/pgbouncer/pgbouncer/blob/ac3bb6d748cefc9470c2c66e061549a59a072ce3/COPYRIGHT) | [仓库元信息](https://api.github.com/repos/pgbouncer/pgbouncer)：未归档；[NEWS](https://github.com/pgbouncer/pgbouncer/blob/ac3bb6d748cefc9470c2c66e061549a59a072ce3/NEWS.md)记录 1.26.1；借鉴 PG 边界用例，不引入事务池。 |
| Envoy | `fdd02e6b8cbc7fe7e0b6c628e87623a8cb09da50` | [Apache-2.0](https://github.com/envoyproxy/envoy/blob/fdd02e6b8cbc7fe7e0b6c628e87623a8cb09da50/LICENSE) | [仓库元信息](https://api.github.com/repos/envoyproxy/envoy)：未归档，持续提交；只借鉴 TCP 生命周期、统计、背压与日志边界。 |
| Agent Vault | `16ec8d5a5db38be9d2c77fe9c19c7fd7125246ba` | [LICENSE](https://github.com/Infisical/agent-vault/blob/16ec8d5a5db38be9d2c77fe9c19c7fd7125246ba/LICENSE)：非 `ee/` 为 MIT Expat，`ee/` 单独许可 | [仓库元信息](https://api.github.com/repos/Infisical/agent-vault)：未归档，2026-11 有 push；借鉴类型化 HTTP 注入及元数据日志。README 已建议新部署使用 Infisical 平台内 Agent Vault，不能把“仓库未归档”解释为推荐独立部署。 |

## 3. 按实现边界借鉴

### 3.1 Secretless：认证器返回连接，公共服务层转发

`Connector.Connect(clientConn, credentials)` 负责协议认证并返回 backend connection；公共 TCP service 取得凭据、调用 connector、执行凭据清理，然后启动两个方向的流复制。认证与稳态转发分离，适合作为 Veilway 的基本边界。[connector 契约](https://github.com/cyberark/secretless-broker/blob/23b436dc098a4ba2641882cdcad3879dbce54d10/pkg/secretless/plugin/connector/tcp/tcp.go)、[service 实现](https://github.com/cyberark/secretless-broker/blob/23b436dc098a4ba2641882cdcad3879dbce54d10/internal/plugin/connectors/tcp/proxy_service.go)

MySQL `Connection` 为客户端侧和后端侧分别维护 `sequenceID`，写包时重置包头序号，认证器也分别处理前后端 TLS。不能将“payload 相同”误解成“握手包头可原样转发”。[Connection](https://github.com/cyberark/secretless-broker/blob/23b436dc098a4ba2641882cdcad3879dbce54d10/internal/plugin/connectors/tcp/mysql/connection.go)、[认证握手](https://github.com/cyberark/secretless-broker/blob/23b436dc098a4ba2641882cdcad3879dbce54d10/internal/plugin/connectors/tcp/mysql/authentication_handshake.go)

其 PG 本地接入对 `SSLRequest` 回复不支持 TLS，再读取 Startup；上游 TLS 另行完成。因此 Veilway 如果也选择本地明文，必须给原生客户端返回明确连接参数，不能声称所有现有 TLS DSN 不改就能用。[本地 Startup](https://github.com/cyberark/secretless-broker/blob/23b436dc098a4ba2641882cdcad3879dbce54d10/internal/plugin/connectors/tcp/pg/startup.go)、[后端连接](https://github.com/cyberark/secretless-broker/blob/23b436dc098a4ba2641882cdcad3879dbce54d10/internal/plugin/connectors/tcp/pg/backend.go)

不能照搬的部分：Secretless 的本地侧车信任边界不等于 Veilway 的远程多用户服务。Veilway 还需要 DPoP 准入、资源共享权限、会话注册、撤权通知及连接限额；其 connector 分层不自动提供这些能力。调用凭据清理函数也不证明所有语言级秘密副本都被擦除。这是本项目的架构判断，不是对 Secretless 的缺陷断言。

### 3.2 Warpgate：握手与长会话控制可借鉴，命令覆盖必须自己核验

MySQL client 会单独决定上游 `SSL` 位，再与后端 capability 求交；认证成功后重置序号。session 的响应 relay 还会在两侧能力不一致时处理 EOF/OK 等包形态差异。[client](https://github.com/warp-tech/warpgate/blob/7ebeb145c561bc510624376141020d2df6fad8ab/warpgate-protocol-mysql/src/client.rs#L48)、[response relay](https://github.com/warp-tech/warpgate/blob/7ebeb145c561bc510624376141020d2df6fad8ab/warpgate-protocol-mysql/src/relay.rs)

但其 MySQL 主循环只处理一组显式列出的命令，其余返回未实现。这个实现不适合直接满足 Veilway 的原生 ORM、二进制 prepared statements 和任意会话命令目标。**不做字段强类型转换，不代表命令全覆盖；协议级 relay，也不等于纯 TCP copy。** [主循环](https://github.com/warp-tech/warpgate/blob/7ebeb145c561bc510624376141020d2df6fad8ab/warpgate-protocol-mysql/src/session.rs#L321)、[支持矩阵](https://warpgate.null.page/protocol-support/)

PG 实现持续读取双向协议消息，并记录 `Parse`、`Execute`、`Query`，也处理协议版本导致的取消 key 形态差异。它说明审计与版本转换确实需要协议状态，但不能据此要求 Veilway 首期就实现同等深度。[PG session](https://github.com/warp-tech/warpgate/blob/7ebeb145c561bc510624376141020d2df6fad8ab/warpgate-protocol-postgres/src/session.rs#L426)

更值得直接借鉴的是撤权后的会话处理：PR #2789 让“当前是否仍可准入”与“是否可继续运行”使用同一授权逻辑，并同时使用变更触发和周期复核，关闭跨节点会话。它没有仅依赖建连时检查。[已合并 PR #2789](https://github.com/warp-tech/warpgate/pull/2789)

### 3.3 PgBouncer：借它的边界测试，不借它的事务池复杂度

PgBouncer 对 Startup、SSL、取消请求有独立分支；prepared statements 另有 `prepare.c`，其命令/响应关联是连接池正确性的一部分。[client.c](https://github.com/pgbouncer/pgbouncer/blob/ac3bb6d748cefc9470c2c66e061549a59a072ce3/src/client.c#L1428)、[prepare.c](https://github.com/pgbouncer/pgbouncer/blob/ac3bb6d748cefc9470c2c66e061549a59a072ce3/src/prepare.c)、[取消测试](https://github.com/pgbouncer/pgbouncer/blob/ac3bb6d748cefc9470c2c66e061549a59a072ce3/test/test_cancel.py)

Veilway 的一个本地 TCP 连接应绑定一个固定上游会话，不做事务池、语句池或自动重试。这样无需复刻 PgBouncer 的 prepared statement 虚拟化和会话重分配；直接透传可以保留数据库原生会话状态。这个取舍来自 Veilway 的目标，不是 PgBouncer 的通用推荐。

仍必须吸收两个边界：协议消息可以跨多次 TCP read，不能假设一次 read 就是一条消息；PG cancel 必须到达原查询所在的真实后端，不能重新进行一轮 DNS/host-list 负载均衡。[已合并 PR #1446](https://github.com/pgbouncer/pgbouncer/pull/1446)、[issue #1702 与后续修复提案](https://github.com/pgbouncer/pgbouncer/issues/1702)

### 3.4 Envoy：TCP 会话日志不依赖 SQL 解析

TCP proxy 分别在上游连接成功、周期刷新和连接结束时生成 access log。日志读取独立 stream information；周期统计还会保存双向字节计数快照。它是“先观察连接、以后再选择应用协议观察”的直接参照。[实现](https://github.com/envoyproxy/envoy/blob/fdd02e6b8cbc7fe7e0b6c628e87623a8cb09da50/source/common/tcp_proxy/tcp_proxy.cc#L1506)、[关闭日志](https://github.com/envoyproxy/envoy/blob/fdd02e6b8cbc7fe7e0b6c628e87623a8cb09da50/source/common/tcp_proxy/tcp_proxy.cc#L371)、[配置契约](https://github.com/envoyproxy/envoy/blob/fdd02e6b8cbc7fe7e0b6c628e87623a8cb09da50/api/envoy/extensions/filters/network/tcp_proxy/v3/tcp_proxy.proto#L229)

Veilway 可以采用相似的会话事件和字节/时间统计，但不需要引入 Envoy 的整个 filter、xDS 或扩展框架。MySQL、SMTP 等服务端先发 greeting 的协议，也不能采用“等待客户端数据才拨上游”的通用懒连接策略。[Envoy 对 server-first 协议的说明](https://www.envoyproxy.io/docs/envoy/v1.37.8/api-v3/extensions/filters/network/tcp_proxy/v3/tcp_proxy.proto)

### 3.5 Agent Vault：类型化 HTTP 认证与可丢日志的边界

其 `ProxyEvent` 设计为元数据，不包含 header 值、body 或 query；request log 的 `Record/Sink` 与代理执行隔离。batch sink 使用有界队列，队满丢弃并记录计数/告警，提交失败记错而不自动重试。**这是可丢的观测日志设计，不能据此承诺完整、安全事件审计。** [事件定义](https://github.com/Infisical/agent-vault/blob/16ec8d5a5db38be9d2c77fe9c19c7fd7125246ba/internal/brokercore/logging.go)、[Sink](https://github.com/Infisical/agent-vault/blob/16ec8d5a5db38be9d2c77fe9c19c7fd7125246ba/internal/requestlog/sink.go)、[batch sink](https://github.com/Infisical/agent-vault/blob/16ec8d5a5db38be9d2c77fe9c19c7fd7125246ba/internal/requestlog/batch_sink.go)

Veilway 首期应使用类型化 `Bearer/Header/Query/Basic` 注入，而非把任意占位符替换当成所有认证的共同方案。Basic 的 base64 包装就会改变字符串替换边界。HTTP 负响应、body 和 `Content-Length` 一致性也需要单独测试，而不能只测试 200 成功响应。[issue #440](https://github.com/Infisical/agent-vault/issues/440)、[issue #362](https://github.com/Infisical/agent-vault/issues/362)

## 4. 已核实的 issue/PR 与对应验收用例

状态核对时间：2026-11-18。关闭 issue 不代表已有发布修复；是否合并及是否进入发布版本分别说明。

| 一手材料 | 核实状态与事实 | 对 Veilway 的影响 |
| --- | --- | --- |
| [Warpgate PR #2789](https://github.com/warp-tech/warpgate/pull/2789) | 已合并；角色分配撤销/到期后关闭已准入会话，变更触发加 5 秒扫描，支持跨节点关闭。 | 共享撤回、设备撤销、成员移出、凭据/配置失效都应调用与准入一致的会话复核；事件通知加有界兜底复核，避免漏事件形成永久有效隧道。 |
| [Warpgate PR #2624](https://github.com/warp-tech/warpgate/pull/2624) | 已合并；修复握手 username 中 ticket secret 和 `mysql_clear_password` auth response 被日志记录。 | 首期即禁止原始握手包、认证响应及带凭据字段的 `Debug` 输出；元数据日志采用字段白名单。 |
| [PgBouncer PR #1446](https://github.com/pgbouncer/pgbouncer/pull/1446) | 已合并；中间代理拆分 login packet 导致失败，修复为等待完整包或使用已有缓冲。 | 握手测试必须主动分片、合并包、跨 TLS read 边界；测试不能只依赖直连 Docker 的常见 read 形态。 |
| [PgBouncer PR #1555](https://github.com/pgbouncer/pgbouncer/pull/1555) | 已合并，NEWS 列入 1.26.0；批量 `Parse/Close` 无 `Sync` 时，跳过/伪造响应导致响应顺序错误。 | 首期不做 prepared statement 虚拟化；将来加入审计观察器也不修改/伪造响应顺序，必须覆盖 pipeline、Close、错误后 Sync 恢复。 |
| [PgBouncer issue #1702](https://github.com/pgbouncer/pgbouncer/issues/1702)、[PR #1703](https://github.com/pgbouncer/pgbouncer/pull/1703)、[PR #1710](https://github.com/pgbouncer/pgbouncer/pull/1710) | issue 已关闭；维护讨论说明合并相关提案到 #1703。查询时 #1703 与 #1710 都仍未合并，不能标记“已发布修复”。报告的问题是 host-list 再选择使 cancel 发往另一后端。 | 会话保存实际后端地址与取消路由；验证双后端、DNS 变化、应用配置变化时，旧会话取消仍发往原后端。 |
| [Agent Vault issue #440](https://github.com/Infisical/agent-vault/issues/440) | 仍 open；报告占位符不能替换 Basic base64 内 token，类型化 Basic 配置可以工作。未由本项目复现。 | 建模 Basic 为用户名/密码注入，测试冒号、非 ASCII 与二进制编码边界，不靠通用字符串替换。 |
| [Agent Vault issue #362](https://github.com/Infisical/agent-vault/issues/362) | 仍 open；报告替换服务的 401 body 丢失而 `Content-Length` 保留。未由本项目复现，不据此断言当前固定提交存在该 bug。 | 加入 401/403/429/5xx、分块响应、空 body、有 body、截断连接的 HTTP 语义回归。 |

Secretless v2.0.0 的变更记录还给出直接安全教训：未匹配 HTTP service 的请求改为 403，避免成为开放代理；HTTP 注入默认强制 TLS；非 loopback 监听增加警告。Veilway 应从第一版就明确目标绑定、默认拒绝以及本地免密端口的进程信任边界。[固定版本 CHANGELOG](https://github.com/cyberark/secretless-broker/blob/23b436dc098a4ba2641882cdcad3879dbce54d10/CHANGELOG.md#200---2026-07-15)

## 5. 审计现在做什么，以后怎样加入

以下是 Veilway 的建议，不是把某个项目功能清单当作产品需求。

### 5.1 首期范围

| 记录 | 首期建议 | 能回答的问题 |
| --- | --- | --- |
| 控制面事件 | 保留应用/凭据/共享/设备的创建、修改、停用、撤销和操作者元数据；不含秘密内容 | 谁改变了访问边界。 |
| 会话准入、认证失败、建立、关闭 | 保留 `session_id`、执行用户/设备、资源所有者、使用来源、共享空间上下文、应用、配置版本、所用凭据引用及版本、目标/路由身份、时间、阶段错误码、关闭原因、双向字节数 | 谁在何时通过哪个应用建立了连接，为什么失败或被断开。 |
| SQL/Redis 命令/HTTP body/结果正文 | 不解析、不复制到日志、不持久化 | 首期不承诺逐语句行为追溯、影响行数或结果级审计。 |
| 高频流量统计 | 可聚合；若采用有损队列，显式提供丢弃计数 | 容量、故障和用量排查；不冒充完整审计。 |

上下文在准入时冻结用于归因；冻结的上下文不能代替持续授权检查。共享撤回和设备撤销等仍需中止活跃会话。共享空间为空应明确表示个人使用，不能因为数据库账号相同就丢失用户/空间归因。

首期锁定的是服务端配置的连接目标、路由和代理注入凭据。上游账号/ACL 决定业务权限；固定目标不自动意味着固定后续角色、数据库或所有会话状态。纯转发不拦截 `SET ROLE`、换库、重认证等协议行为，不能把它描述成已执行这些限制。首期也不承诺未经测试的“全部 TCP 协议支持”或“全 ORM 透明”。

事件持久化失败策略需按事件单独定义。建议变更安全边界的控制面操作与安全事件写入共同成功，首期持久化会话建立记录后才交付可用连接；关闭记录失败不能阻止实际断流。进程崩溃时未闭合会话应标为“结束状态未知/异常终止”，不能伪造成功关闭。周期指标可以采用可丢模式。这些是设计建议，需要在实现验收中验证。

### 5.2 现在只保留四个边界

1. **稳定的会话上下文。** `session_id` 贯穿准入、拨号、握手、转发、吊销和关闭；请求 ID 与会话 ID 分开。凭据只记录引用和版本，不记录材料或可复用认证响应。
2. **已认证双向流的交接点。** 协议模块完成握手，连同尚未消费的缓冲字节交给转发层；保留 TLS 解密后的两方向边界。协议错误、取消和关闭有确定所有者，不能把已读缓冲丢在被释放的握手器里。
3. **可选择的观察位置。** 以后在解密后的协议流中增加每协议的帧观察器；关闭观察时不实例化解析器、不复制正文、不建立正文队列。初期不建动态插件框架，也不以未来 SQL 审计为理由让每条连接先解析全部消息。
4. **独立的事件输出。** 会话生命周期事件与将来的语句事件分开建模。不要把长连接硬塞进旧的“一次 MCP Invocation 对应一条 execution_log”模型；正文保留策略、脱敏、存储和访问权限以后独立增加。

### 5.3 哪些可以后加，哪些必须现在实现

| 能力 | 是否可推迟 | 原因 |
| --- | --- | --- |
| SQL/命令摘要、正文存储、检索 UI | 可以 | 不影响 secretless 建连与原生会话；但未来会有逐协议开发、隐私和存储成本。 |
| Prepared statement 的 SQL 与执行参数关联 | 可以随语句审计加入 | 需要连接内状态、ID/portal 映射及生命周期处理，不能从字节计数恢复。 |
| 精确耗时、成功失败、影响行数 | 可以随深度审计加入 | 需要请求/响应关联；仅看到请求并不等于知道执行成功。 |
| 应用层禁止多语句、禁止换库、禁止重认证、结果脱敏 | 若首期不提供，可推迟；若承诺提供，就不能推迟相应的帧检查/重写 | 纯字节透传不执行这些策略。MySQL 握手清位也不能阻止后续 `COM_SET_OPTION` 开启多语句。[协议说明](https://dev.mysql.com/doc/c-api/8.0/en/mysql-set-server-option.html) |
| 完整认证状态机、两侧 TLS/序号处理、缓冲交接 | 现在实现 | 没有这些边界，连接本身不能正确或可靠建立；与是否做审计无关。 |
| PG 独立取消连接、活跃连接撤权 | 现在实现 | 它们是连接生命周期与授权正确性，不能被“以后审计”替代。[PG 取消协议](https://www.postgresql.org/docs/current/protocol-flow.html#PROTOCOL-FLOW-CANCELING-REQUESTS) |

“后期好加”的准确含义是：可在协议模块、事件存储和 UI 中分步增加，不必重写身份、网络路由与隧道架构；不意味着将来能用一个 `on_bytes()` 回调完成完整 SQL 审计，也不能追溯补录首期没有采集的正文。

## 6. 建议的实施验证顺序

1. 先做一条 MySQL 的原生客户端完整链路：本地端口、WSS、准入、上游 TLS/认证、无字段转换、撤权断流、会话元数据。
2. 使用原生驱动验证预编译、多结果集、事务、BLOB/大包、连接重置和异常断开；不把 Warpgate 的“支持 MySQL”当作这些用例已被覆盖。
3. HTTP 采用独立请求引擎，验证类型化认证注入、固定目标、防 SSRF、重定向、负响应与流式 body。HTTP 请求边界天然存在，不需要套用 TCP 的“首包注入后全部透传”。
4. 扩展 PG 时先覆盖普通握手、SCRAM、SSL/GSS 首包、独立 cancel、分片/合并与 pipeline；保持连接到固定上游会话，不加池化。
5. 只有出现明确需求时，再单独立项语句审计；其验收必须包括 prepared statements、错误后恢复、队列满、日志写失败、性能与正文访问权限。

以上顺序的目标是缩小第一版需要证明的行为集合。不开语句审计可以减少首期工作，但不能删除已经承诺的认证、会话隔离、目标约束和实时撤权。

## 7. 内网跨机器 HTTPS

一手文档核对日期为 2026-11-19。

- **Caddy** 可以用内置私有 CA 为内网主机名或 IP 自动签发并续期证书。每台客户端的浏览器或运行时都要信任对应的根证书。反向代理支持 WebSocket 升级并转发双向数据流。 [自动 HTTPS](https://caddyserver.com/docs/automatic-https#local-https) · [反向代理](https://caddyserver.com/docs/caddyfile/directives/reverse_proxy)
- **Tailscale Serve** 为 tailnet 的 `*.ts.net` 主机名申请公信证书，在 HTTPS 入口转发至本机回环 HTTP。服务访问受 tailnet 规则约束。签发证书会把主机名写入公开证书透明度日志，访问仍限于 tailnet。 [Docker 私网部署](https://tailscale.com/docs/solutions/host-private-server-docker) · [HTTPS 证书与名称披露](https://tailscale.com/docs/how-to/set-up-https-certificates)
- **Portainer CE** 的 Docker 安装默认在 `9443` 提供 HTTPS，启动时生成自签名证书，并支持换成部署方提供的完整证书链。明文 HTTP 端口 `9000` 需要另行发布。 [Linux Docker 安装](https://docs.portainer.io/start/install-ce/server/docker/linux) · [配置自己的证书](https://docs.portainer.io/advanced/ssl)

Veilway 可沿用由反向代理管理证书的部署方式。单机开发使用回环 HTTP，跨机器使用 HTTPS。没有公网域名的内网可选择 Caddy 私有 CA，已有团队私网可评估 Tailscale Serve。证书或地址的选择仍需在第二台机器验证浏览器登录、Agent 配对和 WSS 隧道。 [运行说明](84-native-connection-operations.md)
