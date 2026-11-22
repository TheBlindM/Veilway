# 连接与认证代理重构任务计划

日期：2026-11-18。状态：**核心原生连接已实现，交付验收尚未完成**。

来源：[架构方案](80-connection-proxy-refactoring-plan.md)、[开源调研](81-connection-proxy-open-source-research.md)、[实施规格](82-connection-proxy-spec.md)。用户已确认任务粒度、blocking edges、主验证边界与范围，选择沿用本地 Markdown。任务状态记录在各自的本地票据中。01–15 已完成，16 和 17 待交付环境验收。

## 1. ask-matt 路由与状态

当前方向已有设计和源码依据，适用 `to-spec → to-tickets`，无需重新进行一轮访谈，也无需把整个项目交给 wayfinder。实现按票进入独立的新会话；计划生成不运行 implement、不提交或部署代码。

- 规格使用当前领域语义，明确连接会话与 Agent/MCP/Invocation 的区别。
- 每张票是一个可演示的窄路径，包含用户入口、所需配置/存储、数据路径、记录/错误反馈及验证。
- 主验证边界是“本地客户端 → 实际启动的网关 → 受控真实上游”。UI 测试验证同一条路径的配置、共享、撤权和记录，不按内部模块分别宣布功能完成。
- 不要求兼容旧系统。每次替换同步清理相应旧路径；如果某个跨模块改动无法让中间步骤保持 green，应在实现前提出有明确影响范围的 integration-branch 例外，而非默认给所有票套兼容层。
- 正文审计后置；会话/控制面元数据随连接路径一起交付，不另建“以后补授权/以后补安全”的基础设施阶段。

## 2. 逐票拆分

以下拆分已确认，当前实施状态以各票据为准。“Blocked by”只列直接阻塞，不重复罗列传递依赖。

| 编号 | 任务 | Blocked by | 可演示的结果 |
| --- | --- | --- | --- |
| 01 | [个人 MySQL 应用通过 CLI 无密连接](../.scratch/connection-proxy/issues/01-personal-mysql-tunnel.md) | 无 | 开发者创建个人 MySQL 应用，配对账号设备，从 CLI 打开本地回环端口并用原生 mysql 客户端执行查询。贯穿应用配置、服务端授权、WSS、上游认证、转发和最小会话记录，作为后续功能的完整起点。 |
| 02 | [MySQL 原生驱动、会话与复杂握手可用](../.scratch/connection-proxy/issues/02-mysql-native-clients.md) | 01 | 开发者可使用实际 Python/Node 驱动与 ORM，在同一连接执行事务、预编译语句和大结果集，不再因字段翻译或握手差异失败。 |
| 03 | [共享应用发现、连接与来源归因](../.scratch/connection-proxy/issues/03-shared-application-access.md) | 01 | 所有者把同一应用共享到多个空间，成员在既有设备的统一列表中发现并连接；应用去重且每条连接有明确的个人或共享来源。 |
| 04 | [撤权、轮换和配置变更终止活跃连接](../.scratch/connection-proxy/issues/04-revoke-active-connections.md) | 03 | 负责人在控制台撤销设备、成员或共享，或让应用/凭据失效后，依赖这些条件的连接会终止；建连中的连接不能越过撤权窗口。 |
| 05 | [Agent 通过 MCP 打开、查询和关闭本地端口](../.scratch/connection-proxy/issues/05-mcp-tunnel-lifecycle.md) | 03 | Agent 从统一应用列表选择目标，通过本地 MCP 接入端按需打开并管理端口，直接获得无真实密码的连接参数，无需手工常驻 CLI。 |
| 06 | [控制台查看访问记录与安全事件](../.scratch/connection-proxy/issues/06-connection-records-ui.md) | 03 | 用户和负责人能在控制台解释谁通过何种来源使用应用、连接是否成功和为何断开，同时清楚看到首期没有采集 SQL 正文。 |
| 07 | [经 HTTP CONNECT 或 SOCKS5 访问内网应用](../.scratch/connection-proxy/issues/07-proxy-route-access.md) | 01 | 应用维护者配置 HTTP/SOCKS5 代理与信任材料，开发者通过原来的本地连接参数访问内网 MySQL，并获得明确的目标和连接错误。 |
| 08 | [经 SSH 跳板和组合路由连接应用](../.scratch/connection-proxy/issues/08-ssh-jump-access.md) | 07 | 维护者配置固定主机指纹与凭据的 SSH 跳板，开发者通过单跳、多跳及需要的代理组合访问目标应用。 |
| 09 | [维护者限制连接并发、空闲和会话寿命](../.scratch/connection-proxy/issues/09-connection-budgets.md) | 04 | 维护者为应用配置连接预算，用户达到限额或超时后得到明确反馈，单个客户端不会耗尽网关资源。 |
| 10 | [通过统一 HTTP 引擎访问 API 和流式响应](../.scratch/connection-proxy/issues/10-http-streaming-access.md) | 05 | 用户选择 HTTP 应用并获得本地 URL，使用 curl 或 SDK 访问被批准的 API；网关逐请求注入凭据并正确转发文件和错误响应。 |
| 11 | [HTTP Basic、私有信任和 mTLS 应用可用](../.scratch/connection-proxy/issues/11-http-basic-mtls.md) | 04, 10 | 维护者通过配置接入使用 Basic Auth、私有 CA 或客户端证书的企业 HTTP 服务，成员继续使用无真实凭据的本地 URL。 |
| 12 | [Redis 原生 RESP2/RESP3 无密连接](../.scratch/connection-proxy/issues/12-redis-native-access.md) | 04, 05 | 开发者配置 Redis 应用，通过本地端口使用常规客户端执行命令、pipeline 和数据库选择，密码仅在网关认证阶段使用。 |
| 13 | [PostgreSQL 原生会话、认证和数据传输](../.scratch/connection-proxy/issues/13-postgres-native-access.md) | 04, 05 | 开发者创建 PG 应用，通过本地端口使用 psql 与实际驱动，执行事务、扩展查询和 COPY，字段与会话交给原生协议处理。 |
| 14 | [PG 取消请求准确到达原查询后端](../.scratch/connection-proxy/issues/14-postgres-cancellation.md) | 13 | 用户用 psql 取消或驱动超时取消长查询，Veilway 在独立连接上把取消发往原会话后端，不误取消其他查询。 |
| 15 | [SSH exec 使用新的受控会话路径](../.scratch/connection-proxy/issues/15-ssh-exec-access.md) | 05, 09 | 用户配置并共享 SSH 应用，Agent 经网关执行命令并获得输出和退出状态，秘密不进入本地或旧插件执行器。 |
| 16 | [另一台电脑通过可信 TLS 配对并访问网关](../.scratch/connection-proxy/issues/16-trusted-remote-access.md) | 05 | 小团队把网关部署在另一台可达机器上，成员在不持有上游秘密的情况下完成可信配对和加密访问，开发用回环入口不成为公网明文入口。 |
| 17 | [空卷 Docker 交付并完成旧架构清理](../.scratch/connection-proxy/issues/17-fresh-docker-delivery.md) | 02, 06, 08, 11, 12, 14, 15, 16 | 一台只有 Docker 的部署机器能完成首次启动、个人/共享应用配置、成员远程接入和撤权；代码与当前说明只保留已经交付的新路径。 |

任务正文每票一个文件，包含验收清单、验证方式、范围及规格验收编号，避免一个实现会话需要重读整段对话。正式票据已放入本地 issues 目录，每票包含当前状态；该目录按仓库现有约定被 Git 忽略，本地发布不等于已提交 Git。

## 3. 依赖图

```mermaid
flowchart TD
    T01["01 个人 MySQL"] --> T02["02 原生驱动/复杂握手"]
    T01 --> T03["03 共享与来源"]
    T03 --> T04["04 实时失效"]
    T03 --> T05["05 MCP 端口管理"]
    T03 --> T06["06 记录界面"]
    T01 --> T07["07 CONNECT/SOCKS5"]
    T07 --> T08["08 SSH 跳板"]
    T04 --> T09["09 连接预算"]
    T05 --> T10["10 HTTP 流式访问"]
    T10 --> T11["11 Basic/mTLS"]
    T04 --> T11
    T05 --> T12["12 Redis"]
    T04 --> T12
    T05 --> T13["13 PG 会话"]
    T04 --> T13
    T13 --> T14["14 PG cancel"]
    T05 --> T15["15 SSH exec"]
    T09 --> T15
    T05 --> T16["16 可信远程接入"]
    T02 --> T17["17 空卷 Docker 交付/清理"]
    T06 --> T17
    T08 --> T17
    T11 --> T17
    T12 --> T17
    T14 --> T17
    T15 --> T17
    T16 --> T17
```

依赖满足表示技术上可开始，不表示自动并行调度或自动创建新聊天。手工领取时按 blockers-first 处理；每张票先核对 blocker 的验收记录，不只看编号顺序。

## 4. 建议执行顺序与交付门槛

1. **首先 01。** 真实客户端完成个人 MySQL 的创建、认证、查询和关闭。此前不先批量建设所有协议或新插件框架。
2. **优先完成 MySQL 可用性与团队闭环。** 02、03 后推进 04、05、06；09 限额与 16 远程信任接入形成小团队使用门槛。前面的开发可验证不等于已经可以公开部署。
3. **网络与协议扩展按需要领取。** 07 → 08 补内网路由；05 后可推进 10；04 和 05 均完成后可分别推进 11、12、13 → 14（11 还依赖 10）。代码区域冲突时串行处理，不因 DAG 可并行就强行同时修改共享入口。
4. **SSH exec 复用已完成的授权/生命周期。** 15 不承担数据库通用代握，也不顺带扩展终端和文件传输。
5. **最后 17。** 所有声明支持的协议、远程接入、撤权、预算和记录通过空卷 Docker 演练后，才作为这轮完整重构的交付出口。

PG 在 14 完成前不声明完整交付。HTTP 的回显处理必须在 10 确定支持契约；不能仅因 200 响应可用就宣布流式 HTTP 完成。全部协议在正式交付前回归统一的授权、路由、预算与撤权，不以单一连接成功替代支持矩阵。

## 5. 每票执行约定

- 领取前只读取对应规格、票据、相关 ADR 和 blocker 结果，在新的实现会话中开展；不要把 17 张票一次交给同一个 implement。
- 先写能证明本票外部行为的失败测试，再做最小实现与必要重构；错误和时序用例尽量沿同一外部边界验证。
- 开源实现使用固定提交作参照；把相关实际 issue 转成验收用例，复制代码前核对具体文件许可。
- 协议矩阵记录实际数据库、驱动、ORM、认证和 TLS 版本。临时无法验证的组合不能写成已支持。
- 完成时记录所跑检查、真实演示、已知限制以及删除的旧路径；按实现流程做 Standards + Spec 审查。
- 不在实施之外自动清空当前数据、发布版本或部署。测试使用独立的受控上游与空数据卷。

## 6. 当前仍需在对应票内落定的工程选择

| 选择 | 落定位置 | 不阻塞本轮计划生成的原因 |
| --- | --- | --- |
| 首批真实业务数据库、驱动、ORM 版本 | 01/02；Redis/PG 各自票 | 已确定验证方式，未验证组合不公开支持。 |
| 官方连接器模块具体形状与旧插件清理边界 | 01，新 ADR；各替换票 | 用户允许重构，不需保持旧 RPC，但不能无依据删除无关功能。 |
| 连接限额、空闲/寿命默认值 | 09 | 验收行为已确定，默认值由实际资源预算决定。 |
| HTTP 回显处理的编码/压缩/流式契约 | 10 | 它是本票交付门槛，不能推迟到正文审计。 |
| 远程 TLS 引导及内网信任流程 | 16 | 单独用户路径验证，不把本机开发入口冒充远程可用。 |
| 秒级失效目标 | 04，健康测试环境 5 秒内 | 计划已确认；实施票记录真实测量条件与结果。 |

## 7. 确认记录与当前领取入口

2026-11-18，用户确认：采用当前 17 票拆分、依赖、验收边界与范围；本地 Markdown 跟踪；AGENTS.md 作为工程技能入口，保留默认状态标签。

任务状态与逐票结果见 [本地 issues 目录](../.scratch/connection-proxy/issues/)。五类原生入口已通过本地真实网关和受控真实上游的主路径验证。当前清理移除了旧单次 SQL、Redis、SSH、HTTP 官方应用执行路径和旧直达代理入口。第三方插件与固定动作保留。

第 16 票仍需第二台独立机器进行可信 TLS 配对和连接。第 17 票的 Linux 镜像、Docker 空卷启动、容器重建和共享 HTTP 已通过，完整交付仍依赖跨机器接入和剩余测试门禁。协议支持矩阵与复验命令见 [运行与验收记录](84-native-connection-operations.md)。

规格入口为 [本地 spec](../.scratch/connection-proxy/spec.md)，权威正文是 [实施规格](82-connection-proxy-spec.md)。正文审计后置、访问元数据、完整客户端验证边界与其他已确认范围保持一致。

## 8. 工程技能配置

- [AGENTS.md](../AGENTS.md)：工程技能入口。
- [Issue tracker](agents/issue-tracker.md)：本地 Markdown 的规格入口、逐票文件、依赖与领取规则。
- [Triage labels](agents/triage-labels.md)：五个默认角色，生成并批准的票无需额外 triage。
- [Domain docs](agents/domain.md)：沿用单一 CONTEXT 与 ADR 布局，明确术语及决策冲突处理。

任务按依赖逐票推进，验收结果记录在对应票内。
