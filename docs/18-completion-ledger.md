# 完整实施完成账本

审计日期：2026-10-09（Asia/Shanghai）。本账本按 [原始任务计划](04-task-plan.md)
P0–P8、全部出口条件和决策记录审计；后续局部检查点不缩小原始目标。
状态为静态源码检查与已有验收记录的结论，**不代表本次重新运行了全部测试**。
并行实施后必须按实际证据更新对应行，不能由某个切片通过推断整阶段完成。

状态：**已证实** = 已有实现及对应测试/验收记录；**部分** = 有实现但仍缺要求；
**未实现** = 当前未找到必要实现或交付物；**外部验收** = 必须在对应真实环境取得证据；
**不纳入当前范围** = 用户明确决定不做，保留历史与设计参考，不能当作已实现或待办。
“已证实”只关闭该行列明的范围，不消除全局生产与发布出口。

## 最优先缺口与依赖

1. 生产身份：启动门禁、key 生命周期、管理员 OIDC 本地闭环已有证据；Agent短JWT/DPoP与参考CLI已通过检查点28统一出口及本地TLS双网关验证；继续外部IdP、多角色、OAuth客户端与生产密钥/数据库运维。
2. 双数据库已接入；继续统一业务 API 契约、远程 CI 与生产部署矩阵。
3. 配额与 policy version；proxy 已执行静态审批拒绝，完整审批/幂等状态机已由 [ADR-0016](adr/0016-no-unified-approval-idempotency.md) 决定不纳入当前范围。[分钟配额合同](39-capability-quota-plan.md)与[ADR-0008](adr/0008-capability-minute-quota.md)只记录下一切片设计，配额尚未实现。
4. 管理资源 API 与 UI、审计分页筛选、metrics/Dashboard、主题/权限/过期状态。
5. MCP 协商及协议会话已交付单消息 tools 范围；继续 batch/OAuth客户端、progress/status resource、contract 生命周期、业务分页与 agent eval。
6. DNS/出站策略、动态凭据 lease、MySQL/Redis 生命周期与 cluster；native capability 独立闭环。
7. 正式产品镜像、migration job、rootless/profile/供应链/真实 Infisical、运维演练。
8. 全新环境复现 format/lint/unit/integration/browser E2E/security，完成发布回滚与轮换演练。

## P0：工程基线与决策

| 编号 | 状态 | 来源、当前证据 | 下一项 / 缺口 |
|---|---|---|---|
| P0-01 | 未实现 | 原计划 §4 Phase 0；现有 `docs/04-task-plan.md` 自述为 shared map | 建立最终 tracker/tickets/依赖/完成证据；未见 labels 或初始化记录 |
| P0-02 | 部分 | Rust/Vue workspace、`Makefile`、`.github/workflows/check.yml`；[Web 基础验收](21-web-foundation-verification.md)、[交付验收](22-startup-and-delivery-verification.md) | 本地 gate 与 Linux 镜像已验证；远程 CI 尚未运行 |
| P0-03 | 部分 | `docs/adr/0001-*`、`0002-*` | 为 D-001…010 定稿 ADR/owner/验证方式/未决假设 |
| P0-04 | 已证实 | [威胁模型](25-threat-model.md)：资产/主体、9 信任流、22 条不变量到具名测试、8 攻击路径与 owner/验收出口 | 模型记录残余风险；不等于 P8 安全缺口已修复 |
| P0-05 | 部分 | `veilway-plugin` Manifest/schema；`web/src/lib/api.ts` 手写 DTO | OpenAPI/MCP contract 生成策略、DTO/domain 边界及漂移检查 |
| P0-06 | 部分 | ADR-0002；`docs/07-plugin-architecture.md` §11 | PLUG-D-001…008 逐项正式决策，记录实现偏差 |

出口：工作区已可开发；全新机器空服务/SPA 启动与全部 blocking decisions 的 owner、验证方式和默认答案尚未共同证明。

## P1：控制面与存储

| 编号 | 状态 | 来源、当前证据 | 下一项 / 缺口 |
|---|---|---|---|
| P1-01 | 部分 | 生产管理员配置失败关闭、health/readiness、真实 SIGTERM、一次性 migrate，见[验收](22-startup-and-delivery-verification.md) | 完整生产配置矩阵、服务依赖故障与长调用 shutdown 仍需覆盖 |
| P1-02 | 部分 | `veilway-persistence/migrations/0001_init.sql` 及后续 migrations | policy_version；统一 connector/credential-ref 管理模型或正式决定特定实体覆盖关系 |
| P1-03 | 已证实 | 共享 `DatabaseStore` / SQLx Any、SQLite 历史迁移与独立 PG migrations、真实 PostgreSQL 仓库/并发契约，见[验收](20-postgres-verification.md) | TLS/HA/备份恢复与多实例运行不由本适配器验收证明 |
| P1-04 | 部分 | transport RequestId/安全路由模板Trace/error envelope；main JSON tracing；[回调日志不泄露验证](29-admin-oidc-transport-verification.md) | metrics exporter、counter/histogram 与 correlation 验收 |
| P1-05 | 已证实 | `/app/web/dist` 产品镜像、导航 fallback、未知 API/缺失资源 404、目录外 symlink 拒绝；[验收](22-startup-and-delivery-verification.md) | 静态目录须部署为可信不可变内容 |

出口：health/error 已有测试；生产迁移、trace/metrics、发布路径的整体集成证据未齐。

## P2：身份与策略

| 编号 | 状态 | 来源、当前证据 | 下一项 / 缺口 |
|---|---|---|---|
| P2-01 | 部分 | [OIDC HTTP](29-admin-oidc-transport-verification.md)、[提供器](26-oidc-provider-verification.md)、[数据库](27-admin-identity-store-verification.md)、[浏览器](28-admin-oidc-web-verification.md)：Code+PKCE、issuer/sub映射、持久cookie/撤销/CSRF、身份审计与故障门控；bootstrap独立门禁 | 外部IdP/HTTPS/反代及轮换演练、workspace角色/Groups仍未完成 |
| P2-02 | 已证实（受控短JWT/DPoP） | [ADR-0007](adr/0007-agent-jwt-dpop.md)、[仓库](35-agent-jwt-dpop-persistence-verification.md)、[身份/客户端](36-agent-jwt-dpop-identity-verification.md)、[HTTP](37-agent-jwt-dpop-transport-verification.md)、[Web/启动](38-agent-jwt-dpop-web-startup-verification.md)：短JWT创建/验证/期限/撤销、完整audience/scope/grant校验、预绑定DPoP与共享数据库重放防护；检查点28统一出口及SQLite/真实PG双网关TLS通过 | 仅关闭ADR选择的受控客户端路线；OAuth discovery/通用MCP兼容留在P4，Agent OIDC为另一路径，生产密钥/多主机时钟/HA运维仍独立验收 |
| P2-03 | 部分（分钟配额已证实） | [配额合同](39-capability-quota-plan.md)、[仓库](40-capability-quota-persistence-verification.md)、[管理界面](41-capability-quota-web-verification.md)、[执行入口](42-capability-quota-transport-verification.md)：MCP/proxy固定分钟准入、两库并发/故障/升级和真实浏览器/TLS双网关闭环；检查点29统一出口通过 | 完整approval状态机、policy版本及剩余并发/撤销治理仍未完成；不能由本切片关闭整个P2-03 |
| P2-04 | 已证实 | [key 生命周期](23-client-key-verification.md)：metadata 列表、原子轮换、幂等撤销及关联 session 失效；SQLite/PG 并发、UI 与真实服务 Chromium 闭环 | 升级先停旧服务并迁移，管理员重建 key，Agent 再交换新 session，见[签发策略迁移](31-agent-session-persistence-verification.md)；不承诺取消在途调用 |
| P2-05 | 部分（撤销验收中） | deny-by-default及capability表；[撤销合同](adr/0009-capability-revocation.md)与[公开红绿/MCP回归](45-capability-revocation-transport-verification.md)，原子目标审计已接线 | 撤销的完整两库矩阵/统一出口进行中；policy versioning/publish和其余变更治理仍未实现 |

出口：受控JWT/DPoP的创建、验证、到期、撤销、audience/scope与重放已通过检查点28分层及统一验收；多角色/外部身份部署、quota/approval/policy version使整个Phase 2仍未完成。

## P3A：插件

| 编号 | 状态 | 来源、当前证据 | 下一项 / 缺口 |
|---|---|---|---|
| P3A-01 | 部分 | `veilway-plugin/src/lib.rs`、manifest/conformance tests | 当前 Manifest 只有 actions/packs，resource/prompt contract 与交付边界需实现/正式决策 |
| P3A-02 | 部分 | 包准入与真实 OCI signed catalog、独立 trust、刷新失败关闭及安装闭环；[OCI 验收](19-oci-catalog-verification.md) | 外部漏洞库扫描、私有 HTTPS 认证与目录回滚防护 |
| P3A-03 | 外部验收 | `process_host.rs`、`runtime_preflight.rs`；`docs/11,15,16-*` | rootless/Podman 成功内核矩阵、自定义 profile、正式 Linux plugin artifact、启动波动根因 |
| P3A-04 | 部分 | server plugin_broker、Plugin RPC continuation、secret tests | connector-specific response schema、日志/artifact non-leak 验证矩阵 |
| P3A-05 | 部分 | PluginRegistry 生命周期/恢复；HTTP lifecycle tests | 完整 uninstall 操作及 provenance/撤销语义；不可将安装当授权 |
| P3A-06 | 已证实 | `veilway-mcp/tests/plugin_gateway.rs`；server discovery tests | 持续保留禁用/解绑后 call-time 拒绝与 cache invalidation 回归 |
| P3A-07 | 已证实 | plugin upgrade/rollback/drain/diff tests；HTTP upgrade tests | 生产高并发长调用/事件流负载由 P8 验收 |
| P3A-08 | 部分 | 独立 SDK、`plugins/github/tests/runtime.rs`；server normal dependency tree 记录 | 整理无需重编译 Core 的正式包发布/安装演练与完整 conformance 矩阵 |

出口：核心 SDK 独立、绑定授权、崩溃隔离与回滚已有证据；正式分发安装、secret/log/artifact 及部署隔离矩阵仍缺。rootful 非 root 容器不能冒充 rootless daemon。

## P3：凭据与代理

| 编号 | 状态 | 来源、当前证据 | 下一项 / 缺口 |
|---|---|---|---|
| P3-01 | 已证实 | `veilway-credential` Env/Vault；rotation、reflection tests；计划 §21/22 | 保留只执行业务操作、raw secret 不跨 Plugin RPC 的边界 |
| P3-01a | 部分 | `infisical_provider.rs`、provider/Redis Agent tests；`docs/17-*` | 实际部署、更多 workload identity、动态签发/续租/撤销；缓存 TTL 不等于动态 lease |
| P3-02 | 部分 | `veilway-proxy/src/lib.rs` plan/forward；proxy_flow tests | DNS rebinding、解析地址检查/连接绑定、编码路径 corpus |
| P3-03 | 部分 | admin 允许固定 http(s) origin；无任意 CONNECT | metadata/private-range 策略、显式可信私网 allowlist；目前没有解析 IP 策略 |
| P3-04 | 部分 | provider 实际 credential reflection 拒绝、proxy sanitizer 回归 | 日志捕获、header 注入、编码/错误/redirect 完整矩阵 |
| P3-05 | 部分 | audit 记录 status/latency/bytes | metrics counter/histogram、上游错误和拒绝原因聚合 |

出口：mock upstream secretless 闭环成立；完整 SSRF/DNS/审批/日志证据仍阻塞。

## P4：MCP

| 编号 | 状态 | 来源、当前证据 | 下一项 / 缺口 |
|---|---|---|---|
| P4-01 | 部分 | [MCP协商](24-mcp-negotiation-verification.md)：initialize/两版tools/协议会话/取消隔离；[DPoP HTTP](37-agent-jwt-dpop-transport-verification.md)增加Host/Origin、可信外部path与SSE DB时间边界 | March batch、OAuth资源发现、通用客户端兼容、完整协议矩阵与HA仍缺；受控DPoP profile不等于通用MCP客户端认证兼容 |
| P4-02 | 部分 | catalog/schema/pack、plugin compatibility tests | 正式 contract 发布/弃用操作、additive/breaking 兼容规则与旧版生命周期 |
| P4-03 | 已证实 | customer/orders/cache/deploy 固定 action 与 Manifest | 高风险 action 的审批/补偿不纳入当前范围（[ADR-0016](adr/0016-no-unified-approval-idempotency.md)）；继续依赖能力授权与上游权限 |
| P4-04 | 部分 | Direct/Discovery packs、catalog filtering tests | tool-count 与真实 agent 选工具评估；阈值治理 |
| P4-05 | 部分 | schema/resource checks、HMAC tools-list cursor tests | orders 等业务列表 cursor/filter/session 绑定闭环 |
| P4-06 | 部分 | projector/sanitizer、cancel/timeout tests；`docs/13-*` | progress token、安全阶段通知、status resource、PII profiles |
| P4-07 | 不纳入当前范围 | gateway 仅 `APPROVAL_REQUIRED` 静态拒绝；Manifest 的 idempotency 只是声明元数据 | 用户 2026-10-19 决定不实现统一审批/幂等/补偿状态机，见 [ADR-0016](adr/0016-no-unified-approval-idempotency.md)；不表示已实现 |
| P4-08 | 部分 | domain AuditEvent、provenance、request/run/session | HTTP request ID/invocation 统一关联与适用 token/model usage |
| P4-09 | 部分 | tracer_bullet/discovery/plugin_gateway/HTTP security tests | 真实 agent eval、prompt injection 行为、分页/取消兼容矩阵；审批/幂等不纳入当前范围（[ADR-0016](adr/0016-no-unified-approval-idempotency.md)） |

出口：Direct/Discovery授权、结果投影与受控JWT/DPoP入口已有局部证据；完整协议协商/OAuth客户端、progress与agent eval仍阻塞；审批/幂等不纳入当前范围（[ADR-0016](adr/0016-no-unified-approval-idempotency.md)）。

## P5：MySQL

| 编号 | 状态 | 来源、当前证据 | 下一项 / 缺口 |
|---|---|---|---|
| P5-01 | 未实现 | `veilway-mysql/src/executor.rs` 使用静态引用，每次建连/关闭 | 动态只读账号 lease、到期/撤销与连接生命周期 manager |
| P5-02 | 部分 | `plugins/mysql` 固定参数化 read action；Agent tests | session-scoped native capability 独立实现/验收；不能开放任意 SQL 取代 |
| P5-03 | 部分 | 固定 view/columns/filter、read-only txn、rows/bytes/30s timeout | workspace/主体连接数上限、session 撤销停止在途连接 |
| P5-04 | 部分 | 通用 invocation audit | query fingerprint、view/table scope、row count 的脱敏审计 |

出口：固定 read plan、静态密码轮换/账号撤权已有真实 MySQL 8.4.11 证据；动态账号到期、session 撤销断连和其他版本/native 客户端未完成。

## P6：Redis

| 编号 | 状态 | 来源、当前证据 | 下一项 / 缺口 |
|---|---|---|---|
| P6-01 | 部分 | `redis_protocol.rs` ACL、namespace、固定 GET；真实 Redis 记录 | TTL 上限与写/list 契约 |
| P6-02 | 部分 | `plugins/redis/src/main.rs` 仅 GET | 固定 set/list 仍未实现；不能再以 approval/幂等为前置（[ADR-0016](adr/0016-no-unified-approval-idempotency.md)），若开放须单独定义重试与结果未知边界，并保留禁止任意命令 |
| P6-03 | 部分 | 通用 tool/latency/bytes audit | namespace、command class 专用字段与值内容排除验证 |
| P6-04 | 部分 | 认证/TLS/timeout/撤权 Agent tests | cluster MOVED/ASK、安全重连、session 过期/撤销与在途连接矩阵 |

出口：只读 GET namespace/secret 边界有证据；cluster、TTL、完整连接撤销和固定写/list 未齐。

## P7：管理 UI

| 编号 | 状态 | 来源、当前证据 | 下一项 / 缺口 |
|---|---|---|---|
| P7-01 | 部分 | Vue shell/router、light/dark/system semantic tokens、响应式导航、全局 auth-expired；[Web 基础验收](21-web-foundation-verification.md) | OIDC/过期/退出已补齐并真实浏览器验证（见28）；server-state composables与完整全局错误体系仍需后续 |
| P7-02 | 已证实 | `web/src/components/base/` 已齐 Button/Input/Textarea/Switch/Checkbox/Card/Modal/Popover/Segmented/Tag/Pagination/Skeleton/ColorPicker；Vue 与真实 Chromium 键盘/焦点测试，见 [Web 基础验收](21-web-foundation-verification.md) | 更多 feature 使用这些组件时继续验证组合状态；未宣称完整 P7 已完成 |
| P7-03 | 未实现 | router 无 Dashboard；无 metrics API | 并发、成功率、模型/token、延迟图表与实时刷新 |
| P7-04 | 未实现 | router/API 无 Accounts | 凭据引用/OAuth 状态、套餐、quota、并发、权重/代理绑定 |
| P7-05 | 部分 | [key页面](23-client-key-verification.md)、[JWT/DPoP界面](38-agent-jwt-dpop-web-startup-verification.md)：列表/公钥预绑定/轮换/撤销、一次性明文、入口scope/TTL、历史重建提示与真实Rust服务验收 | Groups、业务配额与usage仍缺 |
| P7-06 | 部分 | UsagePage 固定最近 100 条；audit API 仅 limit | 服务端 cursor/filter、分页、阶段耗时/model/token 详情 |
| P7-07 | 部分 | workspace ProxyRulesCard；`/settings` 外观选择与持久化已验证 | 代理节点/健康探针、系统参数、危险操作确认尚未完成 |
| P7-08 | 部分 | PluginsPage catalog/lifecycle/diff/health | Manifest-driven generic config schema form、完整错误/权限状态；JSON textarea 不等于 schema form |
| P7-09 | 部分 | 51 Vue/API + 17 fixture Chromium，另3项真实Rust服务Chromium覆盖DPoP key绑定/生命周期、OIDC及共享能力配额；[Web验收](41-capability-quota-web-verification.md) | 其余feature七类状态、composable、完整业务E2E与a11y矩阵仍需完成 |

出口：完整资源 CRUD/撤销状态、无 secret 明文、窄屏与键盘验收尚未共同成立。不能用尚无 API 的静态假页面冒充 Dashboard/Accounts 完成。

## P8：安全与发布

| 编号 | 状态 | 来源、当前证据 | 下一项 / 缺口 |
|---|---|---|---|
| P8-01 | 部分 | 授权/secret/cursor/redirect 回归 | audience/replay/DNS/日志捕获与撤销竞态 corpus |
| P8-02 | 部分 | MCP schema/conformance | OpenAPI、前后端 DTO drift、分页/错误/版本矩阵 |
| P8-03 | 部分 | 真实 PostgreSQL 已验证；mock Vault/upstream、Redis/MySQL fixture/真实记录；CI 单列 PG job | 远程 CI 和完整真实服务矩阵仍需独立验收 |
| P8-04 | 部分 | timeout/crash/cancel/container recovery | 并发负载、quota、慢上游、撤销中连接、broker/audit 不可用策略和测试 |
| P8-05 | 部分 | 固定基础镜像 digest、产品 Docker/compose、migration job、UID 10001/只读运行、health/readiness/SPA/SIGTERM smoke通过 | 生产 egress allowlist、根less/profile、发布和回滚演练仍开放 |
| P8-06 | 未实现 | 目前仅专题验收文档 | release/backup/restore/rotation/90-day retention/delete/incident runbook 与演练 |
| P8-07 | 部分 | 签名/digest/SBOM、隔离/升级/rollback/secret tests | 外部漏洞扫描、rootless/profile、发布兼容矩阵 |

出口：CI format/lint/unit/integration/e2e/security、单端口产品镜像、发布回滚与 rotation 演练尚未共同完成。

## 决策账本

| 决策 | 来源 | 状态 / 下一项 |
|---|---|---|
| D-001 | 任务计划 §2 | [ADR-0003](adr/0003-postgres-and-sqlite-persistence.md) 已接受双数据库/独立迁移；生产 TLS/运维选择仍待验证 |
| D-002 | 任务计划 §2 | [ADR-0007](adr/0007-agent-jwt-dpop.md) Accepted：选择原计划允许的audience-bound短JWT路线并强制DPoP；检查点28分层、双网关TLS与统一出口通过；Agent OIDC不是该“或”选择的额外前置条件，通用OAuth客户端仍独立开放 |
| D-005 | 任务计划 §2；[ADR-0005](adr/0005-administrator-oidc.md) | 管理员 OIDC/映射/会话/CSRF/前端闭环已验证；独立bootstrap兼容，外部IdP部署仍待验收 |
| D-003 | 任务计划 §2 | Env/Vault/Infisical 有；动态 lease/workload identity 选择与验收 |
| D-004 | 任务计划 §2；ADR-0001 | fixed MCP/HTTPS 已确定；native 独立 capability 后续仍为总目标 |
| D-006 | 任务计划 §2 | workspace 基线有；管理身份 workspace 授权、复合 FK/查询/迁移矩阵 |
| D-007 | 任务计划 §2 | Vue Composition API 已采用；query composable/取消/重试/expired 策略 |
| D-008 | 任务计划 §2 | 90 天保留/删除/导出未实现；Agent audit仍日志后返回；管理audit已前置失败关闭、完成失败保留已提交结果，两秒deadline，见29 |
| D-009 | 任务计划 §2 | 单端口 `/app/web/dist` 镜像交付与 static 边界已验证；[交付验收](22-startup-and-delivery-verification.md) |
| D-010 | ADR-0002 | accepted；out-of-process 已实现，生产验收见 P3A/P8 |
| MCP-D-001 | MCP 设计 §11 | HTTP/SSE 有；单消息 negotiation/fallback 已验证；batch/完整协议矩阵与 stdio 决策仍缺 |
| MCP-D-002、003 | MCP 设计 §11 | catalog/部分版本检查有；publish/deprecate/additive/breaking 生命周期 |
| MCP-D-004 | MCP 设计 §11 | opaque resource URI/read authorization 未实现 |
| MCP-D-005、006 | MCP 设计 §11 | 不纳入当前范围：统一审批/幂等/补偿状态机由 [ADR-0016](adr/0016-no-unified-approval-idempotency.md) 决定不做；设计保留为参考 |
| MCP-D-007 | MCP 设计 §11 | prompts 延后建议需明确 accepted 范围，不可标已实现 |
| MCP-D-008 | MCP 设计 §11 | cancel 有；progress/status resource/long-task model 未齐 |
| MCP-D-009 | MCP 设计 §11 | 表中应用 action in-process 建议与 ADR-0002 冲突；明确只有 Core action 可 in-process |
| MCP-D-010、011 | MCP 设计 §11 | Direct/Discovery 有；补工具密度/agent eval |
| PLUG-D-001…005、007、008 | 插件架构 §11 | 实现大体符合；正式 accepted 决策/证据与 OCI/rootless/镜像差距 |
| PLUG-D-006 | 插件架构 §11 | schema-driven generic config UI 尚缺 |

## 首批 tickets 与依赖证据

| Ticket | 状态 / 缺口 | 对应任务 |
|---|---|---|
| T-001 | 部分：workspace、CI 定义/统一命令已有；远程 CI 与最终 tracker 出口仍缺 | P0-01/02 |
| T-002 | 部分：配置/API/SPA 产品镜像已验收，metrics 等仍缺 | P1-01/04/05 |
| T-003 | 部分：SQLite/PG 共享存储已验收，完整实体/生产 DB 运维仍缺 | P1-02/03、D-001 |
| T-004 | 部分：管理员OIDC与受控Agent JWT/DPoP已有本地证据；检查点28统一出口通过，外部身份部署、完整角色权限仍缺 | P2-01/02 |
| T-005 | 部分：deny及固定分钟quota已通过检查点29；revoke正在检查点30验收，approval/version仍缺 | P2-03/05 |
| T-006 | 已证实：key 列表/创建/hash/原子轮换撤销及派生 session 失效闭环 | P2-04 |
| T-007 | 已证实：credential seam/mock | P3-01 |
| T-008 | 部分：proxy 有，DNS/SSRF/approval 缺 | P3-02/03/04 |
| T-009 | 部分：单消息MCP协商、Host/Origin与DPoP入口已有局部证据；完整协议/通用客户端/OAuth资源发现仍缺 | P4-01 |
| T-010 | 已证实：固定 read action | P4-03 |
| T-010a | 部分：catalog 有，发布/弃用完整兼容缺 | P4-02 |
| T-010b | 部分：projection/cancel 有，progress/业务分页缺 | P4-05/06 |
| T-010c | 不纳入当前范围：见 [ADR-0016](adr/0016-no-unified-approval-idempotency.md) | P4-07 |
| T-010d | 部分：协议回归有，agent eval 缺 | P4-09 |
| T-010e | 部分：pack/filter 有，工具密度评估缺 | P4-04 |
| T-010f | 已证实：受控 Discovery | P3A-06/P4-04 |
| T-011 | 部分：shell/主题、OIDC登录/恢复/退出/CSRF已验证；server-state与完整管理UX待补 | P7-01 |
| T-012 | 部分：key 生命周期已交付，Accounts/Groups/配额缺 | P7-04/05 |
| T-013 | 部分：audit table 有，分页/filter 缺 | P7-06 |
| T-014 | 未实现：Dashboard/metrics | P7-03 |
| T-015 | 部分：fixed MySQL 有，lease/native spike 缺 | P5 |
| T-016 | 部分：安全回归有，完整 corpus 缺 | P8-01 |
| T-017 | 部分：产品 Docker 与 migration/smoke 已验收，生产 rollout/egress 仍缺 | P8-05 |
| PLUG-001/002/005/006/007/009/010 | 主要功能已有测试；完整矩阵见 P3A 各行 | P3A |
| PLUG-003 | 部分：artifact pull 与 OCI catalog 已验证，外部漏洞库仍缺 | P3A-02 |
| PLUG-004 | 外部验收：rootless/profile/正式产物与启动波动 | P3A-03 |
| PLUG-008 | 部分：管理 UI 有，config schema/完整 UX 缺 | P7-08/09 |

MCP 专项 tickets 的未闭环：MCP-002 完整协议兼容（单消息协商已验收）、MCP-006 progress/业务分页、MCP-007 resources、
MCP-009 完整发布/弃用兼容、MCP-010 agent eval、MCP-011 tool-count eval；MCP-008 approval/idempotency 不纳入当前范围（[ADR-0016](adr/0016-no-unified-approval-idempotency.md)）。
MCP-001/003/004/005/012 的主要代码与回归已存在，仍受相关全局安全出口约束。

## README 与外部验收

README 仅列实现切片，已明确链接本完整账本。验收以本账本与原始计划共同为准，不把后续连接器短清单当作全部剩余工作。

真实环境待办：rootless Docker/Podman 内核/恢复、自定义 seccomp/AppArmor、正式 Linux 插件镜像、
其他 MySQL/MariaDB/native client、Infisical 真实部署与更多身份、动态账号续租撤销；
实际断电/owner 状态丢失/永久 daemon 故障、远端 SSH SIGKILL 不得由本地 fixture 关闭。
保留 `docs/10-plugin-runtime-startup-diagnostics.md` 的启动波动和 russh future-incompatibility。

每项更新必须附：实现文件、可复现命令、实际结果、测试层级（单元/协议 fixture/浏览器/真实服务）、
残留边界。所有文档路径中的 crate 名均位于仓库 `crates/`；不把默认 ignored 测试当作已执行。

## 2026-10-09 Web 基础进展

本次只将 P7-02 标为已证实，并更新 P7-01/07/09 的实际进展。
ESLint、TypeScript、16 Vue/API 单测、7 真实 Chromium 交互测试与生产构建通过；
亮/暗主题和 375px 页面已查看截图。测试使用 HTTP fixtures 验证浏览器行为，
不替代完整 Rust/数据库/管理员身份端到端验收。详情与命令见 [Web 基础验收](21-web-foundation-verification.md)。

## 2026-10-09 身份生命周期与 MCP 进展

本次关闭 P2-04 与 P0-04 的交付范围，更新 P4-01、P7-05/09 与对应 tickets。
Key 的 HTTP、SQLite/真实 PostgreSQL并发与迁移、19 Vue/API、10 fixture Chromium 和
1 项真实 Rust 服务 Chromium 均有独立证据；MCP 协商/会话/取消的局部回归与独立复核也已完成。
最终全工作区验证记录统一放在任务计划检查点 25；未把局部完成当作整体目标已完成。


## 2026-10-09 管理员 OIDC 进展

本次更新 P2-01、P1-04、P7-01、D-005/D-008 和对应 tickets 的实际进展，保留部分状态。
[提供器](26-oidc-provider-verification.md)、[双数据库身份仓库](27-admin-identity-store-verification.md)、
[真实浏览器](28-admin-oidc-web-verification.md)与 [HTTP/审计故障](29-admin-oidc-transport-verification.md)
分别记录24、17、31/15/2、真实PG故障6项证据。威胁模型新增I-18/I-19。
管理身份仍只有显式平台管理员；外部IdP/TLS/多角色与Agent audience/scope/proof/replay并未关闭。
统一工作区最终 **358 passed、0 failed、38 ignored**；格式、全 targets 严格 Clippy 与最新服务二进制的两项真实浏览器回归通过。首轮全量发现的容器锁竞态已诊断修复，11 项恢复回归与两项真实 Docker 验收通过；完整证据见任务计划检查点26和[容器恢复记录](15-container-recovery-verification.md)。本轮产品镜像和远程CI尚未执行，整体目标保持未完成。

## 2026-10-09 Agent Session 签发与入口权限进展

本次更新 P2-02、P7-05/09、D-002 和 T-004/T-009 的实际进展，相关未完成状态保留。
固定 audience、入口 scope、key ceiling、TTL、迁移及 UI 已完成本地闭环；证据见
[仓库](31-agent-session-persistence-verification.md)、[Web](32-agent-session-web-verification.md)
和 [HTTP](33-agent-session-transport-verification.md)，威胁模型新增 I-20。

最终冻结源码全工作区 **377 passed、0 failed、44 ignored**，格式、严格 Clippy、最小
credential 构建和正常服务依赖检查通过。另有真实 PostgreSQL 11 项、39 Web 单测、
16 fixture Chromium 及最新服务的 2 项真实 Chromium 证据；两类测试容器无残留。
首次全量的一次 runtime 预检超时未能在 50 次单项及 10 次整套对照中复现，最终全量
重跑通过；不宣称根因已修复，详见 [启动调查](10-plugin-runtime-startup-diagnostics.md)。

检查点 27 记录全部出口及限制。本轮没有重建镜像或执行远程 CI，整体目标仍未完成。
[下一切片 JWT/DPoP 合同](34-agent-jwt-dpop-plan.md)包含可运行客户端和跨实例防重放，
该句记录检查点27结束时状态；其后JWT/DPoP已在检查点28完成本地统一验收，证据见35–38和下节。

## 2026-10-09 受控Agent JWT/DPoP进展

本次将P2-02按 [ADR-0007](adr/0007-agent-jwt-dpop.md) 的受控短JWT/DPoP范围标为已证实，
更新D-002、P7-05/09与对应tickets；整个Phase 2和P0–P8目标继续保持未完成。
[仓库](35-agent-jwt-dpop-persistence-verification.md)、[身份/客户端](36-agent-jwt-dpop-identity-verification.md)、
[HTTP](37-agent-jwt-dpop-transport-verification.md)与[Web/启动](38-agent-jwt-dpop-web-startup-verification.md)
分别保存实际命令、测试层级、首次失败和修复边界。

冻结源码的统一工作区回归退出0，78个suite合计 **414 passed、0 failed、57 ignored**。
格式、全targets严格Clippy、credential无默认feature构建与server正常依赖树检查通过；
正常依赖不含Plugin SDK、应用插件或`opensrv-mysql`测试库。另有SQLite/真实PG各12项
仓库合同的分批证据、29项identity回归、4项Node客户端、40项Web单测、16项fixture Chromium；
最终二进制通过2项真实Rust/SQLite Chromium和SQLite/PG两种TLS双网关闭环。
这些分层统计与工作区统计存在重叠，不相加作为独立测试总数；默认ignored不当作实跑。
两类测试容器标签均无残留；完整统一出口见任务计划检查点28。

首次失败仍保留：PG升级fixture的NAME类型索引断言、identity URI字符/显式null校验，
以及server OCI启动fixture遗漏必填issuer，均有原始日志及对应修复复跑。
bootstrap超长凭据输入边界和CLI URI/nonce缓存也保留实际红绿记录。
检查点27的runtime预检波动根因仍未确认；本轮最终工作区未失败，不据此声称该历史问题已修复。
上游russh future-incompatibility提示继续保留。

同主机TLS双进程不证明生产跨主机时钟或HA；可靠提交时间水位不覆盖未观测/未提交跳变。
DPoP不提供业务exactly-once或在途副作用撤回；通用OAuth/MCP兼容、生产密钥管理/容量/部署、
完整角色和审批治理仍独立验收。本轮未重建产品镜像、未执行远程CI。
下一切片 [Capability分钟配额](39-capability-quota-plan.md) 与
[ADR-0008](adr/0008-capability-minute-quota.md) 在检查点28结束时仅为已冻结设计。
其后检查点29已完成实现和本地统一验收；不以历史计划句替代当前验收状态。

## 2026-10-09 Capability固定分钟配额进展

P2-03中的固定分钟配额切片已证实：数据库时间下的稳定grant选择、共享原子消费、
失败关闭、审批/静态拒绝不扣额和准入后失败不退款已接入MCP/proxy。
SQLite8项与真实PG10项仓库合同、MCP6项（含显式PG取消）、管理API2项、proxy15项均通过。
Web51项单测、17项fixture Chromium及最新Rust二进制的3项真实Chromium通过；
两种数据库各自的TLS双Rust进程竞赛均为3次成功、5次限流，上游增量3。

冻结源码统一回归为79个suite、**432 passed、0 failed、69 ignored**，exit0。
格式、严格Clippy、最小credential构建、server正常依赖和CI YAML格式检查通过。
各层统计重叠，不相加；默认ignored不代表执行。两类自有测试容器标签均无残留。
证据、首轮失败和修复见 [39–42入口](39-capability-quota-plan.md) 与任务计划检查点29。

检查点29结束时，完整审批、policy版本和撤销仍未实现；生产吞吐、混版部署、远程CI及镜像重建不在本轮验收范围。
既有runtime预检波动和russh兼容性提示保留。下一切片依照 [生命周期计划](43-capability-lifecycle-plan.md)
及 [ADR-0009](adr/0009-capability-revocation.md) 实现幂等撤销；整体P0–P8目标继续进行。


## 2026-10-13：工作区凭证切片

[55 工作区凭证规范](55-workspace-credentials-spec.md)的实现与相关验证已完成，
包括工作区独立加密实体、引用复用/轮换/删除保护、管理员受审计查看、Agent MCP 只写托管及元数据
发现、控制台操作和跨工作区防护。证据与部署密钥要求见 [56](56-workspace-credentials-verification.md)。

这不关闭整份 P0–P8 计划，也不宣称全工作区门禁通过：两轮全量停在同一容器恢复 fixture
超时，单独运行该组通过，根因仍开放；具体命令及数量在 56 中逐项记录。

## 2026-10-19：SSH 连接变更提案

工作区共享首版保留的 Editor 连接变更提案 / Owner 审批缺口已实现，见
[64 连接变更提案](64-ssh-connection-change-proposals.md)。Editor 提交的主机、端口、账号、
凭证引用、认证与路由在批准前不改变当前连接；Owner 批准时在同一事务校验基线并应用，
随后进入待复核并执行真实连接检测。沿用当前应用凭证的申请允许提交，引入其他凭证时必须
由申请人持有材料；平台管理员不绕过工作区成员校验。

验证为全工作区 582 项中 501 项运行通过、81 项按仓库约定 ignored；新增持久化合同 3 项、
Local HTTP 端到端 1 项；Web 82 项、类型检查、生产构建、ESLint、Prettier 与严格 Clippy
通过；SQLite 0029 在现有数据库副本及本机服务升级成功。

该切片不关闭整份 P0–P8：生产身份/外部 IdP、动态凭据、真实
rootless/供应链、远程 CI 与生产发布运维等仍然开放；统一审批/幂等状态机已由
[ADR-0016](adr/0016-no-unified-approval-idempotency.md) 决定不纳入当前范围。

## 2026-10-19：审批/幂等状态机不纳入当前范围

用户决定不在 Veilway 内重复实现 Agent 侧已有的操作确认，也不做网关侧幂等/去重状态机。
[ADR-0016](adr/0016-no-unified-approval-idempotency.md) 将 P4-07、MCP-D-005/006、MCP-008、
T-010c 整体移出当前范围：不新增审批/幂等表或页面，不生成幂等键，不做结果重放和补偿状态机。

现有 `Capability.approval_required` 只是命中即拒绝的静态门禁，不是可批准的流程；审计、能力授权、
配额和撤销要求不变。该决定接受“不承诺 at-most-once / exactly-once”的残余风险，重复调用安全由
Agent 客户端/框架和上游系统负责。Redis 固定写/list 与 MySQL 写操作仍未实现；未来开放时必须重新
评估重试与结果未知语义，不能把本决策当作写操作已获准上线。
