# Agent Session audience 与入口 scope 实施合同

> PostgreSQL 控制面存储相关段落已过时，见 [ADR-0023](adr/0023-sqlite-storage-and-proxy-boundary.md)。当前只维护 SQLite；旧 PostgreSQL 迁移、测试和部署记录不是当前支持承诺或待办。上游 PostgreSQL 应用代理不受影响。

日期：2026-10-09。状态：**本地实现与验收完成**。本文记录本切片的接口与迁移合同；
数据库、HTTP、服务端配置与前端已接线，仓库矩阵及冻结源码的统一出口已通过。
实际证据见[仓库](31-agent-session-persistence-verification.md)、
[浏览器](32-agent-session-web-verification.md)与[传输层](33-agent-session-transport-verification.md)。
原始范围与完成状态仍以[原生连接运行说明](84-native-connection-operations.md)和
[原生连接运行说明](84-native-connection-operations.md)检查点 27 为准，不由本合同缩小。首次全量的预检超时
仍按原始证据保留，重跑通过不代表其根因已经修复。

本切片为现有 opaque Agent Session 增加固定 audience、封闭入口 scope、
client key 签发上限和一致的入口验证。它不完成 D-002 的 JWT/OIDC、
DPoP/mTLS、发送方 proof/replay，也不提供逐工具 scope 或幂等执行保证。

## 1. 权限与签发合同

### 固定 audience

- 服务端配置 `VEILWAY_AGENT_AUDIENCE`，例如 `https://veilway.example.com`。
  生产缺配置或配置非法时拒绝启动。
- 校验 URL 结构，禁止 userinfo、query、fragment；保留原字符串并逐字比较。
  HTTP 仅允许显式 `VEILWAY_DEV_MODE`、字面 loopback audience 与 loopback 监听。
- audience 不得由 Host、Forwarded、请求 URL 或交换请求推导。
  交换请求的 audience 只是待验证的声明，必须同时匹配服务器与来源 key。
- `--migrate` 保持独立于运行时身份配置，不要求 audience，也不联系身份服务。

### 封闭入口 scope

| scope | 允许进入的入口 | 进入后的业务授权 |
|---|---|---|
| `mcp:access` | 当前 MCP POST 与 GET/SSE | Direct/Discovery 工具与资源继续按现有 Capability 逐次授权 |
| `proxy:access` | `/proxy/{slug}/{*path}` | 继续校验原有规则、资源约束及审批等要求 |

这两个 scope 不表达只读、业务动作类别或逐工具白名单。具有入口 scope
不能绕过 Capability。使用封闭枚举及精确集合比较，不用任意 tool glob
证明权限包含关系；未知、重复、空 scope 集合均拒绝。

### Key ceiling 与 TTL

- Key ceiling 包含固定 audience、允许 scope 集合、最长 session TTL，
  并保留 workspace 与可选 Agent binding。创建 key 必须显式提交 scopes
  和 TTL 上限，audience 由可信服务器配置赋值。
- 交换 scope 必须是来源 key scope 的非空子集。
- 轮换从事务锁定的旧 key 完整继承 ceiling，不允许轮换请求扩大权限。
- 服务器 TTL 默认上限为 30 分钟，可配置范围为 1–60 分钟，
  绝对上限为 60 分钟；key 上限不得超过服务器上限。
- 交换省略 TTL 时取 `min(30 分钟, key 上限, server 上限)`；
  显式负数、零及超限值拒绝，取消现有静默 clamp。
  服务器上限调整作用于新签发，不重新计算已签发会话的到期时间。

## 2. 交换 API

继续使用 `POST /api/v1/sessions` 与 client-key Bearer，采用以下请求：

```json
{
  "workspace_slug": "demo",
  "agent_name": "coder",
  "run_id": "run-123",
  "audience": "https://veilway.example.com",
  "scopes": ["mcp:access"],
  "ttl_minutes": 15
}
```

响应保留 `session_id`、`session_token`、`expires_at`，增加
`token_type: "Bearer"`、实际 `audience`、实际 `scopes` 和 `expires_in`。
缺少 audience/scopes 的旧请求有意失败，不隐式授予全部 scope。
这仍是 Veilway 的 opaque session 交换接口，不宣称兼容 OAuth token exchange
或已经交付 JWT。

## 3. 仓储事务与共同鉴权入口

仓储签发方法接收“签发请求 + 可信签发策略”，在现有来源 key 写锁事务内
重新验证 key、workspace、Agent binding、audience、scope 子集与 TTL。
HTTP 层提前查询不能替代事务内复检。仓储使用当前时间生成
`created_at` / `expires_at`；请求不能决定 status 或 revoked_at。
写入 session、来源 key ID 与 last_used 在同一事务提交，继续保持交换与
轮换/撤销之间的串行化承诺。

验证结果为 `ValidatedSession { principal, audience, scopes }`，入口通过
独立的 `SessionRequirement { expected_audience, required_scope }` 表达要求。
**不修改 `Principal` 或 `PluginInvocationContext` 的序列化结构**；
`Principal` 已进入插件 RPC wire，本切片不改变该协议。

- MCP POST 与 GET 共用验证路径，均要求 `mcp:access`。
- Proxy 在查询规则、解析凭据或接触上游之前要求 `proxy:access`。
- SSE 初次连接、每次目录事件及周期检查都调用同一验证路径，并核对原
  session ID；验证错误立即结束流，不发送目录通知。另设已知 expiry
  的截止计时，使空闲流在原会话期限截止。
- 不允许只检查 expiry/revocation 的旧路径继续作为 HTTP 鉴权结果。
- 数据解析失败、缺策略、未知 scope、非 Active status 均失败关闭。
  内部受信任 `create_session` 也必须显式携带 audience/scopes 并验证
  时间边界，不能通过缺字段获得权限。

撤销阻止后续验证，不追溯取消已获准开始的业务操作，也不承诺远端操作回滚。

## 4. 明确撤销旧数据的迁移

使用 SQLite `0015_agent_session_scope.sql` 与 PostgreSQL `0005_agent_session_scope.sql`。
旧记录没有可证明的 audience/ceiling，不能自动回填为全部权限。

1. 停止旧 gateway 后再迁移，不支持旧二进制滚动共存。
2. 保留 key ID/hash/binding/时间和 session 来源关系；撤销缺 ceiling 的
   旧活跃 key，以及迁移前所有 active session。已经 expired/revoked 的
   历史记录保持原样。
3. 历史策略列可为空，公共列表明确显示“需重新创建”；新创建接口禁止空策略。
   管理员创建新 key，Agent 按新合同重新交换。
4. 再次执行 migrate 不得撤销升级后创建的新 key/session。

`client_key_contract.rs` 的升级 fixture 使用旧版真实迁移和明确的旧 schema SQL
种子准备历史数据，再通过公开仓储验证升级行为：旧 key 拒绝，新显式 key
可交换，重开数据库与再次迁移后仍有效。具体执行证据见[仓储验收](31-agent-session-persistence-verification.md)。

普通 1 小时 session fixture 已调整为显式 scope 与 15 分钟期限；专门验证
60 分钟的用例显式配置 60 分钟 ceiling，不能为保留旧 fixture 而放宽默认值。
旧 schema 中到期/撤销记录的历史时间保持原意。

## 5. 实施顺序与公共验证 seam

以下是按公开接口组织的验证顺序，具体红绿与执行结果以上述验收记录为准，
不能仅由此清单推断通过。SQLite 与真实 PostgreSQL 复用仓储契约。

1. 仓储签发：MCP-only key 成功签发同 scope 的 session；请求增加 proxy
   scope 被拒绝且没有可鉴权 session。随后覆盖错误 audience、TTL 越界、
   未知/重复/空 scope。
2. 仓储生命周期：轮换精确继承 ceiling；撤销/轮换与并发交换保持串行化，
   不出现凭过期快照扩大权限的签发。
3. HTTP 创建 key → 交换 → MCP/proxy：错误 audience 或缺入口 scope 在
   POST/GET/proxy 均失败，真实上游 fixture 观测零请求；具有入口 scope
   但缺 Capability 仍拒绝业务调用。
4. SSE：目录事件发送前再次验权；撤销后结束且不再通知；过期 session
   不能建立或继续保持流。
5. 迁移与重开：旧 key/session 拒绝，历史与来源保留；新记录在重新打开
   数据库及再次 migrate 后仍有效。
6. 启动与插件 wire：缺失/非法 audience 启动失败，HTTP 开发例外不能用于
   对外监听；迁移命令仍独立于身份配置；伪造 Host/Forwarded 不改变验证目标；
   既有插件公开 RPC fixture 的 `Principal` JSON 不变。

## 6. 模块边界

| 分工 | 实施文件范围 | 责任 |
|---|---|---|
| Domain / persistence | `crates/veilway-domain/src/session.rs`、`lib.rs`；`crates/veilway-persistence/src/store.rs`、双数据库迁移与仓储契约 | 封闭 scope、ceiling、ValidatedSession、原子签发与历史解析 |
| Transport | `crates/veilway-transport/src/auth.rs`、`admin.rs`、`state.rs`、`mcp_route.rs`、`proxy_route.rs` | DTO、共同验证入口、SSE 和 HTTP 合同 |
| Server / UI / documentation | `crates/veilway-server/src/config.rs`、`main.rs`、启动测试；`web/src/lib/api.ts`、`web/src/features/workspaces/ClientKeysCard.vue`；环境示例、ADR、迁移说明 | 可信配置、显式 key ceiling 输入与展示、兼容性说明 |

原始 D-002 的 JWT/OIDC 与发送方 proof/replay 仍独立开放；本文件不替代
完成账本，也不将尚未执行的验证或真实生产部署视为完成。
