# Client key 生命周期验证

> PostgreSQL 控制面存储相关段落已过时，见 [ADR-0023](adr/0023-sqlite-storage-and-proxy-boundary.md)。当前只维护 SQLite；旧 PostgreSQL 迁移、测试和部署记录不是当前支持承诺或待办。上游 PostgreSQL 应用代理不受影响。

日期：2026-10-09。对应 P2-04 与 P7-05 的 key 生命周期部分。决策与升级要求见
[ADR-0004](adr/0004-client-key-lifecycle.md)。Groups、quota 和生产管理员 OIDC 仍开放。

## 后端与数据库

管理 API 提供 metadata 列表、原子轮换和幂等撤销；API 响应统一带 `Cache-Control: no-store`。
列表不包含明文或 hash。创建/轮换的一次性明文仅在成功响应中返回；label 限制为非空、
最多 128 bytes 且无控制字符，Agent 绑定必须属于同 workspace。轮换沿用锁内读取的作用域和 label，
产生新 ID；旧 ID 再次撤销不会触及替换 key。

SQLite 和 PostgreSQL 都先以 UPDATE 获得来源 key 的数据库写锁，随后在一个事务中
完成签发 session 或轮换/撤销。签发时重新检查 key、Agent 和 workspace；`last_used_at`
与 session 一同提交。撤销同时失效该 key 派生的活动 session，其他 key、workspace 和受信任
内部 session 保持独立。替换插入失败会回滚整个事务，并发轮换仅一次成功。

新增 SQLite `0013_client_key_sessions.sql` 与 PostgreSQL `0003_client_key_sessions.sql`，
保留既有迁移不变，新增 session 来源外键与索引。迁移一次性撤销无法追溯来源的旧 active session，
已 expired/revoked 的历史不变；重复 migrate 不影响之后创建的合法 session。
升级必须 **停止旧 gateway → 备份 → migrate → 启动新 gateway**，Agent 再次交换 key。
旧二进制不知道新来源字段，不能与新版本安全滚动共存。撤销保证后续鉴权拒绝，不承诺中止已在途操作。

### 已执行检查

- HTTP 红绿：原列表 405、轮换/撤销 404、跨 workspace Agent 创建竟返回 201、凭据响应缺少 no-store；对应修复后 5 项公开 HTTP 生命周期测试通过。
- SQLite 文件数据库 4 项公共 repository 契约通过，涵盖两个独立连接池并发交换与 revoke/rotate、双轮换、插入失败回滚、精确隔离、Agent 绑定与旧 schema 迁移。
- 同一 4 项契约在独立真实 PostgreSQL 容器通过；每项 fixture 自动清理，仅访问本次临时数据库。
- 独立代码复核检查事务、作用域写入谓词、来源关联、旧错误绑定拒绝及迁移边界，未发现阻断问题。
- 所有源冻结后的全工作区验证：299 passed、23 ignored，format/全 targets strict Clippy/credential 无 HTTP feature 构建通过。此计数涵盖其他模块，不与上面的定向计数相加。

```sh
cargo test -p veilway-transport --test http_api client_key_lifecycle --locked
cargo test -p veilway-persistence --test client_key_contract --locked
cargo test -p veilway-persistence --test client_key_contract --locked -- --ignored --test-threads=1
```

## 真实服务浏览器闭环

`make live-browser-check` 构建 Rust server 与生产 SPA，并通过独立 Playwright 配置运行
`web/tests/live/client-keys.spec.ts`。它创建随机管理员凭据、临时 SQLite 与独立 loopback server，
清空继承的应用配置，先验证自有 token 再创建测试数据；退出时关闭子进程并清理临时目录。
不接受外部服务地址或数据库配置，不使用 API route fixture，不记录 trace/video/screenshot。

1 项 Chromium 验收已通过：真实登录、绑定 Agent 创建 key、交换并调用 MCP、页面轮换后旧 key/旧
session 均 401、新 key 可调用、reload 后明文不再出现、页面撤销后新 key/新 session 均 401。
初次运行因测试使用精确 label 匹配忽略必填标记而超时；改用页面公开的 textbox accessible name
后通过，没有为此修改产品代码。此证据只关闭 key 生命周期的全链路，不代表全部业务已完成浏览器验收。

## 前端

2026-10-09，工作区详情页使用独立的 `ClientKeysCard`，接入以下管理 API：

- `GET /api/v1/workspaces/{slug}/client-keys`：只显示 id、label、Agent 绑定和创建、使用、撤销时间。
- 现有 create API：可选绑定工作区 Agent，成功后仅在当前组件内存中展示一次明文。
- `POST .../{id}/rotate`：确认旧 key 和派生 session 的失效影响后，展示新 key 的一次性明文。
- `POST .../{id}/revoke`：确认后撤销，刷新列表；已撤销项不再提供轮换和撤销按钮。

界面沿用既有语义颜色及 BaseCard、BaseInput、BaseButton、BaseModal、BaseSkeleton、BaseTag、EmptyState。包含加载、空列表、可重试错误、403 权限不足状态。确认框明确：现有 session 的后续鉴权会被拒绝，已在途请求可能完成，未承诺取消运行中的上游操作。

明文不写入 localStorage、sessionStorage、URL 或列表。用户可主动复制并关闭；导航离开、组件卸载、切换工作区会清除展示。组件版本检查丢弃旧工作区的迟到列表、创建、轮换、撤销结果，且不会让旧请求解除新工作区的 pending 状态。父详情页在路由复用时重新加载 Agent 和 Capability，避免创建 key 时沿用前一工作区的 Agent 选项。所有 key 变更和刷新在 pending 期间禁用；处理函数本身也拒绝重复提交。

### 已执行检查

- `make web-check`：格式、ESLint、类型检查、19 项 Vue/Vitest 测试及生产构建通过。
- `pnpm --dir web test:e2e`：10 项 Chromium 测试通过，包括 3 项 Client key 交互测试，无重试。
- 修正文案及移动截图尺寸后，再次执行 `make web-check` 和 3 项 Client key Chromium 测试。
- 查看浅色、深色及 375px 移动宽度截图：`web/test-results/client-keys-{light,dark,mobile}.png`。

新增的 3 项组件公开接口测试覆盖：工作区切换时旧列表与迟到明文隔离、父页面路由复用后的 Agent 选项刷新、重复提交门控及已展示明文清除。生命周期浏览器测试先在原页面失败（无列表），工作区切换测试先复现旧列表未刷新，父页面测试先复现旧 Agent 选项残留；随后对应实现通过。

新增的 3 项浏览器交互测试覆盖：创建并绑定 Agent、轮换、取消撤销及确认撤销、已撤销状态、明文关闭与存储检查；请求未完成时离开页面及已展示明文后的导航清除；错误重试、空列表及 403 保留登录。浏览器运行真实 Vue 页面，通过 HTTP 路由 fixture 返回 API 数据。这是前端交互验证，不能作为真实 Rust 服务的全链路浏览器验证。

独立只读复核发现 1 项文案问题：原 “including active agent runs” 可能暗示取消在途操作。已改为后续鉴权拒绝、在途请求可能完成，并同步浏览器断言；其余工作区隔离、Agent 绑定、明文清理、pending 和模态框交互未发现可复现问题。
