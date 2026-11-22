# Agent JWT / DPoP Web 与启动配置验证

> PostgreSQL 控制面存储相关段落已过时，见 [ADR-0023](adr/0023-sqlite-storage-and-proxy-boundary.md)。当前只维护 SQLite，旧 PostgreSQL 迁移与实库验收记录仅作历史参考。上游 PostgreSQL 应用代理不受影响。

日期：2026-10-09。本层验证与检查点28冻结源码的统一出口已完成；下文区分测试层级与未实测边界。

## 管理员公钥绑定

`web/src/features/workspaces/ClientKeysCard.vue` 要求创建key时输入Agent public JWK，
本地拒绝空值、超限、畸形JSON、非P-256、未知或私钥字段；服务端独立执行密码学验证。
提交的是公钥对象。列表显示绑定的RFC7638 thumbprint；历史未绑定key提示重建并禁止普通轮换。
普通轮换继承公钥绑定和权限上限，切换workspace清除公钥输入及一次性明文。

实际红灯 `/tmp/veilway-agent-jwk-web-red.log` 复现未填公钥仍可点击签发。
修复后聚焦单测通过，完整client-key单测12项通过，4项key浏览器测试通过。
测试使用仓库明确标记的公开测试公钥，浏览器不会读取测试私钥。

本轮完整Web检查已经执行：

| 命令 | 实际结果 | 日志 |
| --- | --- | --- |
| `pnpm --dir web run format:check` | Prettier通过，退出0 | `/tmp/veilway-checkpoint28-web-format.log` |
| `pnpm --dir web run typecheck` | 退出0 | `/tmp/veilway-checkpoint28-web-types.log` |
| `pnpm --dir web run lint` | 退出0 | `/tmp/veilway-checkpoint28-web-lint.log` |
| `pnpm --dir web run test` | 40 passed，退出0 | `/tmp/veilway-checkpoint28-web-unit.log` |
| `pnpm --dir web run build` | vue-tsc / Vite成功，退出0 | `/tmp/veilway-checkpoint28-web-build.log` |
| `pnpm --dir web run test:e2e` | 16 Chromium passed，退出0 | `/tmp/veilway-checkpoint28-web-browser.log` |

上述浏览器测试使用HTTP fixtures，不替代真实Rust/数据库链路。
`web/tests/live/` 已改为临时JWT key ring、public JWK录入和独立Node ES256签名的真实DPoP请求；
最新编译的Rust服务、临时SQLite与生产SPA已通过两项真实Chromium回归（初轮2 passed，2.3秒，退出0）：
管理员OIDC浏览器闭环，以及公钥绑定创建/轮换/撤销到DPoP MCP准入和拒绝。
日志 `/tmp/veilway-checkpoint28-web-live.log`。Bootstrap header上限补充后，最终二进制再次通过同两项（18.2秒、退出0），
日志 `/tmp/veilway-checkpoint28-web-live-final.log`；管理员IdP仍是本地标准HTTP协议fixture，
Agent链路为显式dev loopback HTTP，不据此声称生产TLS通过。

## 服务器配置与维护

`crates/veilway-server/src/config/agent_identity.rs` 在打开数据库之前要求固定
`VEILWAY_AGENT_ISSUER`、`VEILWAY_AGENT_PUBLIC_BASE_URL` 和 `VEILWAY_AGENT_KEYRING_PATH`。
issuer、audience、external origin各自配置，不从Host或Forwarded推断。
生产要求HTTPS；显式开发模式仅允许literal loopback URL和listener使用HTTP。
public base仅允许origin，不允许非根path，即使URL库可把 `/a/..` 归一到 `/` 也拒绝。

Key ring严格拒绝重复/未知JSON字段并限制64KiB；私钥16KiB、公钥8KiB，
key文件要求绝对路径，实际打开的descriptor必须为非空普通文件。
Unix私钥禁止group/other权限；非阻塞打开防止错误FIFO配置阻塞启动。
RSA key ring由identity层核验当前私钥与对应公钥匹配，所有错误省略文件路径、值与PEM。
不自动生成生产签名密钥，`fixtures/agent-identity` 仅为公开测试材料。

六项proof/nonce容量配置校验正整数且JKT≤workspace≤global，容量满时不驱逐有效证明。
主进程每30秒尝试有界回收（每张表最多1000条），数据库层负责安全时间水位和锁；
关闭信号取消维护任务。错误日志仅输出固定文本，不携带proof、JWT或nonce。

已保留旧二进制缺少JWT配置仍启动的红灯：`/tmp/veilway-agent-jwt-startup-red.log`。
新增启动合同覆盖缺配置、URI边界、key ring/权限/密钥不匹配和容量校验；
既有admin/OIDC/Agent TTL/provider/catalog/sandbox启动测试使用真实测试key ring。
`--migrate` 仍独立于运行时身份配置，测试显式注入非法JWT配置以验证该边界。
首轮server测试中新增5项JWT配置、既有admin3项/Agent-policy5项/provider4项均通过。
OCI完整配置启动fixture遗漏新必填issuer而失败，已补共享key-ring环境；
定向 `cargo test -p veilway-server --test oci_catalog_install --locked --offline` 3 passed、退出0。
原始失败日志 `/tmp/veilway-checkpoint28-server.log` 与修复后
`/tmp/veilway-checkpoint28-oci-startup-green.log` 均保留；这是fixture适配遗漏，非产品放行缺陷。
随后冻结源码的 `cargo test --workspace --locked --offline --quiet` 已完整退出0，
78个suite合计414 passed、0 failed、57 ignored，包含剩余server目标；
日志 `/tmp/veilway-checkpoint28-workspace-final.log`。这是整个workspace统计，不是server单crate数量；
ignored项不视作已执行。格式、严格Clippy、credential最小feature构建及正常server依赖树检查通过，
完整命令与分层结果见 [原生连接运行说明](84-native-connection-operations.md)。

独立只读审查确认URL/FD权限边界与GC取消路径未发现阻断项。FIFO配置提示性失败、
GC持锁时shutdown没有专门进程测试，不将源码审查写成这些场景已实测。

## 边界

DPoP私钥由Agent保存，管理员界面只接收公钥；当前不提供OS keychain/HSM管理。
定期清理不代替数据库时间故障处置或生产容量测量，不能清空水位/replay表来恢复可用性。
真实TLS和双网关共享PostgreSQL证据单独记录于 [identity/client验收](36-agent-jwt-dpop-identity-verification.md)。
本轮尚未重建产品镜像或执行远程CI，总体P0–P8目标保持进行中。
检查点27的runtime预检启动波动根因仍未确认；检查点28最终统一回归没有出现失败，
不能因此宣称历史问题已修复。后续 [分钟配额计划](39-capability-quota-plan.md) 仍属独立待实现切片。
