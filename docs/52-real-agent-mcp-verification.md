# 真实 Agent 的 MCP 接入验证

日期：2026-10-09。状态：**Claude Code → Veilway → 真实 Redis 的隔离测试通过**。

本记录验证 Agent 接入端，未把应用页面原型接入后端，也未实现应用级 SSH 通用命令、任意 SQL 或 Redis 写入。

## 实际调用链

```text
Claude Code 的模型工具调用
  → 本地 MCP stdio 适配层
  → HTTPS + 逐请求 DPoP
  → 真实 veilway-server + 临时 SQLite
  → 已签名的独立 Redis 插件
  → 受信任 broker + Redis ACL 账号
  → 隔离 Redis 7.0.15 容器
```

使用本机已配置的 Claude Code；CLI 报告的模型为 `deepseek-v4-pro[1m]`，测试没有覆盖其模型或供应商配置。Codex CLI 的本机登录状态为未登录，所以本轮没有完成 Codex 模型调用验收。适配层使用标准 MCP stdio，README 同时给出 Codex 配置，但配置示例不等同于 Codex 实测通过。

调用期间只开放 Veilway MCP 工具，内置 shell、文件和网络工具关闭，其他 MCP 配置不加载，hooks 关闭。测试脚本承担受信任的临时环境与授权配置，模型本身不能调用管理员 API 或获取上游密码。

## 已取得的证据

记录时间：`2026-10-09T03:14:36.012Z`（北京时间 11:14）。

| 检查 | 结果 |
| --- | --- |
| 实际模型工具调用 | 两次 `mcp__veilway__project_cache_get`，不是脚本冒充模型调用 |
| 允许访问的键 `proof` | 返回真实 Redis 内的随机值；值未放入模型提示词，测试按原值核对通过 |
| 未授予访问权的键 `denied` | 返回 `CAPABILITY_DENIED: no capability grants this action to the current session`；未返回该键的数据 |
| 网关审计 | 同一 Agent Session 的两条记录：`success / decision_allow=true` 和 `denied / decision_allow=false / CAPABILITY_DENIED` |
| 凭据检查 | CLI 输出及审计中未出现本次管理员令牌、Redis 密码、Agent client key、发送方私钥或 session token |
| 环境清理 | 本次拥有的 Redis 容器、网关进程和临时凭据已清理；未修改现有业务 Redis 或全局 Agent 配置 |

允许调用的审计 ID：`01a11ea7-baf9-7281-99fe-dae6d441267d`。
拒绝调用的审计 ID：`01a11ea7-c0de-72b9-8f6f-61e06bbee7b7`。

本次测试的 Redis 镜像为：
`redis@sha256:c9d92d840fd011c908f040592857c724ae6d877f2aba5c40ad963276507386b2`。
这是一项已验证兼容性记录，不是最新版声明。

本机机器可读报告位于 `.scratch/real-agent-live-report.json`，包含实际工具参数、Agent 回答、审计记录及本次网关/插件二进制摘要。重跑会更新该报告；上面的审计 ID 属于本次记录。

## 本次实现

- [stdio 适配层](../tools/agent-dpop-client/stdio.mjs)：自动交换短期会话、临近到期时重新交换并建立新的 MCP 会话、逐请求签名。使用已有可信身份，不增加第二套认证体系。
- [DPoP 客户端](../tools/agent-dpop-client/client.mjs)：增加受限的 MCP 协议版本与会话头支持，不开放任意认证头覆盖。
- [真实 Agent 测试脚本](../tools/agent-dpop-client/test/real-agent-live.mjs)：自动准备临时环境、公钥绑定、应用插件绑定与资源授权，通过模型调用和管理审计验证结果。
- [测试包准备工具](../crates/veilway-plugin/examples/stage_test_package.rs)：使用现有公共包校验 API，避免复制 manifest 的签名序列化规则。最小测试 SBOM 和本地包标识不能作为发行包证据。

7 个 Node 客户端/适配层测试通过，包括验证 TLS 下的独立签名检查、MCP 初始化与工具调用、自动续期，以及授权失败不刷新身份、不重放业务请求。
现有 `gateway-live.mjs` 也通过：两个真实网关共享临时 SQLite，覆盖 JWT、nonce、MCP POST/GET、代理、重复证明、配额、跨进程撤销及 SSE 关闭。该检查没有调用模型，与上面的真实 Agent 测试分别记录。

## 复用方式与剩余范围

运行和 Claude Code/Codex 配置见 [Agent 接入说明](../tools/agent-dpop-client/README.md#connect-a-real-mcp-agent)。适配层无需额外常驻 daemon 或 npm 依赖。

当前调用串行执行，取消通知不会立即打断正在执行的操作；暂不转发 SSE 工具目录变化，因此明确声明 `listChanged=false`。修改授权后可重新连接以刷新宿主缓存，实际调用仍始终由网关检查当前权限。网络错误、撤销和业务失败不触发业务重试。

首次正式注册与授权仍使用受信任的管理路径；自动化测试脚本不等于完成了产品中的首次接入 UI。真实资源的长期配置、同类型多应用隔离，以及 SSH/MySQL/Redis 应用级权限实现继续按 [应用接口合同](51-ssh-application-contract.md) 推进。
