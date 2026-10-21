# Agent Gateway 开源竞品与相邻项目调研

调研日期：2026-09-20。目标是让 Codex、Zcode、Claude Code、opencode 等 coding agent 能调用 MySQL、Redis、内部应用或 SaaS，但 agent 进程和模型上下文拿不到上游用户名、密码、API key 或长期 token。

2026-10-14 复核：本文对 agentgateway 的 secretless 能力判断已修正。它支持上游凭据注入与 token exchange，不能仅归类为 MCP 流量治理层；更完整的用户 token vault/KMS/broker 方案需区分 Solo Enterprise。当前定位对比见 [agentgateway 与 Veilway 定位复核](59-agentgateway-positioning-research.md)，其余项目仍保留原调研日期与范围。

## 先给结论

最直接的开源参考不是传统 API gateway，而是 **[Infisical/agent-vault](https://github.com/Infisical/agent-vault)**：它的 README 直接以 AI agent 为目标，明确写着 “Agents should not possess credentials”，用 HTTPS proxy 在出站请求上注入真实凭据，并要求 Agent Vault 与 agent 分机/隔离部署。它目前是 preview/active development，且本质是 HTTP/HTTPS 代理，不是 MySQL/Redis 原生协议网关。

如果要覆盖用户的完整目标，建议组合而不是寻找单一项目：

1. **HTTP/SaaS/API：Agent Vault + Docker/独立主机 + strict deny + 短期 agent token**。
2. **MySQL/PostgreSQL/TCP：CyberArk Secretless Broker（或自行实现 connector）+ Vault/Infisical 动态凭证**。
3. **MCP 工具面和策略：agentgateway 或 Docker MCP Gateway；若要数据库工具，使用固定 schema 的 MCP server，而不是把任意 SQL/TCP 暴露给 agent**。

没有一个候选项目同时提供成熟的“AI agent identity + MCP policy + HTTP credential injection + MySQL/Redis 原生 connector + 强隔离”。特别是 Redis 原生 connector，在本次核实的主要项目中没有看到成熟的一等支持。

## 直接匹配项目

### 1. Infisical Agent Vault

- GitHub：[Infisical/agent-vault](https://github.com/Infisical/agent-vault)
- 官方文档：[docs.agent-vault.dev](https://docs.agent-vault.dev/)
- 定位：面向 AI agent 的 HTTP credential proxy 和 vault；README 明确覆盖 Claude Code、OpenClaw、Hermes、custom agents，以及远程 coding agent/sandbox。
- 凭据是否真正对 agent 隐藏：**是（在其威胁模型和正确隔离部署下）**。agent 只拿 Agent Vault token、vault 名称和 dummy header 值（例如 `__anthropic_api_key__`）；proxy 在出站请求时替换/注入真实凭据。README 明确要求 Agent Vault 与 agent 分开机器，管理端口和 proxy 端口分离。
- 协议/资源：HTTP/HTTPS forward proxy、MITM `CONNECT`；MCP、CLI、SDK 可透明接入，因为它们只需走 `HTTPS_PROXY`。没有 README 证据表明支持 MySQL/Redis 原生 TCP 协议 connector。
- 部署：单一 Go binary；Docker；本地 SQLite，生产可用 PostgreSQL；TypeScript SDK 可由 orchestrator 创建短期 proxy session 并向 sandbox 注入代理配置。默认管理 API `14321`、代理 `14322`。
- 策略：每个 agent/vault 的 token、service rules、egress filtering；未匹配 host 可设置 `unmatched_host_policy=deny`；支持请求日志。注意默认“不匹配 host 放行”时应改为 deny。
- 许可证：仓库 LICENSE 是 MIT Expat；README 说明 `ee/` 若存在则按其中许可证。
- 维护/成熟度信号（GitHub API，2026-09-20）：约 2,240 stars、149 forks，2026-09-20 有 push；但 README 末尾注明 Preview/active development、API 可能变化。
- 与目标匹配度：**最高（HTTP/API/coding-agent 场景）**。差距是 MySQL/Redis 原生协议、SQL/Redis 命令级授权以及成熟度；MITM CA/远程代理边界需严格设计。
- 关键一手来源：[README](https://github.com/Infisical/agent-vault/blob/main/README.md)、[security docs](https://docs.agent-vault.dev/learn/security)、[agent sessions/SDK 说明](https://github.com/Infisical/agent-vault#sdk)。

### 2. CyberArk Secretless Broker

- GitHub：[cyberark/secretless-broker](https://github.com/cyberark/secretless-broker)
- 官方文档：[docs.secretless.io](https://docs.secretless.io/)
- 定位：连接 broker，让 client 应用不直接处理目标服务 secret；connector 完成目标协议认证，credential provider 从 Conjur、Vault、环境/文件等取凭据。
- 凭据是否隐藏：**是**。README 明确声明 client/app 不再能直接访问密码；broker 在建立后端连接时加入用户名/密码，然后透明转发数据。
- 协议/资源：原生支持 MySQL（socket/TCP）、PostgreSQL（socket/TCP）、SSH/SSH-Agent、HTTP Basic/Auth（部分为 Beta）；README 没有 Redis 内置 connector 的证据，可通过 plugin interface 自建 connector。
- 部署：本地进程/容器/Kubernetes demo；agent/client 连接 Secretless 的本地端口，broker 连接实际服务。不是专门的 MCP gateway。
- 策略与边界：擅长凭据隔离与轮换；不自动把任意 SQL 限制为安全动作，也不做 agent 的 prompt/tool policy。若 agent 能使用合法 MySQL session，仍可执行该账号被允许的 SQL。
- 许可证：Apache-2.0。
- 维护/成熟度信号（GitHub API）：约 389 stars、54 forks，2026-09-16 有 push，非 archived；有稳定 Docker/GitHub release 说明和 Kubernetes demo。
- 与目标匹配度：**MySQL/TCP 最高**；对 Redis 需要 connector；对 HTTP API/coding-agent 需另配 agent-aware gateway。
- 关键一手来源：[README](https://github.com/cyberark/secretless-broker/blob/main/README.md)、[connector/plugin interface](https://github.com/cyberark/secretless-broker/tree/main/pkg/secretless/plugin)。

### 3. OpenConnector

- GitHub：[oomol-lab/open-connector](https://github.com/oomol-lab/open-connector)
- 定位：开源 connector gateway，提供 1,000+ provider/10,000+ action（README 的项目自述），通过 SDK、CLI、MCP、HTTP/OpenAPI 给 agent 调用 SaaS/app。
- 凭据是否隐藏：**是，面向 provider credentials 的 runtime boundary**。README 明确写 “without handing provider credentials to the agent process”，凭据、scope、policy、run logs 留在 runtime；agent 选择 connection alias/action，不拿 provider secret。
- 协议/资源：MCP、HTTP/OpenAPI、SDK/CLI；主要面向 SaaS/API action，不是 MySQL/Redis wire-protocol proxy。可作为内部应用 action 层，但需自行写 connector/action。
- 部署：OOMOL hosted 或 self-host Docker/Node.js；SQLite/PostgreSQL state，S3-compatible transit storage；Cloudflare/Fly.io 等部署选项。
- 策略：connection identity、scopes、runtime tokens、action allow/block、redacted run logs；Action schema 比“任意 URL proxy”更适合 agent。
- 许可证：Apache-2.0（仓库 LICENSE.txt；GitHub API 显示 Apache-2.0）。
- 维护/成熟度信号（GitHub API）：约 5,833 stars、511 forks，2026-09-20 有 push，非 archived；README/SDK/控制台较完整。
- 与目标匹配度：**SaaS/内部 HTTP action 高**；MySQL/Redis 原生低；如果目标是把“数据库访问”收敛成一组安全动作，它可作为参考。
- 关键一手来源：[README](https://github.com/oomol-lab/open-connector/blob/main/README.md)、[runtime API docs](https://github.com/oomol-lab/open-connector/blob/main/docs/runtime-api.md)。

### 3a. Jentic One、AgentCordon、Postern（更直接但较早期的 credential broker）

这三个项目都比传统 MCP gateway 更接近“agent 调用 API，但不持有凭据”的产品形态：

* [Jentic One](https://github.com/jentic/jentic-one)（Apache-2.0）提供 self-hosted agent execution layer；README 明确描述 Broker 在执行时注入 credential、记录 execution record，agent 通过 CLI、MCP 或 HTTP 调用，凭据不离开 Broker。它更偏 SaaS/HTTP action，不是 MySQL/Redis wire proxy。
* [AgentCordon](https://github.com/agentcordon/agentcordon)（AGPL-3.0-only）提供按 credential name 发起 API call、Cedar deny-by-default policy、加密 vault、MCP/CLI 接入和响应 secret scrub。README 明确将 server/control plane 作为保存 plaintext secret 的边界；项目较新、规模较小，适合作为策略与审计设计参考。
* [Postern](https://github.com/mmartinez/postern)（Apache-2.0）是 HTTPS credential-brokering proxy，支持 1Password/Bitwarden provider、规则化 Header 注入和本地 CA；README 标注 early development，只覆盖 HTTP/HTTPS，不覆盖 MySQL/Redis。

三者共同说明了一个趋势：agent-facing 产品通常把接口收敛为“credential name + 受控 API/action”，而不是把真实 key 交给 agent；但目前还没有一个成熟项目同时覆盖原生 MySQL、Redis 和强隔离的 coding-agent runtime。

### 4. Docker MCP Gateway

- GitHub：[docker/mcp-gateway](https://github.com/docker/mcp-gateway)
- 定位：Docker MCP Toolkit/CLI plugin；让 MCP server 在隔离 Docker 容器中运行，AI client 经单一 gateway 调用，带 catalog/profile、tool enable/disable、OAuth 和 Docker Desktop secrets。
- 凭据是否隐藏：**部分是**。README 明确强调 “Keep secrets out of environment variables using Docker Desktop’s secrets management”，并提供 `docker mcp secret`、OAuth；但具体 MCP server 容器仍需获得执行工具所需的 secret，不能把它等同于 agent 到上游服务的通用 credential broker。
- 协议/资源：MCP stdio/streaming/SSE（文档称 gateway operations）；MCP server 可连接数据库/API，项目本身不是 MySQL/Redis 原生代理。
- 部署：Docker Desktop 4.59+ 或独立 Docker CE/WSL/container；MCP server 每个容器隔离；`docker mcp gateway run --port ...`。
- 策略：profile 与 tool enable/disable、catalog、OAuth、容器隔离；应配网络 deny 和 server 级最小权限。
- 许可证：MIT。
- 维护/成熟度信号（GitHub API）：约 1,575 stars、278 forks，2026-09-16 有 push，非 archived；Docker 官方项目、文档和 CI。
- 与目标匹配度：**MCP runtime/容器隔离高；凭据 broker 中等；MySQL/Redis 原生低**。适合用来运行“固定数据库 action 的 MCP server”，不适合直接替代 Secretless/Agent Vault。
- 关键一手来源：[README](https://github.com/docker/mcp-gateway/blob/main/README.md)、[MCP gateway docs](https://github.com/docker/mcp-gateway/blob/main/docs/mcp-gateway.md)。

### 5. agentgateway（原 Solo.io 相关项目，当前 GitHub 组织为 agentgateway）

- GitHub：[agentgateway/agentgateway](https://github.com/agentgateway/agentgateway)
- 定位：Apache-2.0 的 AI-native proxy，覆盖 MCP、A2A、LLM gateway、agent-to-tool/agent-to-agent，带 JWT/API key/OAuth、CEL RBAC、rate limit、TLS、OTel。
- 凭据是否隐藏（2026-10-14 复核）：**支持网关侧上游凭据注入与 token exchange，和 Veilway 的 secretless 目标直接重合**。官方说明涵盖 RFC 8693、JWT assertion 与 Entra OBO；第三方用户 OAuth consent、STS token vault 及 KMS/broker 加固方案则明确涉及 Solo Enterprise，不能将企业方案全部算作此开源仓库自带能力。[Token exchange 官方说明](https://agentgateway.dev/blog/2026-07-12-agentgateway-token-exchange-jwt-assertion-entra-obo/)、[Credential injection 官方说明](https://agentgateway.dev/blog/2026-07-27-credential-injection-ai-agent-egress-cb4a/)、[Enterprise vault 加固](https://agentgateway.dev/blog/2026-08-03-protecting-token-vault-kms-credential-injection/)。
- 协议/资源：MCP stdio/HTTP/SSE/Streamable HTTP、OpenAPI、A2A；没有 README 证据支持 MySQL/Redis 原生 wire protocol。
- 部署：standalone flat YAML；Kubernetes controller + Gateway API。
- 许可证：Apache-2.0；Linux Foundation 项目。
- 维护/成熟度信号（GitHub API）：约 4,936 stars、860 forks，2026-09-18 有 push；README 明确称 active development；项目较新但增长快。
- 与目标匹配度（2026-10-14 复核）：**MCP/HTTP policy 与 HTTP/MCP secretless 直接重合**。它是更广的 AI/API 通信网关；本次未发现与 Veilway 相同的内置 SSH/MySQL/Redis 应用执行闭环。通过外接 MCP server 可扩展这些资源，不能把“未发现内置协议执行器”解释为“无法访问数据库或服务器”。
- 关键一手来源：[README](https://github.com/agentgateway/agentgateway/blob/main/README.md)、[standalone docs](https://agentgateway.dev/docs/standalone/latest/)、[Kubernetes docs](https://agentgateway.dev/docs/kubernetes/latest/)。

## 强相关但不是完整竞品

### 6. Infisical 主平台 / Dynamic Secrets / Agent Proxy

- GitHub：[Infisical/infisical](https://github.com/Infisical/infisical)
- README 将自身定位为开源 secrets/certificates/PAM 平台，并列出 MySQL 动态 secrets、PAM、Redis web access、Gateway，以及单独的 [Agent Vault](https://github.com/Infisical/agent-vault)。
- 动态 MySQL 凭据、轮换和 PAM 对后端 connector 很有用；但“agent 不拿到 HTTP provider key”的直接开源实现应看 Agent Vault。README 将 Infisical Agent Proxy 描述为更偏 production/commercial 的内置方案。
- GitHub API：约 29,329 stars、2,269 forks，2026-09-19 有 push；仓库主体 MIT，`ee/` 目录有额外许可证/企业功能说明。
- 关键来源：[README](https://github.com/Infisical/infisical/blob/main/README.md)、[dynamic MySQL secrets](https://infisical.com/docs/documentation/platform/dynamic-secrets/mysql)、[PAM](https://infisical.com/docs/documentation/platform/pam/overview)。

### 7. HashiCorp Vault

- GitHub：[hashicorp/vault](https://github.com/hashicorp/vault)
- 定位：secret store、动态凭据、租约/自动 revoke、数据库和云服务 secrets engine；README 明确列出 SQL database dynamic secrets。
- 凭据是否隐藏：**取决于集成方式**。Vault 自己会把凭据发给调用者；若 agent 能直接调用 Vault 或读取 Vault Agent 注入的环境变量，就不满足目标。正确用法是让独立 gateway/connector 以 workload identity 调 Vault，然后仅把业务结果返回 agent。
- 协议/资源：Vault API/CLI；数据库 backend 可生成动态账号；不是 MCP/HTTP reverse proxy，也没有 Redis wire proxy。
- 部署：server/HA、Kubernetes、云或自托管；数据库存储等多种 backend。
- 许可证：GitHub API 显示 `NOASSERTION`/HashiCorp BSL 许可证变体；商用前需核对版本和 LICENSE。
- 维护/成熟度信号：约 36,267 stars、4,763 forks，2026-09-18 有 push，成熟度最高的一类。
- 与目标匹配度：**凭据生命周期/动态 MySQL 高；agent-facing gateway 低**。适合放在 Secretless/自建 connector 后面。
- 关键一手来源：[README](https://github.com/hashicorp/vault/blob/main/README.md)、[database secrets engine 文档](https://developer.hashicorp.com/vault/docs/secrets/databases)。

### 8. SPIFFE/SPIRE

- GitHub：[spiffe/spire](https://github.com/spiffe/spire)
- 定位：为 workload 做 attestation，签发 SPIFFE ID/SVID；可建立 mTLS/JWT 身份，并让 workload 安全认证到 secret store、数据库或云服务。SPIRE README 还明确有 Envoy SDS 集成。
- 凭据是否隐藏：**是基础身份层，不是代理**。SPIRE 让 gateway/connector 免静态凭据地证明自身身份，但不会替 agent 调 MySQL/Redis，也不会替你做结果过滤。
- 协议/资源：Workload API、SVID/mTLS/JWT、Envoy SDS；无 MCP、无数据库 wire proxy。
- 部署：SPIRE Server + Agent，Kubernetes/Linux/macOS quickstarts；CNCF graduated 项目。
- 许可证：Apache-2.0。
- 维护/成熟度信号：约 2,543 stars、662 forks，2026-09-19 有 push；CNCF graduated，README 列 production badge 与安全审计。
- 与目标匹配度：**生产身份隔离高，直接实现低**。适合作为 agent gateway 与 connector 的 workload identity/短时 mTLS 基础。
- 关键一手来源：[README](https://github.com/spiffe/spire/blob/main/README.md)、[SPIFFE Workload API](https://github.com/spiffe/spiffe/blob/main/standards/SPIFFE_Workload_API.md)。

### 9. Pomerium

- GitHub：[pomerium/pomerium](https://github.com/pomerium/pomerium)
- 定位：identity/context-aware reverse proxy，为内部 web app 提供零信任 clientless access。
- 凭据是否隐藏：**只解决访问身份/策略，不是 secret injection**。它可阻止 agent 直接访问内部服务，但通过 proxy 后的上游认证凭据仍需其他机制。
- 协议/资源：以 HTTP/web app 为主；不是 MCP、MySQL/Redis 原生 proxy。
- 部署：Docker/Kubernetes/自托管或 Pomerium Zero；Apache-2.0。
- 维护/成熟度：约 5,010 stars、356 forks，2026-09-20 有 push，非 archived。
- 与目标匹配度：**网络入口/identity-aware access 中等，credential isolation 低**。
- 关键一手来源：[README](https://github.com/pomerium/pomerium/blob/main/README.md)。

### 10. HashiCorp Boundary

- GitHub：[hashicorp/boundary](https://github.com/hashicorp/boundary)
- 定位：identity-aware proxy/动态基础设施访问；README 提供 JIT network access、session controls，并可与 Vault 集成，为每个 session 生成 unique credentials。
- 凭据是否隐藏：**对终端用户/agent 的网络访问可隐藏或 JIT 化，但它不是 agent tool gateway**。适合给受控 operator/session 访问主机和 TCP target；不提供 SQL/Redis command policy 或 MCP。
- 协议/资源：TCP/SSH/目标 session；不是 MCP/HTTP API credential injection。README 的 demo 重点是 SSH。
- 部署：Controller + Worker + PostgreSQL + KMS；CLI/Desktop client；自托管/商业形态需核对版本许可。
- 许可证：GitHub API `NOASSERTION`，HashiCorp 许可证；商用前核对 LICENSE。
- 维护/成熟度：约 4,060 stars、317 forks，2026-09-17 有 push，非 archived。
- 与目标匹配度：**网络/临时 session 中等，agent gateway 低**；可作为完全隔离 agent 的 TCP access layer 参考。
- 关键一手来源：[README](https://github.com/hashicorp/boundary/blob/main/README.md)。

### 11. Envoy Proxy（ext_authz/SDS 等构件）

- GitHub：[envoyproxy/envoy](https://github.com/envoyproxy/envoy)
- 定位：成熟的 edge/middle/service proxy；通过 external authorization、TLS/SDS、filters、动态路由等拼装安全 gateway。
- 凭据是否隐藏：**构件级支持，不是开箱即用 secretless agent gateway**。需要自行配置 ext_authz/自定义 filter/connector 和 secret provider；默认 Envoy 不会替 agent 完成 MySQL/Redis 认证及业务 action policy。
- 协议/资源：强 HTTP/gRPC/TCP proxy；可做 L4，但 MySQL/Redis 语义授权仍需专门 filter/sidecar。
- 部署：sidecar、gateway、Kubernetes/VM；Apache-2.0。
- 维护/成熟度：约 28,961 stars、5,622 forks，2026-09-19 有 push；CNCF 生态成熟。
- 与目标匹配度：**网络和可扩展性高，业务 credential broker 需大量自建**。
- 关键一手来源：[GitHub README](https://github.com/envoyproxy/envoy/blob/main/README.md)、[ext_authz docs](https://www.envoyproxy.io/docs/envoy/latest/configuration/http/http_filters/ext_authz_filter)、[Secret Discovery Service](https://www.envoyproxy.io/docs/envoy/latest/configuration/security/secret)。

## 面向 coding agent 的较小/早期项目

这些项目可能值得做概念验证，但不能按 stars 或 README 宣称当作成熟安全边界。

| 项目 | GitHub 与一手定位 | 与目标的判断 |
|---|---|---|
| OpenA2A Secretless AI | [opena2a-org/secretless-ai](https://github.com/opena2a-org/secretless-ai)，直接支持 Claude Code、Cursor、Copilot、Windsurf、Cline、Aider；把 key 移到 OS keychain/1Password/Vault/GCP/encrypted file，并通过 hook/CLI/env 注入。 | **不是强隔离 gateway**。README 自己称 PreToolUse gate 是 “not a security boundary around the machine”；agent 若能执行任意本机命令/读取进程环境，仍可能绕过。适合本机防误读、secret scanning、MCP 配置加密，不足以保护不可信远程 agent。Apache-2.0，约 26 stars，维护活跃但项目小。 |
| JanuScope | [giancarloerra/JanuScope](https://github.com/giancarloerra/JanuScope)，local-first MCP policy proxy；tool block、SQL mutation gate、PII redact、audit、vault secrets，声称含 MySQL/Postgres/Mongo 等 lens。 | **MCP/tool policy 很贴近**，但 README 说 no hosted gateway；需核验其 secrets 是否真正由隔离进程持有。AGPL-3.0/commercial，约 30 stars，早期项目。 |
| MCP Bastion | [cortex1020/McpBastion](https://github.com/cortex1020/McpBastion)，Rust MCP JSON-RPC security gateway；session capture、per-tool policy、argument inspection、secret scrubbing、audit。 | **策略/审计相邻**，不等于上游 credential broker；约 15 stars，MIT，早期。 |
| Casbin Gateway | [apache/casbin-gateway](https://github.com/apache/casbin-gateway)，本机 AI agent 管理、provider endpoint、MCP/skills/permissions、Casbin policy、连接应用。 | 解决 agent 管理、模型 provider、MCP 和权限；README 没有证据证明它是独立上游 credential-injection proxy。约 634 stars，Apache-2.0；适合作为控制面参考。 |

## 按目标能力横向比较

| 项目 | agent 不拿 HTTP/API key | MySQL 原生 | Redis 原生 | MCP | SQL/工具级策略 | 强隔离证据 | 推荐角色 |
|---|---:|---:|---:|---:|---:|---:|---|
| Infisical Agent Vault | ✅ | ❌/未见 | ❌/未见 | 透明代理 | host/service 规则，非 SQL | ✅ 分机/独立服务要求 | HTTP/SaaS credential broker |
| Secretless Broker | ✅ | ✅ | ❌内置未见 | ❌ | connector/账号级 | ✅ broker 与 client 分离 | MySQL/TCP connector |
| OpenConnector | ✅ provider boundary | ❌原生未见 | ❌原生未见 | ✅ | action schema/scope | runtime boundary | 内部/SaaS action gateway |
| Docker MCP Gateway | 部分（secrets 管理） | MCP server 依赖 | MCP server 依赖 | ✅ | tool enable/disable | Docker server container | MCP server runtime |
| agentgateway | ❌不默认 | ❌ | ❌ | ✅ | CEL/RBAC/tool gateway | 需自行部署/接 secret store | MCP/HTTP policy/observability |
| Vault | 需自行集成 | 动态 DB secrets | 需插件/集成 | ❌ | policy/lease | secret store，不代理 | 动态凭据 backend |
| SPIRE/SPIRE | 身份层 | 身份层 | 身份层 | ❌ | workload identity | attestation/mTLS | gateway/connector identity |
| Pomerium | ❌非 secret broker | ❌ | ❌ | ❌ | URL/policy | proxy identity | 内部 HTTP 入口 |
| Boundary | JIT/session 可 | TCP target | TCP target | ❌ | target/session | controller/worker | 网络 session 隔离 |
| Envoy | 构件级 | L4 构件级 | L4 构件级 | ❌原生 | ext_authz/filter 自建 | 取决于部署 | 高性能 data plane |

## 最值得先试的 3 个组合

### 组合 A：最短路径 PoC（HTTP/API + coding agent）

**Agent Vault + Docker/独立 VM + Codex/Zcode sandbox**

- Agent sandbox 只获得短期 Agent Vault token、dummy API key 和 `HTTPS_PROXY`；不上游 API key。
- Agent Vault 放在单独容器/VM，管理端口不暴露给 agent；proxy 端口只允许 agent network 访问。
- 设置 `unmatched_host_policy=deny`，只配置允许的 host/path/header 注入规则；禁止 CONNECT 到任意内网地址，做 DNS/redirect/metadata endpoint 防护。
- 这是最快验证“agent 能调用 GitHub/LLM/内部 HTTPS API，但环境变量、上下文、日志没有真实 key”的方案。
- 局限：不能直接解决 MySQL/Redis wire protocol；MITM CA、代理重放和响应泄露需专门测试。

### 组合 B：数据库优先（MySQL，未来扩展 Redis）

**Secretless Broker + Vault/Infisical Dynamic Secrets + 固定数据库 connector/MCP server**

- Secretless connector 处理 MySQL 协议认证，agent 只连接 broker 端口；Vault/Infisical 动态生成短期、只读、库/表受限账号。
- 不把原生 SQL/TCP 端口直接暴露给 agent；优先提供固定的 MCP tools，如 `list_recent_orders`、`read_customer_summary`，后端用参数化 SQL。
- 如果确实需要 Redis，先做 Redis ACL + key namespace + 命令 allowlist 的独立 connector；不要假设 Secretless Broker 已支持 Redis。
- 这是满足 MySQL 目标的最稳妥开源拼装，但需要自行做 agent identity、MCP tool schema、响应字段过滤和审计。

### 组合 C：MCP-first（多应用、统一工具策略）

**agentgateway 或 Docker MCP Gateway + OpenConnector/自建 MCP servers + Vault/SPIRE/Agent Vault**

- agentgateway：用 MCP transport、OAuth/JWT、CEL RBAC、rate limit、OTel 做统一入口；Docker MCP Gateway：用容器隔离 server、profile/tool allowlist 和 secrets/OAuth 管理。
- OpenConnector 或自建 MCP server 负责把 GitHub/内部系统/数据库包装成固定 action；上游凭据留在 server/gateway，不进入 agent。
- Vault/SPIRE 只给 server/gateway workload 发动态 secret/identity；不要把 Vault token 或 Secretless credential provider 暴露给 agent。
- 这组合最适合长期产品化，但开发量最大，必须自己定义 action schema、审批、数据脱敏、租户边界和 anti-SSRF。

## 不能忽略的安全差距

1. **本机 coding agent 不等于不可信远程 agent。** OpenA2A Secretless AI 这种 hook/deny-list 方案能防误读，不应被当作 root/调试权限下的隔离边界。真正目标应是 agent 运行在没有上游网络、secret volume、管理 socket 和同机 broker 进程读取权限的 sandbox/VM 中。
2. **凭据隐藏不等于数据隐藏。** Secretless 允许 client 使用后端账号权限；必须用最小 SQL/Redis ACL、固定 action、字段过滤和结果大小限制。
3. **不要做任意 URL/任意 Header/任意 Method 的通用代理。** 这是 SSRF、内网探测、metadata service、凭据转发和跨租户访问的放大器。
4. **MCP server 仍可能把 secret 作为工具结果返回。** 需要 schema/字段过滤和 secret scanner；不能只依赖 MCP transport 加密。
5. **许可要单独核对。** Secretless/agentgateway/OpenConnector/Docker MCP Gateway/SPIRE 多为 Apache/MIT；Vault、Boundary 等 HashiCorp 项目是 `NOASSERTION`/商业许可证变体；JanuScope 是 AGPL/commercial，产品闭源分发前必须审查。

## 结论

原 PoC 建议是先试 **Agent Vault** 验证 HTTP/API credential isolation，再用 **Secretless Broker + Vault/Infisical** 验证 MySQL。2026-10-14 复核后，agentgateway 也应纳入 HTTP/MCP secretless 的直接候选；它已支持上游认证与凭据交换，不能再断言必须另配一个 secretless proxy 才能隐藏上游 key。凭据来源、用户 token 托管及企业加固需要按具体部署核实。Veilway 当前重点是 coding agent 的 SSH/MySQL/Redis 应用访问；SSH 已按后续 ADR 调整为授权目标上的常规命令执行，MySQL/Redis 的现有固定操作与未来通用访问目标应分开描述。详见 [当前定位复核](59-agentgateway-positioning-research.md)。

## 主要一手来源

- [Infisical Agent Vault README](https://github.com/Infisical/agent-vault/blob/main/README.md)
- [CyberArk Secretless Broker README](https://github.com/cyberark/secretless-broker/blob/main/README.md)
- [Docker MCP Gateway README](https://github.com/docker/mcp-gateway/blob/main/README.md)
- [agentgateway README](https://github.com/agentgateway/agentgateway/blob/main/README.md)
- [OpenConnector README](https://github.com/oomol-lab/open-connector/blob/main/README.md)
- [OpenA2A Secretless AI README](https://github.com/opena2a-org/secretless-ai/blob/main/README.md)
- [Infisical README](https://github.com/Infisical/infisical/blob/main/README.md)
- [HashiCorp Vault README](https://github.com/hashicorp/vault/blob/main/README.md)
- [SPIRE README](https://github.com/spiffe/spire/blob/main/README.md)
- [Pomerium README](https://github.com/pomerium/pomerium/blob/main/README.md)
- [Boundary README](https://github.com/hashicorp/boundary/blob/main/README.md)
- [Envoy GitHub README](https://github.com/envoyproxy/envoy/blob/main/README.md)
- [Envoy ext_authz](https://www.envoyproxy.io/docs/envoy/latest/configuration/http/http_filters/ext_authz_filter)
