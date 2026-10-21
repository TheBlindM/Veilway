# Agent 应用网关：secretless 访问调研

调研日期：2026-09-20。目标是让 agent 能调用程序/工具，但 agent 进程、提示词和工具协议都拿不到上游用户名、密码、API key；同时保留最小权限、可撤销、可审计和抗重放能力。

## 结论先行

建议把“agent 调用面”和“上游凭证面”彻底分层：

```text
Agent / MCP client
  --(短时、受众绑定的 token；无上游 secret)-->  Agent Gateway / MCP server
      1. 验证调用者身份、audience、scope、DPoP/mTLS（可选）
      2. 做工具/路径/参数/速率/租户授权与审计
      3. 在网关内完成 token exchange 或从 broker 取动态凭证
      4. 通过上游 HTTPS/mTLS 调用程序
  <--(经过 schema/字段过滤的结果；不返回凭证)--
      上游程序 / API（凭证只存在网关进程或 sidecar 的内存/连接中）
```

网关不应把上游 token 原样转发给 agent，也不应把 secret 设计成 tool 参数或结果字段。MCP 授权规范明确要求 MCP server 验证 token 是为自身签发、拒绝/不转发其他资源的 token，并为上游 API 使用独立 token；这正是“代理而非凭证转运站”的边界。[MCP Authorization §Token Handling/Privilege Restriction](https://modelcontextprotocol.io/specification/2025-06-18/basic/authorization#token-handling)

## 架构模式与一手实现

### 1. 反向代理 + 外部授权（推荐的入口形态）

Envoy External Authorization filter 在转发前调用独立 HTTP/gRPC 授权服务；未授权请求返回 403，并可将授权服务返回的元数据传给上游或下游。[Envoy ext_authz 文档](https://www.envoyproxy.io/docs/envoy/latest/configuration/http/http_filters/ext_authz_filter)

这提供一个清晰 seam：网关数据面只负责 TLS、路由、请求大小/速率和转发，授权服务负责 token、主体、scope、资源和业务策略；另有一个 credential broker/connector 负责上游认证。Envoy 文档还警告：ext_authz 之后清 route cache 可能导致重新匹配到更宽松的路由、绕过授权，属于可导致权限提升的配置风险。[同一文档 Security Considerations](https://www.envoyproxy.io/docs/envoy/latest/configuration/http/http_filters/ext_authz_filter#security-considerations)

### 2. Secretless connector / broker

CyberArk Secretless Broker 的官方说明是：应用通过 broker 连接数据库、SSH 等服务，不需要知道凭证；broker 透明管理 secret，应用看不到也不能泄漏它；项目可插拔并支持 Kubernetes。[Secretless 官方站点](https://secretless.io/)

适合把 connector 与网关放在同一受控 pod/节点：agent 只见到网关端口；broker 读取 Vault/云 secret 或动态生成凭证，在出站连接建立时注入。必须明确限制：若 agent 能取得网关主机 root、sidecar 管理 API、core dump 或调试权限，secretless 目标会失效；因此要配合进程隔离、最小 Linux/Kubernetes 权限、禁用调试接口和 egress allow-list。

### 3. Vault / 云 secret broker

* Vault secrets engines 可以存储、生成或加密数据；数据库 secrets engine 按 role 动态生成数据库凭证，避免应用硬编码，并在 lease 到期后失效。[Vault Secrets Engines](https://developer.hashicorp.com/vault/docs/secrets)；[Vault Database Secrets Engine](https://developer.hashicorp.com/vault/docs/secrets/databases)
* Vault Agent/Proxy auto-auth 由认证 method 获取 token，并由 sink 保存/更新；官方文档说明可自动续租和重新认证，并支持 response wrapping/加密 token sink。[Vault Auto-authentication](https://developer.hashicorp.com/vault/docs/agent-and-proxy/autoauth)
* AWS Secrets Manager 支持运行时检索和自动轮换数据库凭证、应用凭证、OAuth token、API key；官方明确指出取代硬编码，且启用 CloudTrail 可记录 API 调用。[AWS Secrets Manager 概览](https://docs.aws.amazon.com/secretsmanager/latest/userguide/intro.html)
* AWS STS `AssumeRoleWithWebIdentity` 返回临时凭证，不要求把长期 AWS 凭证放入应用；默认临时凭证时长为 1 小时（角色可配置更长）。[AWS STS API](https://docs.aws.amazon.com/STS/latest/APIReference/API_AssumeRoleWithWebIdentity.html)
* 在 EKS，Pod Identity 把 IAM role 关联到 Kubernetes service account，而不是把 AWS 凭证分发到容器；AWS 也警告未限制 IMDS 时容器可能拿到节点 role，且容器不是安全边界。[EKS Pod Identities](https://docs.aws.amazon.com/eks/latest/userguide/pod-identities.html)
* Cloudflare Access service token 是 Client ID + Client Secret，可用于自动化系统通过 Access policy；token 可设置到期、轮换、停用和撤销，并在日志中按 token 名称识别。[Cloudflare Service Tokens](https://developers.cloudflare.com/cloudflare-one/access-controls/service-credentials/service-tokens/)

这些产品都应放在“网关/connector 信任域”内。不要把 Vault/AWS/Cloudflare 的长期管理 token 交给 agent；网关只拿到对应 route 的短时、最小 scope 凭证。

## OAuth 标准：把代理调用者与上游身份分开

### OAuth 2.0 Token Exchange（RFC 8693）

RFC 8693 定义 HTTP/JSON STS，用 `subject_token` 和可选 `actor_token` 换取新 token，支持 delegation（保留主体和 actor）与 impersonation（下游只看到被模拟主体）。它特别适合网关把 agent 的入口 token 换成仅面向某一上游资源、较窄 scope、较短 TTL 的 token。[RFC 8693 摘要与 §1.1](https://www.rfc-editor.org/rfc/rfc8693.html#section-1.1)

RFC 明确 token 的签名、加密、proof-of-possession 等安全特征不由交换协议自动决定，部署者仍须选择；因此 token exchange 不能单独解决窃取/重放。[RFC 8693 §1](https://www.rfc-editor.org/rfc/rfc8693.html#section-1)

实现建议：入口 token 的 `aud` 是 gateway/MCP server；gateway 以受控 client 身份向 STS 交换 `aud=upstream-X`、精确 scope、短过期时间的下游 token；将 actor（agent/gateway）信息写入 `act` 或审计事件；绝不把下游 token 返回给 agent。

### DPoP（RFC 9449）

DPoP 在应用层用每请求唯一的签名 proof JWT 将 OAuth token 绑定到公钥；资源服务器校验 HTTP method/URI、时间、jti、access-token hash 和公钥绑定，可检测 access/refresh token 重放。[RFC 9449 摘要与 §3](https://www.rfc-editor.org/rfc/rfc9449.html#section-3)

DPoP proof 证明的是持有私钥，不等于授权；服务端仍需做 scope/audience/主体授权。网关可要求 agent 以设备/运行时生成的 key 做 DPoP，降低“仅复制 bearer token”风险；要保存已用 `jti`/nonce 窗口，且私钥不能被 agent 工具逻辑导出。

### mTLS sender-constrained token（RFC 8705）

RFC 8705 规定 OAuth 客户端用 X.509 mTLS 认证，并把 access/refresh token 绑定到客户端证书；资源服务器确认呈 token 的连接持有对应私钥，从而降低被盗 bearer token 的重放风险。[RFC 8705 摘要与 §3](https://www.rfc-editor.org/rfc/rfc8705.html#section-3)

可在 gateway→upstream 使用 mTLS（网关持证书，agent 不持上游证书），或在 agent→gateway 使用 mTLS/工作负载身份。证书轮换、撤销、CA 信任边界和代理 TLS 终止点必须纳入设计；mTLS 不能替代 scope/audience 校验。

## Workload identity：SPIFFE/SPIRE

SPIFFE 是一组用于动态、异构环境中识别软件系统的开放规范；核心是短生命周期的 SVID，可用于建立 TLS 或签发/验证 JWT。[SPIFFE Overview](https://spiffe.io/docs/latest/spiffe-about/overview/)

SPIRE 是 SPIFFE 的生产实现：Server 管理 trust domain、registration entries 和签名密钥；每节点 Agent 通过 node/workload attestation 验证调用进程，并通过本地 Workload API 向工作负载提供 SVID，支持自动轮换。[SPIRE Concepts](https://spiffe.io/docs/latest/spire-about/spire-concepts/)

推荐把 gateway 和 credential broker 分别注册 SPIFFE ID：`spiffe://trust/gateway`、`spiffe://trust/connector/upstream-X`。网关只允许 connector 的 SVID 访问出站 socket；agent 的 SVID 只允许访问 gateway listener。这样凭证授权依赖工作负载身份而不是可复制的静态 key。

## 如果 agent 通过 MCP/工具协议访问

MCP 2025-06-18 授权规范把 HTTP MCP server 定义为 OAuth 2.1 resource server，MCP client 为 OAuth client；MCP server 必须实现 Protected Resource Metadata（RFC 9728），客户端使用 metadata 发现授权服务器。[MCP Authorization](https://modelcontextprotocol.io/specification/2025-06-18/basic/authorization)

关键强制要求可直接转成网关规则：

1. 客户端在授权和 token 请求都带 `resource`，明确 token 的目标 MCP server（RFC 8707 Resource Indicators）；服务端只接受 audience 指向自身的 token。[Resource Parameter](https://modelcontextprotocol.io/specification/2025-06-18/basic/authorization#resource-parameter-implementation)
2. access token 只放 `Authorization` header，不放 URI query；MCP server 必须验证签发方、有效期和 audience，拒绝为其他资源签发/携带的 token。[Token Usage/Handling](https://modelcontextprotocol.io/specification/2025-06-18/basic/authorization#access-token-usage)
3. MCP server 若调用上游 API，必须使用上游授权服务器签发的独立 token，**不得透传 MCP client 收到的 token**；否则会产生 confused-deputy 和跨资源 token 重用。[Token Audience Binding and Privilege Restriction](https://modelcontextprotocol.io/specification/2025-06-18/basic/authorization#access-token-privilege-restriction)
4. 规范要求短生命周期 token、HTTPS、PKCE、精确 redirect URI；对动态 client/代理还要求防止窃取授权码造成的 confused deputy。[MCP Security Considerations](https://modelcontextprotocol.io/specification/2025-06-18/basic/authorization#confused-deputy-problem)

因此 MCP tool schema 只应暴露业务参数（例如 `repo`, `operation`, `query`），不暴露 `api_key/password/access_token` 参数；返回值做 schema allow-list 和敏感字段脱敏。网关若将上游错误原样返回，也可能把密钥片段、Authorization header 或内部 URL 泄露给 agent，应统一错误映射。

## 权限、审计、防重放和数据外泄边界

### 最小权限与策略

* 网关 token：`aud=gateway`、最小 scope（按 tool/action/resource 分拆）、短 TTL、必要时绑定 DPoP/mTLS。
* 上游 token：由 STS/Vault/云 IAM 在网关内部换取，`aud=具体上游`，更窄 scope；不接受 agent 自带的上游 token。
* 参数策略：工具名、HTTP method、路径、租户、资源 ID、查询分页、body 大小全部 allow-list；禁止任意 URL/任意 header/任意 method 的“通用代理”初版。
* 出站策略：DNS/IP/端口 allow-list、禁止 metadata endpoint（如云 IMDS）、限制重定向和 DNS rebinding；每个 connector 独立 egress 身份。

### 审计与可追责

记录 request id、时间、agent/workload SPIFFE ID、OAuth `sub`/`act`/client_id、token `jti`（只记 hash/指纹）、tool/action、目标上游、策略决策、响应状态、延迟、字节数和撤销/轮换事件。严禁记录 Authorization header、cookie、完整请求 body 或上游 secret；日志字段要有数据分类和留存期限。Vault、Cloudflare、AWS 文档均提供审计/日志入口，但网关仍须建立跨组件 correlation ID。

### 防重放

Bearer token 仍可被复制；优先 DPoP 或 RFC 8705 mTLS sender-constrained token。DPoP 需校验 `iat`、`jti`、`htm`、`htu`、`ath` 和 nonce/重放缓存；mTLS 需校验证书绑定 claim 与当前连接证书。入口 token 和上游 token 都应短 TTL、可撤销/可轮换；token exchange 不能替代这些措施。

### Agent 能看到什么、看不到什么

允许：工具目录/版本、参数 schema、经过授权的业务结果、可操作的错误码、审计 request id。

禁止：用户名、密码、API key、Vault/AWS/Cloudflare 管理 token、上游 bearer token、私钥/证书私钥、原始 Authorization header、任意上游响应头、可推断 secret 的调试输出。即使网关不返回 secret，agent 仍可能诱导上游读取任意 URL 或把数据外传；所以必须做目标 allow-list、响应字段过滤、输出大小限制、DLP/敏感模式检测，并让高风险写操作要求人工确认或独立审批。

## 最小可行落地路线

1. 先实现固定 tool routes 的 gateway/MCP server：OAuth resource server + audience/scope 校验 + HTTPS；禁止通用代理和 token passthrough。
2. 用 SPIFFE/SPIRE 或云 workload identity 给 agent→gateway、gateway→connector 分配可轮换身份；网关到上游先用 mTLS 或短时 token。
3. 接入 Vault database secrets engine、AWS Secrets Manager/STS 或 Secretless connector；将 secret 读取权限只授予 connector，网关/agent 不可读取 secret API。
4. 加入 DPoP（外部 agent 可用）或 mTLS sender constraint（受控运行时可用）、jti/nonce replay cache、撤销/轮换和审计关联。
5. 用攻击测试验证：伪造 audience、把 MCP token 发给上游、重放 token/DPoP、任意 URL/SSRF、redirect/DNS rebinding、错误/日志泄密、sidecar socket 访问、IMDS 访问、route-cache 绕过。

## 针对 Codex、Zcode 等 coding agent 的收窄结论

这类 agent 通常可以执行 shell、安装依赖、读取工作区文件并发起网络请求，因此应把它视为“能运行任意代码的低信任客户端”，而不是普通 API client。目标应表述为：agent 可以使用被授予的能力，但永远不能读取上游凭据材料。

推荐的边界如下：

```text
Codex / Zcode sandbox
  -- 默认拒绝出站网络；只允许访问 gateway -->
远程或独立信任域中的 Agent Gateway
  -- 仅 gateway/connector 能访问 Vault、DB、Redis 和应用网络 -->
MySQL / Redis / 其它应用
```

* gateway 不要和 agent 共用宿主机用户、可读的环境变量、secret volume、Unix 管理 socket、debug/metrics 端口或可读取的进程空间。对于本机 agent，优先使用独立容器/VM/远程 gateway；否则 agent 可能通过 `/proc`、core dump、日志、shell history 或依赖工具读到 secret。
* 对开发环境，优先暴露按任务/项目划分的 capability，例如 `db.read.project`、`redis.namespace.cache`、`app.preview.deploy`，而不是暴露数据库密码或一个任意 TCP 隧道。每个 capability 绑定租户、资源、动作、TTL 和配额。
* 如果为了兼容现有 MySQL/Redis 客户端而使用 Secretless connector，agent 虽然看不到密码，但仍可执行该连接身份允许的全部 SQL/命令。因此必须使用只读、库/表/命名空间隔离、临时数据库或专用测试数据；Secretless 解决的是凭据暴露，不自动解决数据越权。
* 生产环境和开发环境应分开信任域。coding agent 不应拥有生产数据库的通用能力；高风险写操作应通过固定动作 API、审批或独立部署流水线完成。

需要区分两件事：

1. **不让 agent 知道 secret**：由独立 gateway/connector 在出站连接时使用 secret 或短期 token 完成。
2. **不让 agent 取得不该看的数据**：由 capability、行/字段过滤、租户隔离、响应大小限制、审计和人工审批完成。

前者可以通过 Secretless/Vault/STS 实现；后者不能靠“隐藏密码”自动实现。只要 agent 被允许调用任意 SQL、任意 Redis 命令或任意上游 URL，它仍可能读取或外传这些接口授权范围内的数据。

## 关键来源索引

* [RFC 8693 — OAuth 2.0 Token Exchange](https://www.rfc-editor.org/rfc/rfc8693.html)
* [RFC 9449 — OAuth 2.0 Demonstrating Proof of Possession (DPoP)](https://www.rfc-editor.org/rfc/rfc9449.html)
* [RFC 8705 — OAuth 2.0 Mutual-TLS Client Authentication and Certificate-Bound Access Tokens](https://www.rfc-editor.org/rfc/rfc8705.html)
* [SPIFFE Overview](https://spiffe.io/docs/latest/spiffe-about/overview/)
* [SPIRE Concepts](https://spiffe.io/docs/latest/spire-about/spire-concepts/)
* [MCP Authorization 2025-06-18](https://modelcontextprotocol.io/specification/2025-06-18/basic/authorization)
* [Envoy External Authorization](https://www.envoyproxy.io/docs/envoy/latest/configuration/http/http_filters/ext_authz_filter)
* [Vault Auto-authentication](https://developer.hashicorp.com/vault/docs/agent-and-proxy/autoauth)
* [Vault Database Secrets Engine](https://developer.hashicorp.com/vault/docs/secrets/databases)
* [AWS Secrets Manager](https://docs.aws.amazon.com/secretsmanager/latest/userguide/intro.html)
* [AWS STS AssumeRoleWithWebIdentity](https://docs.aws.amazon.com/STS/latest/APIReference/API_AssumeRoleWithWebIdentity.html)
* [EKS Pod Identities](https://docs.aws.amazon.com/eks/latest/userguide/pod-identities.html)
* [Cloudflare Access Service Tokens](https://developers.cloudflare.com/cloudflare-one/access-controls/service-credentials/service-tokens/)
* [Secretless Broker](https://secretless.io/)
