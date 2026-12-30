# ADR-0036 HTTP 出站动态换票、多方言请求代签与 SDK 透明重签架构

日期：2026-12-29。状态：**accepted**。关联决策：[ADR-0022](0022-native-connection-sessions.md)、[ADR-0027](0027-inline-application-credentials.md)、[ADR-0029](0029-open-source-v0-1-native-gateway-boundary.md)、[ADR-0031](0031-sqlite-write-queue-revocation-and-recording-quota.md)、[ADR-0033](0033-hierarchical-groups-and-resource-sync-sources.md)、[ADR-0034](0034-isolated-experimental-operation-guard-and-approval.md)。

本决策部分修订 [ADR-0033](0033-hierarchical-groups-and-resource-sync-sources.md) 中关于 `access_key` 凭证仅限控制面资源同步源使用的槽位限制（保留 ADR-0033 的多层级分组与资源同步源全部决策）。

## 背景

`http-tunnel` 目前仅支持无状态静态凭据注入（`none`、`bearer`、`header`、`query`、`basic`），无法覆盖企业中另外两类高频 HTTP 上游：
1. **动态换票类接口**（如飞书自建应用 `tenant_access_token`、企业微信、钉钉及标准 OAuth2 `client_credentials`）：需使用长期凭据换取短期访问令牌并在过期前自动刷新；
2. **动态请求签名类接口**（如火山引擎 TOS 对象存储、火山引擎 OpenAPI V4、腾讯云 API v3 `TC3-HMAC-SHA256`、AWS S3/SigV4、带 HMAC 签名或飞书签名校验的出站 Webhook）：需对每次请求的时间戳、头部与负载实时计算 HMAC 签名。

同时，对现有 `http-tunnel` 与业界零凭据代理的一手调研暴露出四处底层约束：`http::check` 硬编码覆写 `Method::HEAD` 会破坏所有绑定 HTTP 方法的签名；`Host` 无条件附加 `:443`/`:80` 与云厂商虚拟主机规范签名冲突；`ResponseStream` 按秘密全长驻留滑动窗口在压入长 JWT 时会阻塞 SSE 流增量分块，且将公开 `access_key_id` 放入防回显列表会误杀正常对象存储/IAM 响应；本地隧道准入层 `ClientVerifier` 独占 `Authorization: Bearer` 会拦截自带签名的标准 S3/云 SDK。

## 决策

1. **坚守单一 `http-tunnel` 应用类型与扩展 `access_key` 凭证边界**
   - **不新增 `ApplicationType`**：`ApplicationType` 严格对应线缆传输协议（MySQL、PostgreSQL、Redis、HTTP、SSH），不按上游鉴权机制或云厂商拆分类型。动态换票与动态请求签名均在 `http-tunnel` 内通过统一的深模块 `OutboundHttpAuth` 接缝实现，完整继承现有 HTTP 方法/路径白名单、`HttpRequest` 脱敏审计、回显熔断与 [ADR-0034](0034-isolated-experimental-operation-guard-and-approval.md) 操作护栏。
   - **向后兼容扩展 `CredentialKind::AccessKey`**：修订 [ADR-0033](0033-hierarchical-groups-and-resource-sync-sources.md)，允许（且仅允许）`http-tunnel` 主凭据槽位与控制面资源同步源绑定 `access_key`，并不新增结构同构的 `ClientCredentials` 类型。`AccessKey` 增加可选 `session_token` 字段（支持 `secret://` 密钥后端引用及内联凭据提升）以兼容云厂商 STS 临时凭据；换票模式校验 `session_token` 为空；单密钥 Webhook HMAC 复用既有 `token` 凭证。

2. **传输层有状态动态换票（闭合声明式契约 + 内建预设，零脚本）**
   - **置于 `veilway-transport` 而非 `veilway-credential`**：不同于访问平台 `SecretBackend` 的 `SshCa`，换票端点是用户配置的上游业务地址，必须经 `ConnectionDialer` 拨号以强制执行 SSRF/DNS Pinning、复用应用配置的 SSH 跳板机/出站代理 `ConnectionRoute` 与私有 CA `tls_ca_pem`（禁止明文 `http://` 换票与任何 `3xx` 重定向）。支持同源相对路径，异源 HTTPS `token_url` 通过可选第二网络槽位 `token_endpoint` 纳入审批与校验。
   - **闭合声明式模型与预设**：使用有限枚举的凭据提交方式（Basic / Form / JSON / Query）、有界 RFC 6901 JSON Pointer（提取令牌、TTL 与业务成功码，兼容企业微信始终返回 `HTTP 200` + `errcode`）及下游注入位置（`bearer` / `header` / `query`），不引入任何自定义脚本执行面；内建 **飞书自建应用、标准 OAuth2 `client_credentials`、企业微信、钉钉** 预设与自定义声明式配置。
   - **Singleflight 共享缓存与不重放原则**：在 `AppState` 按 `(application_id, config_version, credential_id, credential_revision)` 维护跨连接及共享空间会话的 Singleflight 令牌缓存，按 $\min(300\text{s}, \lfloor \text{ttl}/4 \rfloor)$ 自适应提前刷新（兼容飞书剩余 $\ge 30$ 分钟重刷返回原票机制）；凭证停用、轮换或应用变更时立即以 `Zeroizing` 从内存擦除；下游业务请求遇 `401` 仅在 30 秒冷却保护下标记缓存失效，网关绝不缓冲或自动重放业务请求，杜绝非幂等写请求重复执行。

3. **树内多方言请求代签、受控负载需求与预算分离**
   - **自建树内签名模块，不引入 `apache/reqsign` 或 `aws-sigv4`**：复用仓内已有密码学原语实现纯内存可测签名器——以统一四级派生描述符覆盖 **AWS 标准 SigV4**、**S3 SigV4**（单次路径编码，兼容火山 TOS S3 端点 `tos-s3-*`）、**火山引擎 OpenAPI V4**（`HMAC-SHA256`，裸密钥无前缀、终止串 `"request"`）与 **火山引擎 TOS 原生**（`TOS4-HMAC-SHA256`，裸密钥无前缀、终止串 `"request"`）；独立实现 **腾讯云 `TC3-HMAC-SHA256`**（三级派生、规范头键值均转小写、`UNSIGNED-PAYLOAD` 二次哈希）、**通用 Header HMAC**，以及唯一显式声明 `MutateJsonBody` 的 **飞书自定义机器人签名**（在实验性操作护栏审批通过后向顶层 JSON 注入 `timestamp` 与倒置密钥 HMAC `sign` 并重算 `Content-Length`）。
   - **内存缓冲上限与流式传输预算解耦**：显式划分 `StreamPassthrough`、`ReadOnlyBuffer` 与 `MutateJsonBody` 三类负载需求。凡需网关内存缓冲计算哈希或改写 JSON 的路径，硬封顶单请求 `<= 64 MiB`（超限本地短路返回 `413 Payload Too Large`，不拨号上游）；纯流式路径（静态注入、动态换票及 HTTPS 下 S3/TOS `UNSIGNED-PAYLOAD`）允许 `http-tunnel` 将可配置 `max_request_bytes` / `max_response_bytes` 上限放宽至 `1 GiB`、`max_duration_seconds` 上限放宽至 `600s`（默认值保持 `8 MiB` / `32 MiB` / `30s` 不变）。

4. **免 MITM 证书的原生云/S3 SDK 兼容与单 Bucket 虚拟主机对齐**
   - **常量时间准入提取，绝不重演客户端假签名**：吸取 Teleport 跨语言重演 SigV4 假签名屡发 `403` 的教训，`ClientVerifier` 除 `Authorization: Bearer <token>` 外，支持从专用头 `Veilway-Tunnel-Token` 或客户端签名头 `Authorization: <Scheme> Credential=<token>/...` 常量时间校验本地隧道一次性密钥，并在本地 `0600` 临时目录额外生成 `aws-credentials` 文件供标准 SDK 通过环境变量直接挂载；网关准入后彻底剥离客户端假签名头与残余 `x-amz-*` / `x-tos-*` / `x-tc-*` 认证头重签，对客户端发来的 `aws-chunked` 流式分块帧自动在线解包后以 `UNSIGNED-PAYLOAD` 发往上游 HTTPS。明确不支持客户端离线生成 Presigned URL。
   - **单 Bucket 虚拟主机路径归一化**：针对火山 TOS 等强制虚拟主机域名（`<bucket>.tos-*`）而本地 `127.0.0.1` 触发 SDK 发送 Path-Style（`/<bucket>/<key>`）的冲突，支持绑定单 `bucket` 标识——对携带 SDK 签名的请求强制校验首段为 `/<bucket>`（越权访问其他 Bucket 直接 `403` 拒绝），剥离首段后再执行 `allowed_path_prefix` 校验与上游签名。

5. **分层零副作用探活（`http.check`）、`Host` 标准端口省略与定长防回显窗口**
   - **修复探活与 `Host` 规范化**：移除 `http::check` 硬编码覆写 `Method::HEAD` 的缺陷，对标准端口（HTTPS `443` / HTTP `80`）省略 `Host` 头端口后缀。动态换票模式执行“真实换票校验 + 业务目标路由/TLS 握手”；Webhook、飞书机器人及仅允许 `POST` 的云签名应用默认执行“路由拨号 + TLS 握手 + 凭证与签名完备性校验”（零业务副作用，可选配置只读 `healthcheck_path`）；允许 `GET/HEAD` 的应用发送方法一致的真实签名只读探测。
   - **精确防回显与 SSE 零滞留**：仅将高敏感秘密（长期密钥、STS `session_token`、换出的短期 `access_token` 及飞书机器人 1 小时有效 `sign`）纳入响应防回显集合，排除公开 `access_key_id`；对超长令牌（如长 JWT）提取有界高熵特征切片（单针 `<= 64` 字节）限制 `ResponseStream` 驻留窗口，确保 SSE 流式响应实时低延迟输出。
   - **控制台渐进式预设表单与 URL 智能推断**：`HTTP API` 创建与编辑表单按认证大类（无认证 / 静态凭据 / 动态换票 / 动态请求签名）与服务预设两级渐进披露，并支持从粘贴的上游 URL 自动推断服务预设、`Bucket`、`Region` 与 `Service`（如 `*.tos-*`、`*.tos-s3-*`、`*.tencentcloudapi.com`、飞书机器人路径等）；主流预设首屏手填项控制在 3 项以内，底层声明式参数默认折叠，同时校验火山 TOS 原生与 S3 兼容端点域名不混配。
