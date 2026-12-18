# 应用内联凭据与 HTTP 默认放行策略

日期：2026-12-18。状态：**accepted**。补充更新 [ADR-0012](0012-workspace-credentials-and-agent-enrollment.md)、[ADR-0022](0022-native-connection-sessions.md) 与 [ADR-0024](0024-ssh-route-snapshots.md)。

## 背景

1. 在单应用配置（尤其是单台 SSH 主机、数据库或第三方 HTTP/API 令牌）时，强制用户先前往独立凭证目录创建命名 `Credential` 再返回应用绑定，增加了首次录入步骤，也会在凭证目录堆积大量仅供单一应用使用的秘密。
2. `http-tunnel` 此前默认将允许的方法锁定为 `GET`、请求头锁定为 `content-type,accept,range`、响应头限制在 9 项固定白名单，导致标准 REST / JSON-RPC / API 调用在未手工逐项填写白名单时频繁被网关拒绝。

## 决定

### 1. 应用内联凭据（Inline Application Credential）

- 在同一 `credentials` 加密存储表上新增可选归属列 `bound_application_id`（迁移 `0048_inline_application_credentials.sql`），与既有密钥环加密（[ADR-0025](0025-keyring-rotation-and-vault-ssh-ca.md)）和盲存防披露边界完全一致。
- **与 [ADR-0012](0012-workspace-credentials-and-agent-enrollment.md) 的关系：**
  - 可复用**凭证（Credential）**保持 `bound_application_id IS NULL`、作用域内名称唯一、1:N 跨应用绑定以及“被引用时拒绝删除”的完整性约束。
  - **应用内联凭据**设置 `bound_application_id = <app_id>`，不进入可复用凭证列表、搜索或独立管理/查看接口，严禁被其他应用、旧版目标或同一应用的多个槽位交叉绑定，并在所属应用删除或槽位凭据被替换时在同一事务内自动销毁。
  - 前端直接录入覆盖高频单秘密类型（`password`、`keypair`、`token`，其中出站代理私有 CA 仅含公开 PEM 证书无私钥，按 `token` 存储并在 `route_proxy_ca` 槽位兼容 `certificate`/`token`）；需要成对管理客户端证书链与私钥的静态 `certificate` 及绑定密钥后端的动态 `ssh_ca` 继续通过可复用凭证目录管理。
- **原地提升与 [ADR-0024](0024-ssh-route-snapshots.md) 路线复用扩展：**
  - 用户可将已保存的应用内联凭据原地命名为可复用**凭证（Credential）**（清空 `bound_application_id` 并写入作用域唯一名称），无需重新输入秘密，已有 `cred_<id>` 绑定保持不断流。
  - 在 [ADR-0024](0024-ssh-route-snapshots.md) 的个人作用域 SSH 路线复用中，若所选源 SSH 应用或其前置跳板/代理仍使用内联凭据，控制台显式提示用户通过 `POST /api/v1/workspaces/{id}/applications/{app_id}/inline-credentials/{credential_id}/promote` 将相关内联凭据提升为可复用凭证后再生成独立路线快照，避免跨应用共享未命名的内联凭据。

### 2. `http-tunnel` 默认方法与头过滤策略调整

- 更新 [ADR-0022](0022-native-connection-sessions.md) 与 [连接代理规格](../82-connection-proxy-spec.md) 中 `http-tunnel` 的默认限制：当 `allowed_methods` 留空或设为 `*` 时，允许除 `CONNECT`、`TRACE` 外的标准 HTTP 方法；当 `allowed_headers` 留空或设为 `*` 时，透传除 hop-by-hop 头、`Cookie`、代理头及受网关接管的认证头之外的非敏感请求头；响应头过滤掉 hop-by-hop 头与 `Set-Cookie` 后保留业务 API 响应头，并对所有放行响应头与正文继续执行上游凭据回显扫描与 `101 Switching Protocols` 阻断。
