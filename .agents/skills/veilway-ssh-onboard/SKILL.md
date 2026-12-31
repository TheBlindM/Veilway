---
name: veilway-ssh-onboard
description: 零泄密收编本机 SSH 终端配置（OpenSSH、Termius、T-Shell、Tabby、FinalShell、WindTerm）至 Veilway 个人作用域。当用户要求扫描、导入、同步、迁移或收编本机 SSH 服务器/终端配置到 Veilway 时使用。
---

# Veilway 零泄密 SSH 协同收编

本流程严守 [ADR-0029](../../../docs/adr/0029-open-source-v0-1-native-gateway-boundary.md) 与 [ADR-0030](../../../docs/adr/0030-zero-leakage-ssh-onboarding.md)：**绝不直接读取 `~/.ssh/id_*`、`Termius/IndexedDB`（或系统钥匙串中的 `localKey`）、`t-shell/local.db`、`tabby/config.yaml` 等含秘密的原始配置文件**，全程通过 `@veilway/agent` CLI 完成盲扫与 DPoP 旁路暂存。

## 执行步骤

1. **获取本机 `cli_entry` 与存量应用**
   - 调用 `veilway_status` MCP 工具确认 `status === "ENROLLED"`，读取返回的 `cli_entry` 路径（未配对时先调用 `veilway_login`）。
   - 调用 `applications_list`（必要时配合 `applications_describe`）了解用户个人作用域已有的 `ssh-tunnel` 应用，避免重复暂存。

2. **执行本机脱敏盲扫**
   在配置了网关环境变量（`VEILWAY_URL`、`VEILWAY_USER_ID`）的终端运行：
   ```sh
   node "<cli_entry>" onboard scan
   ```
   该命令仅返回脱敏连接拓扑、`handle`（如 `cand_01`）与加盐凭据去重标签 `cred_tag`，**零密码与私钥落入上下文**。

3. **跨源去重、筛选与语义命名**
   - 合并同一 `(host, port, user, jump_hosts)` 在多个客户端（如 T-Shell 与 `~/.ssh/config`）中的重复候选，优先选择 `credential_state: "ready"` 且带分组/跳板完整信息的句柄。
   - 剔除网关个人作用域已存在的 SSH 主机（或向用户说明可在确认页选择更新凭据）。
   - 为每个保留的 `handle` 拟定清晰的 `suggested_name`、`suggested_group`（支持 `/` 分隔的多级分组路径，至多 8 层，如 `"公司/生产/华东"`），并为多处共享的 `cred_tag` 拟定 `credentials.<cred_tag>.suggested_name`。
   - **安全红线**：`stage` 输入中严禁传入 `host`、`port`、`user`、`route`、`jump_hosts` 或 `proxy`，否则 CLI 将直接拒绝执行。对存在 `route_warnings`（如 `127.0.0.1` 本机代理、`ProxyCommand` 或 Termius `hardware_key_unexportable` 硬件/生物识别密钥）的条目，提示用户在浏览器确认页清理代理、改填网关可达代理或改绑网关密钥。

4. **DPoP 旁路暂存并等待浏览器确认**
   构造仅含句柄与命名建议的 JSON 并调用 `stage`：
   ```sh
   node "<cli_entry>" onboard stage --json '{"items":[{"handle":"cand_01","suggested_name":"生产跳板机","suggested_group":"公司"}],"credentials":{"cred_xxx":{"suggested_name":"公司通用密钥"}}}'
   ```
   - 若所选句柄包含受 Tabby Vault 或私钥口令保护的条目，本机将自动弹出独立安全终端供用户输入一次口令解锁（不经 Agent 上下文）。
   - 人类在自动打开的浏览器确认页点击“确认收编”后，命令自动返回每台主机的最终 `application_id` 与状态（`created_active` / `created_draft` / `skipped`），随后可直接调用 `applications_list` 与 `veilway_tunnel_open` 使用新应用。
