# ADR-0030 零泄密 Agent 协同 SSH 收编批次

日期：2026-12-26。状态：**accepted**。关联决策：[ADR-0013](0013-ssh-first-use-host-trust.md)、[ADR-0017](0017-browser-device-enrollment.md)、[ADR-0021](0021-account-bound-agent-access.md)、[ADR-0024](0024-ssh-route-snapshots.md)、[ADR-0027](0027-inline-application-credentials.md)、[ADR-0028](0028-ssh-sftp-policy-and-live-activity-feed.md)、[ADR-0029](0029-open-source-v0-1-native-gateway-boundary.md)。

## 背景

开发者本机（OpenSSH `~/.ssh/config`、Termius、T-Shell、Tabby、FinalShell、WindTerm）往往已存有数十台 SSH 主机、跳板链、私钥与 `known_hosts` 主机指纹。若逐台在浏览器手工重录，迁移摩擦极高；若让 Coding Agent 直接读取配置文件或调用写库 API 导入，既会把上游私钥与口令暴露给 LLM 上下文，又违背 [ADR-0029](0029-open-source-v0-1-native-gateway-boundary.md)“禁止 Agent 自行写库扩权”的安全边界。

## 决策

1. **纯 CLI + Skill 协同通道，严守 ADR-0029 MCP 表面边界**
   不新增任何网关或本地 MCP 工具，避免日常会话的 Schema 常驻开销并保持 MCP 仅负责应用目录发现与回环隧道管理。`@veilway/agent` 新增 `veilway onboard <scan|stage>` 子命令，并在 `veilway_status` 中返回本机 `cli_entry` 路径供具备 Shell 能力的宿主 Agent 调用。

2. **本机脱敏拓扑、不可变句柄绑定与三层免填提取**
   - `scan` 仅向 stdout/LLM 输出连接拓扑元数据（来源、别名/分组、`host:port`、`username`、跳板/代理结构、凭据状态）、短效句柄与进程级一次性随机盐凭据去重标签（SSH 私钥优先按公钥指纹计算标签，不与网关存量秘密比对哈希）；本机状态目录（`0700/0600`）仅保存句柄定位索引，零明文秘密落盘。对省略 `IdentityFile` 的 OpenSSH 主机块，按 `id_ed25519 > id_ecdsa > id_rsa` 推断关联默认私钥并将同机其余默认私钥纳入候选池。
   - **防篡改端点绑定**：`stage` 仅允许 Agent 筛选句柄并提交展示建议（应用名、分组名、备注、可复用凭证名），严禁修改句柄绑定的 `host`、`port`、`username` 或跳板路线，阻断恶意提示词注入通过篡改目标地址诱骗网关测活外带真实密码。连接地址或代理修改（如清理 `127.0.0.1` 本机代理）仅限人类在浏览器确认页执行。
   - **三层免填提取**：本机可直接解密的配置（T-Shell `vault.key`、Termius 本机离线缓存 + 系统凭据库 `localKey` 热快照、无口令私钥、FinalShell 默认本地密文、未加锁配置）在本地进程内存中静默直解（Termius 因主机地址与用户名同样由 `localKey` 加密，在 `scan` 阶段仅于内存中解出脱敏拓扑与加盐标签，`localKey` 与秘密均不落盘；对 Touch ID / Windows Hello / FIDO2 等硬件芯片绑定不可导出的密钥标记 `hardware_key_unexportable` 告警）；受主口令或系统钥匙串保护的条目（Tabby Vault、WindTerm 主口令、加密私钥口令、OS Keychain）仅对所选句柄弹出本机独立安全终端执行单次解锁批解；仅源工具未保存秘密、硬件隔离私钥不可导出或用户跳过本机解锁时回退浏览器补填。

3. **网关主密钥盲存的收编批次（Onboarding Batch）**
   - `@veilway/agent` 使用已登记设备的 DPoP 会话将所选候选与秘密直传网关，创建绑定 `(user_id, installation_id)`、默认 **30 分钟 TTL** 的 **收编批次**，与正式应用、应用草稿及凭证物理隔离。
   - 网关立即以 `VEILWAY_MASTER_KEY` 密钥环（`Aes256Gcm`）盲存秘密，**任何查询接口均零秘密回显**；拒绝浏览器 URL `#fragment` 端到端临时密钥方案，避免跨浏览器打开、控制台内待确认横幅直达及企业 OIDC 登录跳转丢失 `#fragment` 的脆弱性。

4. **人类确认、ADR-0027 凭据分流、本机 `known_hosts` 信任延续与最小权限入库**
   - 同账号登录用户在浏览器确认页（支持增量判重默认跳过已存在的 `(host, port, user, route)` 应用、按源分组对齐创建个人作用域单层或多级 `Application Group` 目录树）点击确认后：批内被多处/跨跳板槽位引用或源端显式命名的凭据建为可复用 **凭证（Credential）**，单应用单槽位独享凭据建为 **应用内联凭据（Inline Application Credential）**；跳板链展开为 ≤ 4 跳静态 `ConnectionRoute` 快照（[ADR-0024](0024-ssh-route-snapshots.md)）。
   - **主机信任三态衔接**：网关并发测活观测到的主机公钥若命中本机 `known_hosts` 候选指纹集则直接固定信任；本机无记录则按 [ADR-0013](0013-ssh-first-use-host-trust.md) 首次自动记录；**本机有记录但不匹配时拒绝激活，强制落为应用草稿并展示新旧指纹对比告警**。其他测活失败项同样落为 **应用草稿** 保留用户配置。
   - 所有收编创建的 `ssh-tunnel` 应用默认关闭 `allow_sftp` 及全部端口、Unix 套接字、Agent 与 X11 转发（[ADR-0028](0028-ssh-sftp-policy-and-live-activity-feed.md)）。CLI 默认轮询等待批次终态并返回脱敏入库摘要供 Agent 无缝接力。
