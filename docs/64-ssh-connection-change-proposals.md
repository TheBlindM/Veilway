# SSH 连接变更提案与 Owner 审批

> PostgreSQL 控制面存储相关段落已过时，见 [ADR-0023](adr/0023-sqlite-storage-and-proxy-boundary.md)。旧 PostgreSQL schema、双库契约、Docker fixture 和显式启用命令仅为历史记录，不作为当前运行指引或验收门禁。当前只维护 SQLite，上游 PostgreSQL 原生代理不受影响。

日期：2026-10-19。依据：[工作区共享方案](62-multi-user-workspace-sharing-design.md)、[首版实现](63-workspace-sharing-implementation.md)、[ADR-0015](adr/0015-workspace-members-and-agent-operation-authority.md)。

本文记录工作区共享首版明确保留的“Editor 连接变更提案 / Owner 审批”缺口。此前的 Editor 只能修改应用名称与说明，任何敏感连接修改都必须由 Owner 直接完成。

## 行为

- Editor 可以针对自己可见的 SSH 应用提交连接变更申请，包含主机、端口、登录账号、凭证引用、认证方式与完整连接路由（代理、跳板）。名称、说明、镜像仓库允许列表和主机指纹不在申请范围内。
- 提交不会改变当前连接，也不会触发网络连接。已授权的 Agent 继续使用原配置，避免把旧凭证发送到未经批准的新主机。
- 同一应用同时只允许一个待审批申请。重复提交返回冲突；申请人可取消自己的申请，Owner 可拒绝或取消。
- 只有工作区 Owner 可以批准。批准时在同一事务内校验申请基于的连接状态仍与当前配置一致，应用变更、提升控制台版本并进入 `review` 状态，关闭该应用的新 Agent 调用。随后立即执行与“检测连接”相同的真实 SSH 检查：首次新主机会记录主机指纹，检测结果写入控制台状态。
- 检测通过后仍需 Owner 使用既有“确认恢复访问”操作恢复 Agent 调用；批准本身不恢复访问。检测失败时应用保持暂停。
- 若 Owner 在申请期间修改了连接（主机、端口、账号、凭证、认证、路由或指纹），申请变为过期，批准返回冲突；不会在旧基线上静默应用。

## 授权与凭证边界

- 创建申请需要 Editor 及以上；批准、拒绝需要 Owner；取消允许申请人或 Owner。平台管理员身份不会自动绕过工作区成员校验。
- 申请可以沿用应用当前已绑定的凭证，这是 Owner 明确批准“把该凭证发送到新主机”的场景。若申请引入当前连接未使用的凭证，该凭证材料必须属于申请人；其他成员的凭证引用会被拒绝。
- 申请正文只包含不透明引用与连接参数，不包含密码、私钥或密文。审批界面显示新旧主机、端口、账号、凭证名称与路由，并提示批准后会把凭证发送到申请目标。
- 申请说明与审批说明只作为评论文本保存，长度上限 2000 字符，不参与执行。

## API

| 方法 | 路径 | 权限 |
| --- | --- | --- |
| `GET` | `/api/v1/workspaces/{slug}/ssh-connection-proposals?status=pending` | Owner 看全部；Editor 看自己提交的；Viewer 为空 |
| `POST` | `/api/v1/workspaces/{slug}/ssh-connection-proposals` | Editor 及以上 |
| `POST` | `/api/v1/workspaces/{slug}/ssh-connection-proposals/{id}/approve` | Owner |
| `POST` | `/api/v1/workspaces/{slug}/ssh-connection-proposals/{id}/reject` | Owner |
| `POST` | `/api/v1/workspaces/{slug}/ssh-connection-proposals/{id}/cancel` | 申请人或 Owner |

创建请求：

```json
{
  "target_id": "…",
  "proposed": {
    "host": "new.internal",
    "port": 22,
    "user": "deploy",
    "credential_ref": "cred_…",
    "authentication": "private_key",
    "connection_route": { "proxy": null, "jump_hosts": [] }
  },
  "note": "迁移到新维护主机"
}
```

批准响应返回已决申请、更新后的应用与检测后的控制台状态。申请列表按创建时间倒序；状态为 `pending / approved / rejected / cancelled`。

## 存储与审计

- SQLite 0029、PostgreSQL 0019 新增 `ssh_connection_proposals`：工作区、目标、目标名称快照、基线连接、申请连接、申请说明、状态、提交人、提交时间、决策人与时间、决策说明。删除应用时级联删除申请。
- 部分唯一索引 `(target_id) WHERE status = 'pending'` 与工作区锁共同保证单待审批申请。
- 管理审计记录 `ssh.connection_change.proposed / approved / rejected / cancelled`，附带认证主体、请求 ID 与路由模板；不记录凭证材料或申请正文。

## 界面

- 应用卡片显示“变更待审批”；详情展示申请的新旧主机、端口、账号、凭证、路由、申请人、原因与状态。
- Editor 在应用详情中打开“提交连接变更”，可沿用当前凭证或选择自己登记的凭证；提交后只读等待。
- Owner 在详情中看到待审批申请，可填写审批说明后“批准并检测”或“拒绝”。批准后沿用既有检测结果与“确认恢复访问”流程。

## 验证

- 持久化合同 3 项：单待审批、批准应用与 `review` 状态、过期基线冲突、拒绝/取消单次性、无效申请拒绝。
- HTTP 7 项 Local 成员回归包含新增端到端流程：Editor 提交、跨凭证拒绝、Editor 不能批准/拒绝、待审批期间连接不变、Owner 批准后应用变更并执行检测、过期申请 409、Owner 拒绝。
- 全工作区 582 项测试中 501 项运行通过、81 项按仓库约定 ignored；新增 3 项持久化合同与 1 项 HTTP 流程均通过。
- Web 82 项通过；类型检查、生产构建、ESLint、Prettier 通过。
- 严格 Clippy（domain/persistence/transport 全 targets）通过；顺带修复 `user_management.rs` 两处既有 `collapsible_if`。
- SQLite 迁移在现有开发数据库副本上从 0028 升级到 0029 成功；本机服务重启前备份数据库，重启后确认迁移完成、健康检查通过。

## 明确范围

- 不支持更改应用名称/说明/镜像允许列表的提案；这些仍按普通元数据或 Owner 直接操作处理。
- 不支持部分批准、修改申请后再批准或多级审批；Owner 只能批准原样内容或拒绝。需要不同配置时由 Owner 直接编辑或申请人重新提交。
- 没有邮件/IM 通知；Owner 在控制台查看待审批申请。
- 检测是真实网络操作；批准后若网络暂不可达，应用保持 `review` 且 Agent 访问暂停，Owner 可稍后重新检测并确认恢复。

## 本机交付

- 升级前备份：`.scratch/workspace-sharing/backups/20261019-132901/veilway-before-proposals.db`，权限 0600。
- `127.0.0.1:8088` 已重启为包含本切片的构建；`/readyz` 返回 200，未登录的申请列表与决策接口均返回 401；SQLite 迁移 29 已应用。
- 现有 1 个用户、1 个工作区、1 位成员、2 个凭证、2 个 SSH 应用与 10 条审计记录保留；`master.key` SHA-256 仍为 `87c619d1…379d82`。浏览器需刷新以加载新的控制台构建。
- 未修改用户真实 SSH 主机，也未代替用户登录控制台或提交/批准任何真实申请；端到端行为由隔离 SQLite HTTP 测试覆盖。
