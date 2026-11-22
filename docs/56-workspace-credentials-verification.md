> **V1 更新（2026-10-28）**：明文揭示接口已停用，相关验证结论不再代表当前行为；当前边界见 [团队托管凭证 V1](72-team-hosted-credentials-v1.md)。

> PostgreSQL 控制面存储相关段落已过时，见 [ADR-0023](adr/0023-sqlite-storage-and-proxy-boundary.md)。当前只维护 SQLite；旧 PostgreSQL 迁移、测试和部署记录不是当前支持承诺或待办。上游 PostgreSQL 应用代理不受影响。

# 工作区凭证管理验收

日期：2026-10-13。范围：[工作区凭证规范](55-workspace-credentials-spec.md)与
[ADR-0012](adr/0012-workspace-credentials-and-agent-enrollment.md)。

## 交付行为

- 工作区拥有独立的 password、keypair、token、certificate 凭证。管理员可以创建、查看摘要、
  编辑名称和描述、轮换材料、显式查看和删除。名称在工作区内唯一，竞争中的重名写入也返回
  `CONFLICT`；轮换保持 ID、创建者和原引用。
- 管理接口遵循现有 `/api/v1/workspaces/{slug}/credentials` 路由约定。
  摘要不含秘密材料。`POST .../{id}/reveal` 必须在管理员审计成功写入后才返回明文；
  审计不可写时返回错误，响应禁止缓存。事件使用现有 `admin_auth_events` 追加式管理审计表，
  保存管理员身份、时间、工作区、请求 ID 和含凭证 ID 的路由，不保存明文，不宣称记录了 IP。
- MCP 只注册 `credentials.list`、`credentials.create`，仍需有效 Agent 身份及 Capability。
  创建返回可绑定的 `credential_id: cred_<UUID>` 和元数据；Agent 没有 reveal、读取秘密、
  更新或删除工具。列表只返回 id、name、kind、description。输入 schema 明确四种材料结构；
  验证失败不会把提交的秘密材料插入错误消息。
- `cred_<UUID>` 解密必须携带 Core 绑定的工作区。跨工作区或无工作区请求失败；本地引用
  缺失时不退回外部 provider。SSH、MySQL、Redis、插件 HTTP、代理、逐跳路由和 TLS 材料
  都传递工作区上下文，既有外部 provider 分支保持兼容。
- SSH 密码使用原密码，数据库/registry 使用 username:password；加密 SSH 私钥传递现有
  private_key_pem/passphrase bundle；TLS certificate 使用证书/私钥 bundle，CA 引用解析
  ca_cert。TLS certificate 与 OpenSSH 用户证书是不同格式，SSH 下拉只提供密码和密钥对。
  本地 token/password 的 HTTP 调用复用有界、禁止重定向、拒绝秘密反射的 HTTP 执行器，
  返回上游结果；不会把 resolve_secret envelope 返回到 HTTP 调用结果中。
- 配置写入与凭证删除在相同工作区事务锁下进行。检查精确引用，包括 SSH/Redis/MySQL、
  registry、proxy、插件绑定，以及其逐跳路由、TLS 引用。一个配置行多次引用同一凭证只计一次。
  被引用时删除返回 409；解除引用后允许删除。
- 控制台提供创建、编辑/轮换、查看/复制和删除。引用与引用计数随相邻配置变更刷新；
  新建应用支持选择工作区凭证或创建密码/密钥。关闭弹窗、组件卸载和切换工作区清除秘密
  表单与已查看明文，并丢弃迟到响应。密码材料不被自动 trim。名称和描述提示对授权 Agent 可见。

## 密钥与存储

密文使用 AES-256-GCM、随机 96 位 nonce。SQLite 0021 / PostgreSQL 0011 为既有
SQLx Any 模型保存 base64 编码密文和 nonce 的 TEXT 列，而非规范草案中的 BLOB/BYTEA；
编码不改变加密保护，也不向 API 暴露这些列。实际实现是认证加密，不宣称额外的 DEK/KEK 信封层。

生产必须注入 `VEILWAY_MASTER_KEY`，支持 32 字节的 hex / base64 编码。
只有配置层验证的显式开发模式（`VEILWAY_DEV_MODE=true/1/yes`）才允许自动生成开发文件；
`VEILWAY_DATA_DIR` 默认 `.veilway`，文件为 `master.key`。Unix 下文件要求当前用户所有、
权限 0600、普通文件且不是符号链接。通过私有临时文件、fsync 和原子 hard link 发布完整
密钥；并发创建不会覆盖另一个进程的密钥。损坏或不安全文件不会被替换，加载失败没有零密钥回退。

已有凭证时，开发文件缺失不会生成替代密钥；启动还会用一个已有记录检查配置密钥，错误
密钥拒绝启动。该检查确认密钥匹配，不代表逐行数据库完整性扫描。Git 与 Docker build context 排除默认数据目录、scratch、master.key 与主密钥临时文件。
数据库备份须独立安全保存
原主密钥；直接更换变量不会重新加密历史数据。元数据用 `DatabaseStore::new`，需要加解密
的调用方必须显式使用 `with_master_key`。`--migrate` 保持无需主密钥。

## 验证记录

验收通过统一服务 HTTP/MCP、公开 repository/provider、真实网络和浏览器行为执行。
加解密内部辅助函数测试已移除，密文、错误密钥及损坏数据由公开存储合同验证。

| 检查 | 结果 | 日志 |
| --- | --- | --- |
| SQLite 存储与密钥文件合同 | 3 passed、1 ignored，退出 0 | `/tmp/veilway-credentials-sqlite-final.log` |
| 启动配置与主密钥门禁 | 6 passed，原有 5 秒期限，退出 0 | `/tmp/veilway-credentials-startup-confirmed.log` |
| 统一 HTTP/MCP、真实 HTTP/SSH 通道 | 7 passed，退出 0 | `/tmp/veilway-credentials-unified-final.log` |
| PostgreSQL 17 存储合同，显式运行 ignored | 1 passed；包含隔离、轮换、重名和绑定/删除竞争 | `/tmp/veilway-credentials-postgres-final.log` |
| Web 单测 | 80 passed | `/tmp/veilway-credentials-web-unit-verified.log` |
| fixture Chromium | 26 passed | `/tmp/veilway-credentials-web-browser.log` |
| 最终独立 binary + SPA + SQLite Chromium | 5 passed；凭证流程包含双目标引用、轮换、审计与删除 | `/tmp/veilway-credentials-web-live-verified.log` |
| Web types/build、lint、format | 退出 0 | `/tmp/veilway-credentials-web-{build,lint,format}-final.log` |
| 默认并行 Rust workspace | 退出 101；已报告 203 passed、5 failed、66 ignored；停在容器恢复 fixture | `/tmp/veilway-credentials-workspace-final.log` |
| 冻结源码后串行 Rust workspace（`-- --test-threads=1`） | 同样退出 101，203 passed、5 failed、66 ignored；不是全量通过 | `/tmp/veilway-credentials-workspace-frozen.log` |
| 容器恢复 fixture 单独默认并行执行 | 11 passed，退出 0，未修改源码、期限或断言 | `/tmp/veilway-credentials-recovery-diagnostic.log` |
| `cargo clippy --workspace --all-targets --locked --offline -- -D warnings` | 退出 0 | `/tmp/veilway-credentials-clippy-complete.log` |
| Rust format 与 credential 无默认 feature | 退出 0 | `/tmp/veilway-credentials-{fmt-final,minimal}.log` |
| Core 正常依赖树 | 无 Plugin SDK、独立应用插件、opensrv-mysql | `/tmp/veilway-credentials-tree-final.log` |
| 产品服务 binary 构建 | 退出 0 | `/tmp/veilway-credentials-server-build-verified.log` |

新集成测试最初把 capability 撤销成功码写成 200；按现有 204 契约修正测试。
首次 live browser 的 Password 标签选择器命中了类型 radio；改为模态框内的 password input，
复跑通过，没有放宽产品权限或断言。早期工作区检查遇到实现期间源码/构建时间不一致及
若干严格 Clippy 条件分支诊断；修正后全部目标的严格 Clippy 通过。

一次凭证启动 target 的 5 项全触发超时，单线程调查为 1 passed / 4 failed；保留
`/tmp/veilway-credentials-targeted-verified.log` 与 `/tmp/veilway-credentials-startup-diagnostic.log`。
后续原 deadline 下的最终 6 项均通过。CLI 参数拒绝路径重复测得约 4–54 ms；另一次
系统采样显示测试进程启动 27 秒后仅有 96 KiB footprint、无可用 binary images，尚未
进入可观察的测试业务代码（`/tmp/veilway-credentials-launch-sample.log`）。内部磁盘复制
约 58 ms，但复制件的 `--list` 也触发 5 秒 timeout；不能把原因确定为外部 SSD。
预加载尝试未稳定改善结果，已停止并清理仅属本任务的 `--list` 子进程，未更改系统安全设置。

两次全量都在相同 5 个容器恢复 fixture 的 CLI 状态验证处失败：
`dropping_a_host_retains_ownership_until_in_flight_reconciliation_finishes`、
`periodic_recovery_preserves_active_podman_container_while_reclaiming_stale_one`、
`recovery_preserves_containers_without_matching_owner_identity`、
`recovery_reclaims_docker_owned_container_by_full_id`、
`recovery_reclaims_podman_owned_container_by_full_id`。
单独默认并行运行该 suite 11 项通过（6.86 秒），但这不能抹掉全量失败；根因仍未确认。
本任务的凭证、PG、Web、真实浏览器与公开协议合同通过，不宣称已达到工作区全量出口。
分层测试数字与工作区输出有重叠，不相加成独立总数。

测试使用自有临时数据库、私有开发 key、临时服务和有所有权标记的 PostgreSQL 容器，
不读取生产凭证。浏览器 live 禁止 trace、video 和 screenshot；凭证 live 同时覆盖 `VEILWAY_DEV_MODE=yes` 的合法布尔别名。凭证协议矩阵验证 Core
材料格式；SSH 测试另使用真实 SSH 握手和命令通道 fixture，不将其称为生产主机或真实
shell 的部署验收。其余默认 ignored 不当作本次实跑。

## 范围边界

主密钥的 0600 权限不隔离与 Core 同 UID、能读取数据库和密钥文件的本地进程；
Agent 与 Core 的主机/文件访问隔离仍是部署前提。MCP 权限保证不能替代 OS 隔离。

本任务不加入 KMS、主密钥在线轮换/重新加密、外部 Vault/Infisical 新认证方式、跨工作区
借调、Agent 秘密读取或生产发布。管理审计为应用层追加式接口，拥有数据库超级用户权限
的操作者仍属于受信任运维边界；不声称具备外部 WORM 或密码学防篡改存储。
既有 P0–P8 未完成事项继续见完成账本。此次未重建产品容器镜像或运行远程 CI。
