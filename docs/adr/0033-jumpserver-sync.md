# ADR-0033 使用本人 Web 身份同步 JumpServer 资产

2026-12-25 · **已实现，真实环境待验证** · [操作说明](../93-jumpserver-inventory.md)

2026-12-26 [ADR-0034](0034-jumpserver-access-key.md) 扩展凭证库认证和访问密钥签名。第 1、2、4 项中的浏览器会话要求及 HTTP 单次限制继续用于密码和 Bearer 登录。访问密钥后台同步有独立的授权和执行条件。

## 背景

用户确认使用 JumpServer v4.10.16，要求登录后拉取本人有权使用的服务器。更新 [ADR-0032](0032-jumpserver-inventory.md) 第 6 项，保留已有的个人空间、手工录入和逐条授权。KoKo 的 SSH 登录和 Core 的 Web API 认证分属两个会话。解析终端菜单难以可靠获得资产 UUID、账号和授权详情。

## 决策

1. 仅在本地账号本人的管理会话内开放同步。用户自行确认 Web 站点并输入 Web 密码或个人 Bearer 令牌。网关使用应用已有路由和地址策略，只请求固定 API 路径，禁止跟随重定向。默认使用 HTTPS，验证主机名和证书链，支持明确指定的私有 CA。内网 HTTP 例外见下文。不会把已有 SSH 密码或 SSH 问答转交给 Web 站点。
2. 按 [TokenCreateApi](https://github.com/jumpserver/jumpserver/blob/v4.10.16/apps/authentication/api/token.py)、[MFA 接口](https://github.com/jumpserver/jumpserver/blob/v4.10.16/apps/authentication/api/mfa.py) 和[登录审批](https://github.com/jumpserver/jumpserver/blob/v4.10.16/apps/authentication/api/login_confirm.py)处理单次浏览器发起的登录。验证码只用于当前轮。网关只在内存中保留本次登录的会话 Cookie，成功后丢弃。开启自动刷新时短期令牌仅限原账号、浏览器会话、应用版本和站点，最多保留 30 分钟。关闭时同步一次即释放。Agent 没有该接口的调用权限。
3. 每次都检查当前用户身份，分页读取[本人授权资产](https://github.com/jumpserver/jumpserver/blob/v4.10.16/apps/perms/urls/user_permission.py)，并发读取不超过 5 个[授权详情](https://github.com/jumpserver/jumpserver/blob/v4.10.16/apps/perms/serializers/user_permission.py)。仅在 SSH 协议、连接权限、托管账号、唯一用户名及当前登录名约束都满足时生成记录。使用平台 UUID 和实际用户名，排除虚拟账号及需要手工补齐凭据的目标。绝不从上游读取账号密文或凭证明文。
4. 同一网关对同一应用一次只执行一次同步。所有页面和详情完成后，再次核对浏览器及应用，并在 SQLite 事务中合并和审计。同步新增行仅本人可见。已有行保留本地 ID、分组、收藏和授权。从本次组织的完整结果中消失的同组织 API 来源记录标为不可用，撤销其 Agent 权限并使对应连接失效，恢复时需本人重新授权。手工或 CSV 来源记录保留原来的维护方式。
5. 每页最多 100 台，整次最多 10,000 台资产及 10,000 个可用资产账号。网络错误、分页数量变化、重复 ID、身份不符和返回结构不完整都会阻止整批写入。上游清单可能在请求之间变化。同步结果不代替实际连接时的 JumpServer 权限与审批。

## 工作台组织范围

2026-12-26 调整第 3、4 项。未指定组织的请求可能使用默认组织，实际登录成功也会得到空清单。按 [v4.10.16 用户权限](https://github.com/jumpserver/jumpserver/blob/v4.10.16/apps/users/serializers/profile.py)的 `workbench_orgs` 列出本人可进入的具体工作台组织，过滤全局和系统选项。仅一个时自动选定，多个时要求本人选择。组织选择有效期最长 5 分钟，且不超过令牌在网关的剩余期限。每个选择只能提交一次。取消时清理待选状态。

选择和刷新都重查个人资料及组织权限。选择必须在原候选及当前权限范围内，刷新绑定原组织。向[当前组织接口](https://github.com/jumpserver/jumpserver/blob/v4.10.16/apps/orgs/urls/api_urls.py)、资产列表及所有详情传递 [X-JMS-ORG](https://github.com/jumpserver/jumpserver/blob/v4.10.16/apps/orgs/utils.py)，核对实际组织编号。即使列表为空，也要先确认当前组织。组织权限变更或编号不匹配时终止本次同步。

迁移 0052 保存独立的组织 UUID，仅在这一范围内应用快照和撤权。旧记录按相同资产 UUID 与登录名正向匹配后补齐归属。未归属的旧记录不因缺席某个组织而失效。已有归属的组合出现在其他组织时拒绝整批写入。可编辑的分组只用于展示。HTTP 同步等待选择期间短暂保留令牌，完成后不再保留。

## 本人可见的资产文件夹

2026-12-26 扩展第 3、4 项。按照 v4.10.16 的[授权资产与节点字段](https://github.com/jumpserver/jumpserver/blob/v4.10.16/apps/perms/serializers/user_permission.py)，读取资产的 `nodes` 关联，在同一 `X-JMS-ORG` 下分页请求[本人可见节点](https://github.com/jumpserver/jumpserver/blob/v4.10.16/apps/perms/api/user_permission/nodes.py)的 `/api/v1/perms/users/self/nodes/`，通过节点 UUID 取完整的 `full_value`。忽略上游收藏和未分组等虚拟节点。直接授权的资产可能没有可见节点，保留资产并显示无文件夹信息。跳过没有关联到可用账号的空目录。节点分页异常、路径无效、组织冲突或请求失败时放弃整个快照。

迁移 0053 将组织名和去重后的多条路径作为只读展示数据保存，旧数据待对应组织再次完整同步后补齐。每次最多读取 50,000 个节点，每条记录最多 128 条路径、合计 64 KiB，每条路径最多 4,096 个字符。节点索引与写入的路径各限制在 16 MiB 内。控制台按组织名和路径构建树。Agent 在已授权的记录中按组织名和完整目录筛选，按路径段匹配后代。授权绑定本地记录，文件夹变动不扩大授权，也不会撤销已有的单条授权。文件夹不参与生成 SSH 登录名。

## 内网 HTTP 例外

2026-12-25 根据实际部署仅开放 HTTP 的情况，调整第 1 项原先仅允许 HTTPS 的决定。用户必须主动输入 HTTP 根地址，并在每次登录前确认明文传输风险。网关要求显式确认，拒绝同时传递 CA 或请求自动刷新。HTTPS 失败时不会改用 HTTP。同步结束后网关丢弃本次令牌，令牌在上游的有效期仍由 JumpServer 控制。

网关在发起登录时解析地址，仅选择 IPv4 私网地址、共享地址段 `100.64.0.0/10` 或 IPv6 唯一本地地址，回环地址仅供开发模式使用。登录、MFA、审批和资产读取都使用同一目标 IP，保留原始 Host，沿用应用的路由和地址限制。拒绝在 HTTP 上传递标记为 [Secure](https://www.rfc-editor.org/rfc/rfc6265.html#section-4.1.2.5) 的会话 Cookie。内网地址限制无法防止网络中的窃听和篡改，应优先部署 HTTPS。

## 取舍

每台资产都需要一次详情请求，代理超时和上游限流可能影响较大清单。仅使用凭证库中的访问密钥时允许明确开启后台计划。上游撤权在下一次完整同步时反映在本地，实际连接仍受上游控制。多实例部署应对管理请求保持会话黏性。
