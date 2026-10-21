# 应用接口合同与 SSH 首个实现切片

日期：2026-10-09。状态：**待实现的接口提案**。配套的 [交互原型](../web/src/features/applications/prototype/README.md) 只操作内存演示数据。

正式控制台另有 [真实应用总览](53-live-application-overview.md)，读取已有 SSH 目标；它尚未实现本文提出的新应用管理与调用合同。

承接 [统一应用配置与类型插件设计](50-application-plugin-design.md)。首个真实闭环是：创建 SSH 应用 → 授予一个 Agent 应用访问权 → 客户端自动认证 → 执行一条命令 → 查看结果和审计。MySQL、Redis 随后复用同一应用管理和调用入口。

## 用户看到的配置

创建时一次填写名称、连接、访问范围和允许操作，高级连接设置按需展开。保存应用和授权 Agent 是两个独立事实；Agent 获得应用访问权后，常规调用按已有配置执行，已允许的写入不再逐次申请。

| 应用类型 | 资源与操作配置 | 实际执行边界 |
| --- | --- | --- |
| SSH | 目标主机、端口、远端账号；允许执行命令、执行时限 | 非交互命令，按远端账号权限执行；工作目录不是沙箱，不提供“只读 shell”承诺 |
| MySQL | 数据库、表/视图；读取、数据写入、结构变更分开选择 | 服务端按实际 SQL 判定操作与资源，结合上游 GRANT；不能信任调用方传入的“read”标签 |
| Redis | 数据库、键范围；读取、写入 | 预设展开为明确命令集合，检查全部键与子命令，结合上游 ACL；具体首批命令待收敛 |

SSH 首次真实实现只需非交互命令与一种已支持的认证方式。原型展示的证书、跳板、MySQL 结构变更等配置不代表已实现；正式表单只呈现运行时实际支持的选项。

## 应用管理入口

以下是建议路径和语义，尚未注册路由。控制台继续使用现有管理员认证和 workspace 权限检查；Agent 身份不能调用配置管理入口。

| 接口 | 行为 |
| --- | --- |
| `GET /admin/application-types` | 返回可用类型、配置/策略 schema、版本和操作说明；前端不执行插件提供的脚本 |
| `POST /admin/workspaces/{workspace_id}/applications` | 校验并原子保存一个应用及其权限；返回服务端分配的稳定 ID 和配置版本 |
| `GET /admin/workspaces/{workspace_id}/applications` | 返回应用摘要；连接结果、启用状态和 Agent 授权分别展示 |
| `GET /admin/workspaces/{workspace_id}/applications/{id}` | 返回可编辑配置与凭据掩码状态，不返回原始凭据 |
| `PUT /admin/workspaces/{workspace_id}/applications/{id}` | 替换配置，含 `expected_version`；版本冲突返回 `409`，避免覆盖别人的修改 |
| `POST /admin/workspaces/{workspace_id}/application-checks` | 检查尚未保存的连接配置；验证主机身份、连通性与认证，不执行业务命令或授予访问权 |

启用/停用通过同一个更新接口修改 `enabled`，无需另建一套状态管理接口。检查失败可以保存配置；启用状态和检查结果保持独立，真实调用仍须通过全部权限校验与上游连接。

SSH 创建请求示意：

```json
{
  "name": "开发服务器",
  "type_id": "ssh",
  "schema_version": 1,
  "connection": {
    "host": "dev.internal",
    "port": 22,
    "username": "developer",
    "host_key_fingerprint": "<已核验的主机指纹>"
  },
  "credential_ref": "<当前 workspace 内的受信任凭据引用>",
  "policy": {
    "operations": ["ssh.exec"],
    "max_duration_seconds": 30
  },
  "enabled": true
}
```

应用内部保存 `id / workspace_id / type_id / plugin_id / schema_version / version / connection / credential_ref / policy / enabled`。类型到插件的映射由服务端维护；创建者不能指定任意插件代码或凭据后端。

凭据通过现有受信任管理路径提供，引用须校验归属和可用性。新建凭据的友好输入界面后续接入此路径，不能用原型中的演示下拉框冒充已完成。连接检查也遵守现有出口限制，返回失败阶段和可操作错误，不回显秘密。检查结果关联连接配置版本与检查时间；只改名称或权限不抹掉历史连接结果，修改连接后标记需要重新检查。

## Agent 发现与调用入口

配套客户端沿用现有 JWT/DPoP，自动生成/复用本地身份、交换短期会话并签名。Skill 描述接入和使用流程，确定性客户端承担密码学与请求处理。首次应用授权通过受信任的用户流程完成，Skill 文本本身不授予权限。

对 Agent 暴露两个逻辑操作，具体 MCP tool 名称可在实现时映射：

- `applications.list`：只返回当前主体可访问应用的 ID、展示名称、类型及有效操作说明；不返回连接账号、凭据引用或全部 workspace 配置。
- `applications.invoke`：输入固定为 `application_id + operation + input`，调用身份由认证上下文获得。

```json
{
  "application_id": "app_<稳定标识>",
  "operation": "ssh.exec",
  "input": { "command": "uname -a" }
}
```

调用请求不能覆盖 host、username、credential、workspace、策略或插件。SSH 命令允许使用远端 shell 语法，Veilway 本机不经过 shell 拼接执行；命令只提交给该应用已固定的 SSH 目标。

SSH 成功结果包含 `invocation_id`、`application_id`、`config_version`、`exit_code`、有界 `stdout/stderr` 与 `truncated` 标记；执行时限来自应用策略并受服务端上限约束。非零远端退出码属于执行结果，连接失败与超时属于明确错误。不能保证超时后所有远端子进程都已终止。

权限拒绝、应用停用、插件不可用、主机身份不匹配、连接失败、超时分别返回稳定错误码。无权查看的应用不泄露其配置或存在性。业务调用不会因连接中断或未知结果而自动重放；客户端只重试能够确认在执行前被拒绝的认证挑战，避免重复执行写入。

## 宿主、插件与 broker 的分工

调用顺序：**认证主体 → 解析应用 → 检查有效权限 → 调度类型插件 → 受信任 broker 复核并执行 → 结果与审计**。

有效权限由应用策略、Agent 应用授权和上游账号实际权限共同约束。策略收紧和停用作用于后续调用；新增操作不会因插件升级默认授给已有 Agent。授权可持有当时的操作上限，用户明确扩大授权后才可使用新增权限，不影响已经允许的普通写入。

宿主给每次 invoke/resume 绑定不可由插件改写的应用 ID、调用 ID、配置版本和授权上下文。插件转换操作并处理结果；broker 根据宿主上下文自行解析连接和凭据，在触及上游前重新核验当前应用及授权。若检查后配置版本已改变，拒绝旧计划并要求重新发起，不能混用旧权限与新连接。

已进入执行阶段的命令不承诺因停用而撤回；停用保证其后获准执行的新调用被拒绝。审计记录调用者、应用、操作、配置版本、授权决定与执行结果；原始凭据不进入插件 RPC、结果或审计，命令和输出按现有敏感数据处理规则裁剪与留存。

保持三个实现责任即可，无需先建通用插件市场：

1. 应用管理负责 schema 校验、保存、策略和授权关联。
2. 调用宿主负责发现、认证、应用作用域、授权与审计。
3. 类型插件和受信任协议 adapter 负责操作语义与实际协议执行。

## 现有代码的必要改造

- 当前 [PluginBinding](../crates/veilway-plugin/src/lib.rs) 按插件内的 workspace 索引，需增加应用实例作用域，使同一 workspace 内两个 SSH/MySQL 应用的连接、凭据和策略互不覆盖。
- 现有旧绑定保持旧路径工作；迁移时为每个既有绑定建立明确的应用归属，并保留原授权范围。不得把旧 workspace 授权隐式扩大到所有新应用。
- [Plugin SDK](../crates/veilway-plugin-sdk/src/lib.rs) 的调用和 continuation 传递应用作用域；新增契约须版本化，不能静默改变旧插件的参数意义。
- [broker](../crates/veilway-server/src/plugin_broker.rs) 增加受信任 `ssh.exec` 执行能力，复用已有凭据解析、SSH 主机校验、预算及审计机制；现有固定部署 action 保持兼容。
- 如果继续以 Capability 承载授权，它是应用策略与 Agent 授权的投影；旧管理入口不能绕过应用策略扩大权限。

## 首个真实切片的验收

这些是未来实现必须覆盖的公开接口测试，原型没有完成这些验收：

1. 创建两个同类型应用并重启服务，配置与权限分别保留，调用分别到达对应测试 SSH 服务。
2. 未获授权、空操作集、已停用、跨 workspace 引用、请求覆盖连接均在执行前拒绝；插件也不能利用 broker 参数跨应用访问。
3. 正确主机指纹允许连接，指纹不符拒绝；私钥只在受信任协议执行路径可见。
4. 改名和修改策略不伪造新的检测结果，连接配置变更使旧检测失效；并发更新触发版本冲突。
5. 非零退出码、输出截断、超时、执行结果未知可被客户端区分，不发生自动业务重放。
6. 一次真实 Agent 调用经过自动会话与 DPoP、应用授权、插件、broker 和审计；禁用应用后的新调用立即被拒绝。

完成 SSH 闭环后再接入 MySQL 与 Redis，分别补充 SQL 资源/操作分类和 Redis 全键权限校验。原型中的读写勾选框不能代替这些协议级验证。
