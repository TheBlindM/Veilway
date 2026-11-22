# 真实应用总览

> 历史文档。当前内置应用的连接方式和验证范围见 [原生连接运行说明](84-native-connection-operations.md)。

日期：2026-10-09。状态：**A 布局已接入真实 SSH 应用、Agent 接入管理和通用命令调用；MySQL、Redis 仍按同一应用模型扩展。**

此前选定的 A 页面只在开发路由 `/prototype/applications` 展示演示数据，真实 SSH 目标则保存在工作区中。正式控制台没有“应用”入口，用户无法从已选布局找到已创建的服务器。

现在 `/applications` 使用 A 的卡片与搜索结构，进入正式构建和正常管理员认证流程；侧栏、首页及默认登录落点都指向应用总览。显式的工作区链接及登录返回地址继续有效。

页面通过 `GET /api/v1/workspaces` 和每个工作区的 `GET /api/v1/workspaces/{slug}/ssh-targets` 读取已保存的连接，展示名称、地址、账号与工作区。同名连接按工作区和目标 ID 区分，搜索和工作区筛选只影响展示。点击卡片可看配置详情并进入 Agent 接入或所属工作区的连接管理区。

Agent 接入面板通过 `GET /api/v1/workspaces/{slug}/agent-connections` 显示等待安装、已接入、已撤销和已过期记录。首次连接一次选择多个应用并复制一份 MCP 配置；已有接入可以增减应用、重签安装配置或撤销访问。安装码和上游凭据不会写入应用列表。页面会先检查 `agent-connection-settings`，本地 HTTP 预览没有可达 HTTPS 地址时直接给出修复提示。

`applications.list` 和 `applications.invoke` 是稳定的应用目录入口。SSH `ssh.exec` 由应用策略、Agent 授权和远端账号共同约束，调用结果写入审计；不把连接细节或凭据返回给 Agent。MySQL、Redis 应用管理将复用同一应用目录和一份 MCP 配置。

验证：真实 Claude Code 通过 npx 配置完成首次 Agent 注册，发现授权 SSH 应用并执行 `whoami`，返回 `nextsmile`；记录见 [真实 SSH Agent 验证](../.scratch/real-agent-ssh-report.json)。同时通过前端生产构建、66 项单元测试、lint、typecheck 和格式检查。
