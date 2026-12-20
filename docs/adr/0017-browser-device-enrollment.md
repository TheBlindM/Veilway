# ADR-0017：公开 MCP 配置与浏览器设备登记

> - 设备应用范围继承与按账号配对的后续演进见 [ADR-0020](0020-simpler-application-and-device-flows.md) 与 [ADR-0021](0021-account-bound-agent-access.md)；静态 `bootstrap` 管理员令牌已随 [ADR-0029](0029-open-source-v0-1-native-gateway-boundary.md) 退役。
> - PostgreSQL 控制面存储相关段落已过时，见 [ADR-0023](0023-sqlite-storage-and-proxy-boundary.md)。当前只维护 SQLite；旧 PostgreSQL 迁移、双库契约和实库验收要求不再适用，上游 PostgreSQL 原生代理继续保留。

日期：2026-10-14。状态：Accepted。来源：Agent 接入流程 V2.0 需求，开发期不保留旧接入兼容。

此决策替代 [ADR-0007](0007-agent-jwt-dpop.md) 中“管理员先创建 client key、公钥绑定，再用 Bearer 交换”的接入入口。ADR-0007 的 JWT/DPoP 密码学、nonce、防重放、数据库时钟、在线撤销与失败关闭原则继续有效。

MCP 配置只含公开 Gateway origin、Workspace slug、客户端显示类型及可运行包。客户端本地生成并持久化 P-256 私钥，以同一 sender 发起 Device Enrollment。浏览器中的已认证平台管理员核对申请，明确选择应用后批准；不默认选择全部资源。客户端持有私有配对凭据并证明私钥持有，原子消费申请，创建独立 Installation；服务器不返回长期 client key。公开码与 Installation ID 均不授权。

Installation 直接持有设备状态、公钥、批准人及显式应用范围。内部复用 AgentId UUID 作为策略主体、client_keys 行作为公钥和会话上限记录，不重新引入 AgentConnection，也不把随机 key hash 发给客户端。Installation 主体不继承工作区全局 Capability，目录与实际准入均只使用该主体的明确授予。

`POST /api/v1/auth/token` 使用 Installation ID 与 DPoP 获取短期 JWT。每个 stdio 进程创建独立运行会话；JWT 与 MCP 协议会话只在该进程内存中使用，续期保留运行会话 ID。正常 EOF 尽力结束自身会话；异常退出记录只表示最近使用时间，不声称在线。

登记前也立即合法处理 MCP initialize，主动打开带公开配对码 fragment 的系统浏览器；未登录先认证，认证后保留同一配对申请。自动开页在跨进程身份锁内记录尝试，避免重复标签；显式 login 可重新打开，headless 或启动失败保留手动入口。打开和查看申请不批准权限。提供本地 status/login 引导。批准后使用现有工具合同和执行路径。业务调用不自动重试；取消既能到达正在执行的调用，也阻止排队或认证准备中的调用执行。

数据库全局认证锁先于工作区锁。观察可靠数据库时间后，业务变更处于 savepoint；领域拒绝回滚业务部分，外层仍提交时间高水位。只有成功消费才提交身份、授权与审计。消费成功但响应丢失时，原 sender 可在十分钟恢复窗口找回同一 Installation；客户端不能用本地验证码期限提前换 key。服务端确认申请不可恢复后，下一次明确 login 或新的 MCP 启动才创建新申请；当前等待进程不自动循环申请。恢复已有 pending 请求时先检查服务端状态，再决定是否打开配对页。

Unix 目录与私钥文件使用 0700/0600、所有者和符号链接校验。Windows 对目录与文件分别验证当前用户所有权和 ACL，写私钥前限制临时文件 ACL；拒绝重解析路径。身份文件不保护同一用户权限下的恶意进程，也不保证物理机器不可克隆。

SQLite 0024/0025、PostgreSQL 0014/0015 新增登记/设备/运行表，并撤销旧托管接入后删除旧连接表；不建立旧设备映射。保留工作区、应用、加密凭证与 master key。部署须先停旧服务、备份，再启动新服务；不混用旧新二进制。

P0 的批准身份限定现有 Bootstrap/OIDC 平台管理员。工作区成员、命名 Access Profile、通用 OAuth discovery、生产规模测量、私钥操作系统保险箱属于后续范围。公开 npm 发布及 Windows/Linux 的真实平台运行必须分别记录证据，不能用 macOS 测试代替。
