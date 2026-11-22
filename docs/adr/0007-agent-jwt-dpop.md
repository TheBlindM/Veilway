# ADR-0007：短期Agent JWT与强制DPoP受控客户端

> PostgreSQL 控制面存储相关段落已过时，见 [ADR-0023](0023-sqlite-storage-and-proxy-boundary.md)。当前只维护 SQLite；旧 PostgreSQL 迁移、双库契约和实库验收要求不再适用，上游 PostgreSQL 原生代理继续保留。

日期：2026-10-09。状态：Accepted（受控Agent profile）；对应D-002、P2-02。
本决策保留 [ADR-0006](0006-agent-session-issuance-bounds.md) 的audience、入口scope与TTL上限，
将Agent HTTP授权载体升级为短期JWT，并强制发送方证明。

## 决策

Access token固定使用RS256和`typ=at+jwt`，DPoP proof固定使用ES256/P-256。
管理员在创建client key时预绑定Agent public JWK的RFC7638 thumbprint；服务器不收私钥，
exchange不允许首次认领或覆盖绑定。普通client key轮换继承绑定和权限上限。

`POST /api/v1/sessions`使用长期client key Bearer加DPoP bootstrap proof，成功返回短期JWT。
资源请求只接受`Authorization: DPoP <JWT>`及新的proof，核验实际方法/外部path、token hash、
nonce、签名和公钥绑定；不回退opaque/Bearer。issuer、audience、public origin分别由运维固定配置，
Host/Forwarded不生成信任。原始路径和重复JOSE/JSON/header输入必须无歧义。

每次HTTP准入在线核对来源key、session状态及全部JWT claims与数据库grant。
JWT的jti是SessionId；每次proof的jti独立生成，数据库在安全保留窗口内全局去重`(jkt, SHA256(proof_jti))`。
nonce区分bootstrap/resource且允许复用，proof不能复用。签发、proof消费和last-used原子提交；
RSA签名在事务提交后、锁外完成，签名失败不退还已提交proof。

SQLite与PostgreSQL共用guard→key→session锁序，并在取得全部锁之后读取数据库时间。
可靠提交的高水位检测时钟回拨，拒绝期间不删除proof或退回进程缓存。
GC先提交覆盖删除截止时间的水位再有界删除；proof与nonce容量满则失败关闭，不驱逐有效记录。
全局guard以串行化换取首版跨进程可证明的一致性，生产QPS须单独测量。

SSE只在初始GET/重连消费proof，后续使用已准入grant复检来源/状态/期限，
到期计时采用数据库剩余期限与单调时钟。后续撤销不能回滚已开始的外部副作用。

## 兼容与迁移

SQLite0016 / PostgreSQL0006保留历史、来源和旧hash，撤销旧活动opaque session及缺绑定key。
JWT行显式credential kind且token_hash为空。停止旧服务后迁移；管理员重新绑定公钥并发key，
Agent重新交换。不能通过混合旧新二进制或清空重放状态恢复旧Bearer行为。

提供Node参考客户端，私钥/client key/JWT从受保护文件读取，不作为CLI参数暴露；
仅明确nonce挑战允许一次fresh-proof重试，不跟随带认证的redirect、不自动重试不确定业务结果。
通用MCP客户端必须有每请求签名hook；当前私有bootstrap不声称OAuth token endpoint，
强制DPoP也不声称通用MCP客户端已经兼容。

## 验证与残余边界

合同见 [实施计划](../34-agent-jwt-dpop-plan.md)，分层证据见
[仓库](../35-agent-jwt-dpop-persistence-verification.md)、[密码学与客户端](../36-agent-jwt-dpop-identity-verification.md)、
[HTTP](../37-agent-jwt-dpop-transport-verification.md)及[Web/启动](../38-agent-jwt-dpop-web-startup-verification.md)。
统一出口只按任务计划检查点的实际结果记录。

DPoP不签body/query，不提供业务幂等或exactly-once。泄露完整proof的首次使用竞争、
私钥/管理员身份失陷、未可靠提交的任意时钟跳变均不在防重放保证之内。
Agent OIDC、完整OAuth discovery、通用客户端兼容、多角色、业务幂等、生产TLS/数据库HA与密钥运维仍待验收。
