# Agent JWT / DPoP transport 与独立持久化审查记录

> PostgreSQL 控制面存储相关段落已过时，见 [ADR-0023](adr/0023-sqlite-storage-and-proxy-boundary.md)。当前只维护 SQLite；旧 PostgreSQL 迁移、测试和部署记录不是当前支持承诺或待办。上游 PostgreSQL 应用代理不受影响。

日期：2026-10-09。范围对应 `docs/34-agent-jwt-dpop-plan.md`。本记录区分实际执行的测试与只读代码审查；不以代码审查替代数据库或密码学测试。

## 实际执行

执行命令：

```sh
cargo test -p veilway-transport -p veilway-proxy
```

结果：退出码 0。`veilway-proxy` 单元测试 6 通过，transport `http_api` 集成测试 59 通过、6 忽略，`proxy_flow` 集成测试 11 通过，共 76 项通过。两 crate 的 doc tests 均无测试。被忽略的是原有、需要专用 Docker PostgreSQL 故障 fixture 的管理员 OIDC 审计测试；本命令未执行这些测试。

本轮使用真实 RSA 签名 JWT、ES256 DPoP proof、来源 key 公钥绑定、数据库 nonce 挑战以及 Axum 公共路由。测试辅助模块没有给 Agent HTTP 请求保留 opaque/Bearer 准入路径。代理集成测试连接本地真实 HTTP upstream，并记录它收到的请求。

| 验证点 | 已观察结果 |
| --- | --- |
| bootstrap 缺 proof、正确 nonce challenge、重试 | 缺 proof 为 401；初次合法 proof 返回 400 与 `use_dpop_nonce` / `DPoP-Nonce`；新 proof 重试为 201，`token_type=DPoP` |
| 资源 Bearer / 缺 proof | 401，无 opaque 或 Bearer fallback |
| 资源 nonce challenge | 401，`WWW-Authenticate: DPoP error="use_dpop_nonce"`、`DPoP-Nonce` 与 `Cache-Control: no-store` |
| 并发复用一份 proof | 同进程并发公共 HTTP 请求只出现一个 200，另一个 401；新的 proof 仍可成功 |
| 同一 sender 跨 session 重用 proof jti | 第二个 session 即使 token、ath、nonce 都正确仍为 401；不同的新 jti 成功 |
| 错误 sender | 另一把有效 ES256 私钥签出的 proof，不能兑换既有绑定 key，也不能使用该 key 已签发的 JWT；拒绝响应不签发 nonce |
| JWT 与持久 grant | 使用受信任 RSA key 重新签名但改变 sub、workspace、client、run、iat/nbf、exp 或完整 scope，仍为 401 |
| key JWK 输入 | 缺绑定、私钥成员、重复 JSON 成员拒绝；列表仅返回 thumbprint，不返回公钥全文 |
| proof 与请求绑定 | 错 method、htu host/path 或 ath 拒绝；重复 Authorization / DPoP / Host 和 foreign Origin 拒绝 |
| 固定外部目标 | HTTP/1 缺 Host、foreign Host、absolute-form 拒绝；HTTP/2 authority 与 Host 冲突拒绝，正确 authority 可成功；query 不进入 htu，Forwarded headers 不改变可信目标 |
| 来源撤销、数据库故障 | key 撤销后 fresh proof 仍拒绝；关闭连接池后为 500，签名正确不能绕过数据库 |
| SSE | 已准入连接在 catalog 复检时保持打开，不重复消费原 proof；撤销 grant 后复检关闭；真实 JWT grant 缩短到 2 秒后，空闲流在 5 秒测试期限内关闭 |
| 代理隔离 | 缺 proof、无效 proof 或 Bearer 请求不触达 upstream；有效请求注入受控上游凭据；原 Agent JWT 与 DPoP 均不向 upstream 发送，即使规则 allowlist 含 `dpop` |
| 既有行为 | audience/scope、key 轮换与撤销、MCP negotiation、catalog SSE、代理路径/方法/审批/审计与管理员 HTTP/OIDC 回归通过 |

实现中，SSE 和 MCP 协议 session 的到期期限由 admission 返回的数据库 `observed_at` 与 grant expiry 派生，再用 `tokio::time::Instant` 定时；不再以网关进程的 wall clock 计算剩余有效期。后续 SSE 检查走 `revalidate_existing_session`，不接收调用方提供的新 token，也不重新消费 admission proof。

在实现前还对旧 `target/debug/veilway-server` 做过公共 HTTP 行为探针：没有 DPoP 的 bootstrap 返回 201，Bearer 且没有 proof 的资源请求返回 200，均不符合新合同。探针停止了自有进程并删除临时 SQLite；本地临时日志为 `/tmp/veilway-agent-dpop-http-red.log`，不含凭据。此探针是旧行为证据，不能当作新实现的测试结果。

## 独立只读审查

审查文件：

- `crates/veilway-persistence/src/agent_identity.rs`。
- `crates/veilway-persistence/src/store.rs` 中来源 key 的解析、插入、轮换、撤销及 session 撤销路径。
- SQLite `0016_agent_jwt_dpop.sql` 与 PostgreSQL `0006_agent_jwt_dpop.sql`，并核对既有 session 索引与外键。
- `crates/veilway-domain/src/agent_identity.rs` 的 proof 接受窗口、nonce TTL、retention 与容量合同。

本次未发现阻断项。审查确认的代码性质如下：

1. JWT 签发、资源准入与 SSE 复检采用 `guard → key → grant` 锁顺序；来源 key 轮换/撤销保持 `key → sessions`，没有持有 key 后反向申请 guard 的路径。SQLite 首个 no-op guard UPDATE 在读取准入事实前获取写锁。
2. 所有锁取得后才读取数据库当前 epoch 秒。PG clock view 使用 `clock_timestamp()`；已提交的水位阻止回拨。可控拒绝在尚未消费 proof、创建 grant 或更新 last_used 时仅提交水位；数据库错误、取消或提交失败不声称已记录可靠观测。
3. nonce 存 digest，并检查 sender jkt、workspace、bootstrap/resource 上下文及有效窗口；nonce 可重复使用。proof 以整个数据库的 `(jkt, SHA256(jti))` 去重，既不按 session 分割，也不在 key 撤销后释放。
4. 130 秒 replay 保留期覆盖 120 秒最大 proof age、5 秒 future skew 和 5 秒余量。GC 分两次事务：先可靠提交 cutoff 水位，再重新取得 guard 并复核时间，只按第一次已提交 cutoff 删除。删除阶段的新时间不会扩大本轮回收范围。
5. proof 消费、grant 写入和 last_used 原子提交；容量拒绝不会淘汰仍可能有效的 proof。容量触顶先结束拒绝事务，独立分批 GC，再最多重试一次。
6. JWT claims 与重建的完整持久 grant 逐项比较，同时检查来源 key 当前撤销状态、绑定、audience、scope ceiling 和 TTL ceiling。存储格式损坏时拒绝，不把有效签名当作持久授权的替代品。
7. 两套迁移均不为旧 key 虚构 sender binding，而是撤销旧 key；仅把 active 旧 session 改为 revoked，保留 expired/revoked 历史。SQLite 重建表恢复 workspace、expiry、client-key 索引；新 JWT 行不保存 opaque token hash。replay/nonce 表不通过主体外键级联提前删除。

本审查不代表已经量测生产 QPS。全局 guard 序列化属于当前一致性取舍；具体多进程、PostgreSQL、时钟故障、提交故障与旧 schema 升级执行结果由持久化验证记录说明。

## 公开 origin 构造器的补充回归

新增公共入口测试 `crates/veilway-transport/tests/agent_origin.rs` 后执行：

```sh
cargo test -p veilway-transport --test agent_origin --offline
```

修改构造器之前，首次运行即 1 项通过、退出码 0：`/a/..`、`/a/../`、`/.`、`/%2e`、`/a/%2E%2E` 和普通非根路径已经拒绝；无 path 与根路径 `/` 均接受并规范化为相同 origin。检查发现底层 `canonical_dpop_htu` 已拒绝点段，因此没有复现“URL 归一化后接受非根原始路径”的漏洞，也没有产生失败的 red 结果。

随后给 `AgentAuth::new` 补上独立的原始路径检查：在 URL 解析前，原始 origin 只允许无 path 或恰好 `/`，减少 origin-only 合同对通用 htu 校验的依赖。相同命令再次运行仍为 1 项通过、退出码 0。这是边界强化与回归覆盖，不是已复现安全漏洞的修复。此项独立于上面的 76 项统计。

## 独立复核后的补充

`proxy_upstream_or_handler_failure_does_not_release_a_consumed_proof` 已由统一执行方实际定向运行：**1 项通过，退出码 0**，日志 `/tmp/veilway-checkpoint28-proxy-consumed-failure.log`。真实 upstream 分别返回 503，或回显凭据触发 handler 502；合法 proof 准入后失败，同一份 proof 重试为 401 且 upstream 调用数保持 1；新 proof 携带相同 POST/path/body 再执行一次，计数为 2。这区分 DPoP 重放拒绝与业务幂等；此项为上述 76 项之外的补充。

以下 SSE 增强已定向执行通过（1 passed，2.14 秒，退出码 0；日志 `/tmp/veilway-checkpoint28-sse-db-time.log`）：

- `idle_mcp_stream_closes_at_session_expiry_without_waiting_for_periodic_check`：仅替换临时 SQLite 的 clock view，使 DB epoch 比本机时间快 3600 秒；按独立已知 DB epoch 签 proof iat，并把真实签发的 grant/JWT 调整为相符的 2 秒期限。nonce 交换后初始 GET 必须为 200，空闲 SSE 应在 1.5–5 秒观察窗口内结束。期间无后续 HTTP 请求、无 catalog event、DB clock 保持固定；若误用 `exp - local_now`，流将等待约一小时而触发测试失败。

## 验证边界

独立密码学向量、外部 Node 客户端与真实 TLS 多实例链路由相应身份验证记录报告；本次 76 项测试和 origin 的 1 项补充回归没有替代它们。

## Bootstrap认证头边界补充

独立审查发现bootstrap Bearer缺独立应用长度上限。公共路由测试在关闭数据库后发送4097字节token，
实际红灯为500而非预期的401，证明进入了不必要的数据库访问；日志
`/tmp/veilway-bootstrap-header-bound-red.log`（退出101）。
共享Bearer helper现在在转换文本前限制header value≤4103字节，token非空、≤4096且仅ASCII graphic。
重复header拒绝保持不变，4096上限与管理员配置一致。
同一公共测试修复后1 passed、退出0，日志 `/tmp/veilway-bootstrap-header-bound-green.log`。
超长及空格/Tab凭据在DB前401；4096字节和普通合法语法对照仍到达已关闭DB并返回500。
此项为输入边界修复，不是已复现的授权绕过；不把它计入前述初轮76项。

增强后的SSE公共测试实际1 passed、退出0（2.14秒），日志 `/tmp/veilway-checkpoint28-sse-db-time.log`。
DB固定比主机快3600秒时，初始GET200且空闲流仍按两秒剩余期限关闭。
