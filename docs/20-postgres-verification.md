# PostgreSQL 控制面持久化验收

> PostgreSQL 控制面存储相关段落已过时，见 [ADR-0023](adr/0023-sqlite-storage-and-proxy-boundary.md)。当前只维护 SQLite；旧 PostgreSQL 迁移、测试和部署记录不是当前支持承诺或待办。上游 PostgreSQL 应用代理不受影响。

日期：2026-10-09。范围：控制面资源与审计的 PostgreSQL/SQLite 共享存储；不是 PostgreSQL 业务连接插件，也不是生产高可用部署验收。

## 实现边界

- `veilway_persistence::DatabaseStore` 通过 SQLx `Any` 实现原有 repository、policy、audit、plugin state ports。原 `SqliteStore` 名称保留为类型别名；`connect_and_migrate` 现在返回 `Pool<Any>`。
- 工厂只接受 `sqlite:`、`postgres://`、`postgresql://`。所有业务 SQL 都是源码中的静态语句，参数统一使用两种数据库均支持的 `$1`、`$2` 等占位符；没有运行时 SQL 重写，也没有将输入插入 SQL 字符串。
- PostgreSQL 使用独立 `migrations-postgres/0001_init.sql`，覆盖 SQLite 0001–0011 对应结构；SQLite 新增 0012、PostgreSQL 新增 0002，为插件 revision 引入激活序号。SQLite 0001–0011 文件及 checksum 不变；各数据库由 SQLx 原生 migration driver 管理事务和历史。
- PostgreSQL 迁移使用 SQLx advisory lock。SQLite 文件数据库在连接和迁移前获取数据库旁的 `.veilway-migration.lock` 操作系统文件锁；内存数据库使用进程内 mutex。锁等待上限为 10 秒，取消、连接失败或迁移失败均释放锁。持久锁文件保留同一 inode，运行期间不能删除；配置的父目录必须存在且可写，工厂不会自动创建目录。Unix 上锁文件必须由当前用户拥有、仅当前用户可访问且为普通文件，符号链接会被拒绝。
- ID、JSON、时间沿用现有 TEXT 表示，数值统一使用 BIGINT；审计布尔值显式保存为 0/1。这样共享 `Any` 的解码不会混用 SQLite INTEGER、PostgreSQL INT4/BOOL 与 Rust 类型。SSH 的 `user` 列在 SQL 中加引号以避免 PostgreSQL 保留字冲突。
- 每个 SQLite 连接设置外键和 busy timeout。匿名内存数据库映射到唯一命名的 `file:` URI，使同一池的连接共享同一数据库、不同池保持隔离；内存池保留连接并禁用后台 idle/lifetime 回收。
- 插件升级与回滚先在事务中对安装记录执行无值变化的 UPDATE，取得数据库行锁后才读取当前 revision，并分配递增的激活序号。升级、回滚及已验证安全状态更新按该序号定位立即前驱，避免时间戳相同或反复回滚打乱顺序；唯一约束保证同一插件最多一个 active revision。其他 workspace 的凭据引用和连接 JSON 保持独立。
- 序号迁移保留全部既有 artifact，并用安装记录中的已验证 provenance 恢复已知 active revision，使其序号位于旧历史末尾。旧数据中已丢失的 previous revision 时间先后无法还原；时间戳相同的旧记录采用确定性顺序回填，后续操作按单调序号排序。
- 数据库连接/迁移失败只输出通用错误，不记录配置 URL 或可能包含数据库凭据的 driver 错误正文。普通 repository 错误向公开调用者统一映射为内部错误。

PostgreSQL 生产连接应使用独立 Veilway 数据库及最小必要权限，并显式配置可信 TLS，例如 `sslmode=verify-full` 与部署提供的 `sslrootcert`。工厂将 PostgreSQL TLS 参数传给 SQLx，fixture 的 loopback 明文连接不作为生产 TLS 证据。

## 可重复的隔离测试

PostgreSQL fixture 固定官方 PostgreSQL 17 镜像 digest：

```sh
docker pull postgres@sha256:b0f9560a2de083e2cc7382e75f808c7381a32852a7ec49117deedb300e552b24
cargo test -p veilway-persistence
cargo test -p veilway-persistence --test database_contract --test repository_contract -- --ignored --test-threads=1
```

四个显式运行的 PostgreSQL 测试分别创建自己的数据库容器，使用随机名称、`com.veilway.test=postgres-persistence` 标签和 `127.0.0.1` 随机端口。fixture 不接受外部数据库 URL，不读取生产数据库配置，结束时删除自己创建的容器。镜像使用 `--pull=never`，因此缺少上述镜像时测试会失败并提示，不能静默跳过。

默认测试继续覆盖 SQLite；需要 Docker 的 PostgreSQL 测试标记 `ignore`，CI 必须使用第二条测试命令明确执行。

## 已验证行为

- PostgreSQL workspace 保存后关闭池，再连接并重复执行 migration，数据与 migration 历史保留。
- 两种数据库共用一组完整 repository contract：workspace/agent、客户端 key hash、session 过期与撤销、capability 范围、tool contract upsert、审计、SSH/ACR/proxy、plugin binding/连接 JSON、升级、回滚与 registry 恢复。
- 空值字段包括 client key 的 agent/revocation/last-used、session run、capability rate、tool contract 输出配置、审计可选字段及 proxy injection name。
- 数值测试包含 `u32::MAX` 和超过 32 位范围的审计量；同时核验 true/false 审计决策。引号、问号和类似 SQL 参数的字符串按字面值保存。
- 不存在 workspace 的外键插入被拒绝；另一 workspace 的查询看不到资源，SSH 更新不能修改其他 workspace 记录。
- 同一 SQLite 池的五个连接均能读取已迁移结构与写入数据，且各连接均执行外键约束；并发独立内存池不会共享资源。
- SQLite 文件数据库两批各 12 个独立进程分别执行首次与重复迁移，24 个进程全部成功，写入的 24 条 workspace 均保留。六项公共工厂测试覆盖锁等待取消、失败释放、特殊字符与 `file:` URI、现有数据库符号链接归一化、危险 sidecar 拒绝、缺失父目录不创建，以及同一命名内存数据库的 12 个并发工厂。
- 真实 PostgreSQL 上八轮、每轮四个同时开始的插件升级保留正确前驱，回滚后的 manifest/security 一致。未验证 admission 状态持久化后，新 registry 将插件恢复为 disabled。
- 两种数据库均验证 A 安装 → 升级 B → 回滚 A → 回滚 B → 升级 C 后，立即前驱为 B。旧 schema 迁移 fixture 包含多个 active revision 和误导性或相同时间戳；迁移保留全部 artifact，恢复已知 active B，随后升级仍以 B 为前驱。
- 既有 SSH 密码/私钥/证书 SQLite 升级测试保持通过，原数据、workspace 唯一性和外键约束保留。

本次收口中，SQLite 工厂与锁的 11 项定向检查通过，四项 PostgreSQL 隔离实库检查全部通过。完整 workspace 与 Clippy 结果以主任务验证记录为准。

## 红灯发现与修复

1. 原 SQLite 专用工厂不能连接真实 PostgreSQL；首个保存并重连 workspace 的公开仓库回归先失败，再通过。
2. SQLx 0.8 的 SQLite `to_url_lossy()` 对内部生成的 `file:...` 内存名称触发 `InvalidPort` panic；`Any` 的每连接 URL 解析还暴露了没有共享同一内存库的问题。专门的五连接结构/数据/FK 回归验证了修复。
3. PostgreSQL READ COMMITTED 下，原来的先 SELECT、后更新 revision 不能序列化并发升级。实际回归出现“4 次升级后 previous 仍是初始 1.0.0”；添加安装行锁后八轮并发回归通过。
4. SQLx 的 SQLite migration lock 是空操作；12 个独立进程同时迁移时，公共工厂回归仅 3 个成功、9 个失败。加入覆盖连接和迁移的文件锁后，两批共 24 个进程全部通过。
5. 反复回滚后继续升级，依赖时间戳的 previous 查询返回 A 而非 B；公开 repository 回归先失败，改用单调激活序号及迁移回填后，两种数据库均通过。

## 尚未由本验收证明

本检查点验证新 PostgreSQL 数据库的迁移与实际仓库行为，不提供 SQLite→PostgreSQL 数据搬迁工具，也不覆盖生产备份恢复、故障切换、连接代理、RLS 或多节点运行时状态协调。应用进程仍通过 policy/repository 的 workspace 范围控制访问；数据库账号本身不是逐 workspace 的隔离身份。PostgreSQL 的独立迁移基线不能套用到已经写入 SQLite migration 历史的数据库。
