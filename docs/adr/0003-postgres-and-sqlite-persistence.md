# Share repository behavior across PostgreSQL and SQLite

> **状态：Superseded by [ADR-0023](0023-sqlite-storage-and-proxy-boundary.md)（2026-11-21）** — 控制面存储已统一收敛为嵌入式 SQLite（详见 [ADR-0023](0023-sqlite-storage-and-proxy-boundary.md) 与 [ADR-0029](0029-open-source-v0-1-native-gateway-boundary.md)）。下文仅保留历史决策，双数据库生产部署与 PostgreSQL 控制面迁移均已退役。

生产部署采用 PostgreSQL，SQLite 保留为本地开发和便携部署的适配器。控制面使用一个
`DatabaseStore` 深模块，经 SQLx Any 选择驱动；现有 policy、audit、plugin state ports
仍由同一 store 实现。调用方不选择 SQL 方言，也不能提交 SQL 字符串。
`SqliteStore` 仅作为已有测试和调用方的兼容 type alias。

仓库逻辑使用两种后端共同支持的静态参数化 SQL。标识符、JSON 和时间保留既有文本编码，
计数使用 64 位整数；PostgreSQL 不引入第二套易发生行为偏差的仓库实现。
代价是暂不使用 JSONB、原生 UUID/时间列或数据库 RLS，workspace 约束仍由领域/仓库查询执行。
后续如需专属 PostgreSQL 索引或查询，必须在此模块内明确方言和双后端契约，不向 HTTP 层暴露。

两种数据库使用独立 migration 历史，已发布 SQLite 文件及 checksum 不改写。
PostgreSQL 使用其原生迁移 advisory lock；SQLite 文件迁移需要显式跨进程锁，
不能依赖 SQLx SQLite 的空 migration-lock 实现。内存 SQLite 的各连接需共享同一命名 URI、
逐连接启用外键，且不能因连接池 idle/lifetime 回收而丢失数据库。

插件 revision 变更须在读取状态前取得安装行锁；历史顺序不能仅由墙上时钟排序决定。
数据库凭据、session/client key 明文不进入 repository 输出；错误和 Debug 不输出连接 URL。

验收曾由同一公开仓库契约同时运行于 SQLite 和独立真实 PostgreSQL，另覆盖已有 SQLite schema 升级、
内存池/外键、并发迁移和 revision 回滚。
本决定不提供数据搬迁工具、生产 TLS/HA/备份恢复保证，也不解决多实例 PluginHost 的状态协调。
