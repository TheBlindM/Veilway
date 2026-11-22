# 已过时的 PostgreSQL 控制面迁移

此目录仅保留历史文件，见 [ADR-0023](../../../docs/adr/0023-sqlite-storage-and-proxy-boundary.md)。

当前 Veilway 自身持久化只使用 SQLite，不加载本目录、不新增对偶迁移，也不把 PostgreSQL 迁移或数据库实测作为交付门禁。历史 SQL 不应作为新部署入口，不修改历史文件来假装它们仍受维护。

作为上游应用的 PostgreSQL 原生代理与控制面存储无关，继续保留。
