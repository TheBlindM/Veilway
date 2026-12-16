# 主密钥无落盘轮换、Vault 密钥后端与短期 SSH CA 证书

日期：2026-12-14。状态：**accepted（已实现）**。

本决策更新并替代 [ADR-0012](0012-workspace-credentials-and-agent-enrollment.md) 中“未配置 `VEILWAY_MASTER_KEY` 时在数据目录自动生成 `master.key` 私有文件”的存储约定，其余关于工作区凭证实体、Agent 盲存及引用完整性的决策保持有效。

## 背景

1. **数据卷同盘风险与无轮换能力**：原先在容器入口设置 `VEILWAY_DATA_DIR=/data` 时，若未显式提供 `VEILWAY_MASTER_KEY`，服务会在 `/data/master.key` 自动落盘主密钥，导致与 `/data/veilway.db` 同卷存放、同卷备份；拿到数据卷或备份副本的攻击者可直接解密静态凭证，且单一静态密钥无法在线平滑轮换。
2. **高敏环境消除静态上游秘密**：对于高敏数据库与 SSH 主机，运维希望网关 SQLite 中不落地目标系统的静态密码或长期私钥，而是按需从外部 Vault / OpenBao 读取字段，或按单次连接动态签发短期（5 分钟）OpenSSH 用户证书。

## 决策

1. **主密钥绝不自动落盘（Keyring + 指纹信封 + 零停机重加密）**：
   - 废除 `master.key` 文件自动生成与读取逻辑；所有非显式本地开发模式（以及任何已存在加密数据的数据库）均强制要求通过环境变量 `VEILWAY_MASTER_KEY` 提供 32 字节主密钥。仅在显式 `VEILWAY_DEV_MODE=true` 且数据库尚无加密记录时，允许生成仅驻留进程内存的临时开发密钥。
   - 支持 `VEILWAY_MASTER_KEY_OLD`（逗号分隔的历史主密钥列表）。密文采用带 8 位 SHA-256 密钥指纹的版本化信封（`vwenc:v1:<fp>:...`）并绑定记录级 AAD（工作区/实体标识），内存密钥使用 `Zeroizing` 擦除。
   - 服务启动校验通过后，自动将历史密钥或旧格式加密的凭证、TOTP 种子、执行日志及密钥后端认证材料重加密至当前主密钥，实现零停机轮换；短期设备配对码校验在轮换窗口内兼容历史密钥。
2. **受控密钥后端（Vault / OpenBao）与 `secret://` 引用**：
   - 平台管理员可配置命名密钥后端（支持 Token、AppRole、Kubernetes ServiceAccount 三种认证方式、租约后台续期、403 有界重认证及按整段路径前缀匹配的 `allowed_paths` 白名单），同时兼容 `VEILWAY_VAULT_*` 环境变量后端。
   - 凭证材料字段支持 `secret://<backend>/<mount>/<path>#<field>` 引用格式：SQLite 仅保存引用路径，网关在建立上游连接时实时解析字段且不缓存明文。
3. **动态 5 分钟 SSH CA 证书（`ssh_ca`）**：
   - 新增 `ssh_ca` 凭证类型，仅记录密钥后端名称、SSH CA 挂载点、签发角色及可选固定 CA 公钥指纹，不保存任何私钥。
   - 每次建立原生 SSH 连接、SSH 跳板连接或部署连接时，网关在内存中生成一次性 `Ed25519` 密钥对，向 Vault SSH CA 申请 `ttl=5m`、带可归因 `key_id`（`veilway:<actor>:<session>`）的用户证书，并在本地严格复核证书类型、公钥匹配、单一 `principal`、有限有效期及无 `force-command` 注入后才发往目标主机。
4. **安全边界声明**：
   - 在仓库根目录维护 `SECURITY.md`，明确静态加密与动态凭据防范的是数据库/备份泄露与凭据长期暴露，宿主机 `root` 及运行进程环境操作者仍属于受信任基础设施边界。
