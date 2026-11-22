# 启动门禁、代理审批和交付入口

> PostgreSQL 控制面存储相关段落已过时，见 [ADR-0023](adr/0023-sqlite-storage-and-proxy-boundary.md)。当前只维护 SQLite；旧 PostgreSQL 迁移、测试和部署记录不是当前支持承诺或待办。上游 PostgreSQL 应用代理不受影响。

日期：2026-10-09。对应 P0-02、P1-01/05、P2-01/03、P8-05 的部分要求。
这里记录可复查的范围；不把静态 bootstrap token 视为生产 OIDC，也不把审批拒绝视为完整审批流程。

## 管理员凭据

默认必须显式配置 `VEILWAY_ADMIN_TOKEN`，生产要求 32–4096 个可见 ASCII 字节，禁止已知开发令牌。
推荐通过部署 secret store 提供随机令牌。缺失、空值、控制字符和非法配置在连接数据库之前失败，
错误不包含令牌值；`ServerConfig` 的 Debug 不输出配置字段（数据库 URL 和 registry bearer 也可能含秘密）。

只有 `VEILWAY_DEV_MODE=true` 且监听地址是 literal loopback 才允许开发默认令牌。
开发模式不能监听 `0.0.0.0`、`[::]` 或私网地址；不要把本地开发端口通过反向代理公开。
开发配置不是生产管理员身份管理方案，OIDC、权限与轮换闭环仍在完成账本中开放。

`crates/veilway-server/tests/admin_startup.rs` 通过真实子进程覆盖缺失/短令牌、已知默认值、
控制字符、不回显、显式开发模式和 IPv4/IPv6 loopback；门禁失败时数据库文件不存在。
已有 credential/sandbox 启动测试现在使用独立的显式测试管理员令牌。

## HTTPS 代理审批

原路由只检查 `Decision.allow`，忽略 `approval_required`。真实 upstream fixture 复现：
声明 `proxy.gh` 需要审批后 GET 仍返回 200。现在 broker 和上游调用前返回 HTTP 409 /
`APPROVAL_REQUIRED`，GET/POST 都记录 Denied 审计，输出字节为零；upstream 收到零个请求。
批准/拒绝/到期/幂等状态机尚未实现，这条变更仅修复既有策略的执行缺口。

## 可复现检查入口

- `make install-web`：按冻结 lockfile 安装前端依赖。
- `make check`：Rust format/strict Clippy/workspace test/无 HTTP feature 构建，以及前端 lint/typecheck/test/build。
- `make browser-check`：安装 Chromium 并运行独立 Playwright 交互验收。
- `.github/workflows/check.yml`：分别运行 Rust、真实 PostgreSQL、web/browser、镜像 smoke；只读仓库权限，不发布镜像。
- Rust 固定 1.95.0；Node 24 与 pnpm 11.22.0。CI 远程运行结果必须独立报告，本地命令通过不等于 GitHub Actions 已运行。

## 数据库迁移与容器

`veilway-server --migrate` 只读取 `VEILWAY_DATABASE_URL`，运行对应 SQLx migrations 并退出；
不读取管理员凭据、不装配插件、不监听 API。正常启动仍校验并应用 migrations。
`migration_command.rs` 验证持久 SQLite 文件创建、重复执行和无需 API token。

升级到 client key 来源迁移时，必须先停止所有旧 gateway，完成备份后执行 migration，再启动新版本。
此迁移会一次性撤销无法追溯来源的旧 active session，Agent 需重新交换 key；详见
[ADR-0004](adr/0004-client-key-lifecycle.md)。Compose 的 `depends_on` 只约束新进程启动顺序，
不会替你停止另一实例或仍在运行的旧 server，不能据此采用滚动升级。

`Dockerfile` 分别构建 Vue SPA 和 Rust server，最终只复制 server 与 `/app/web/dist`，运行 UID/GID 10001。
`compose.yaml` 将一次性 migration 的成功作为 server 启动条件；只读 rootfs、drop ALL、
no-new-privileges、临时 `/tmp`，宿主机只发布 loopback 8080。部署 operator 提供 PostgreSQL URL 与管理员凭据。

```sh
docker build -t veilway:local .
scripts/container-smoke.sh veilway:local
docker pull postgres@sha256:b0f9560a2de083e2cc7382e75f808c7381a32852a7ec49117deedb300e552b24
scripts/postgres-container-smoke.sh veilway:local
```

smoke 脚本只创建本次带标签的测试容器/volume，退出自动清理；使用随机测试令牌和独立数据库，
验证 migration、非 root/只读运行、readiness、SPA、未认证拒绝和 SIGTERM。不会清理其他容器或 volume。
Docker 默认 bridge/compose 本身不构成出站 allowlist，生产需由部署网络策略限制 PostgreSQL/secret manager/固定 upstream；
插件 container sandbox 的 network-none 与宿主发布网络是不同边界。

产品镜像不包含应用插件二进制或 SDK，不自动启用插件，也不提供 Docker socket 挂载。
生产插件 runtime/签名镜像、OIDC、egress 策略、备份恢复/retention 与 release/rollback 演练仍需独立验收。

## 执行证据

- 管理员门禁红测：未设置 token 的旧服务器继续初始化并报 listen 错误；修复后 3 个门禁用例通过。
- 代理审批红测：旧实现 GET 返回 200；修复后 9 项代理回归通过，包含 GET/POST 审批拒绝及上游零请求。
- 静态托管红测：未知 `/api/v1/typo` 返回 SPA 200，指向目录外文件的 symlink 返回其内容；修复后导航/资源/边界测试通过，完整 HTTP suite 14 passed。
- 配置/迁移/HTTP/代理六个定向 suite 共 34 passed（3 admin + 4 credentials + 1 migrate + 3 sandbox + 14 HTTP + 9 proxy）。
- Linux arm64 release 编译最初发现 GNU libc 的 `setrlimit` resource 类型与 Darwin 不同；改由闭包推断平台类型，Linux 产品镜像成功构建。
- 干净 Node 24 / pnpm 11.22 安装发现 esbuild 脚本未明确放行；依赖阶段复制只允许 esbuild 的 `pnpm-workspace.yaml` 后安装和前端生产构建通过。
- `scripts/container-smoke.sh veilway:verification` 通过 migration 两次、UID 10001、read-only、readiness、SPA、未认证 401 和 SIGTERM exit 0；测试容器和 volume 已清理。
- `scripts/postgres-container-smoke.sh veilway:verification` 通过真实 PostgreSQL migration、HTTP 创建 workspace、server 重启与持久 HTTP 读取。只创建独立 internal network 和本次临时数据库，不开放宿主端口；随机测试凭据在私有临时文件内，退出清理容器/网络/文件。此 fixture 的 `sslmode=disable` 仅用于该隔离测试网络，不是生产 TLS 配置。
- `make web-check` 通过 format/lint/types、16 单测与 build；另 7 项 Chromium 测试通过。浏览器 API fixture 的范围见[前端验收](21-web-foundation-verification.md)。
- 镜像构建/容器 smoke 是本机 Docker Desktop 的 Linux arm64 实测，不代表远程 GitHub Actions、Linux amd64 或生产集群已通过。
- 检查点 24/25 合并后的冻结源码统一检查已完成：Rust 299 passed、23 ignored，format/strict Clippy/credential 无 HTTP feature 构建通过；19 前端单测、10 fixture Chromium 与 1 真实服务 Chromium 通过。后续 key/MCP 切片没有重新构建本节记录的旧验收镜像；真实服务浏览器使用新构建的本机 Rust 二进制与生产 SPA。
