# Rootless 运行时预检与 Podman 恢复兼容（2026-10-08）

## 已实现边界

管理员设置 `VEILWAY_PLUGIN_SANDBOX_REQUIRE_ROOTLESS=true` 后，服务必须运行于
`container` 模式。Core 在启动恢复前，以及每次启动/重启插件前执行同一受信任
runtime 的 `info --format '{{json .}}'`，失败时不执行 `run`。默认 `false` 保留现有部署，
不调用 info；非法或非 UTF-8 配置拒绝启动，避免拼写错误静默关闭保护。

- Docker 必须明确报告 `SecurityOptions` 中的 `name=rootless`；Podman 必须报告
  `host.security.rootless: true`。若两种结构同时出现，全部声明必须合法且一致。
  非 root 容器 UID、程序名称或任意包含 rootless 的字符串不能作为证据。
- info 最多 3 秒、stdout 最多 256 KiB；并发读取和等待避免管道阻塞。
  CLI 非零退出、未知/无效 JSON、过大输出、超时均拒绝。取消终止 CLI 子进程。
  公开错误只使用固定文案，不回显 stdout、stderr、runtime 路径或解析错误。
- CLI 使用清空后的环境和固定 PATH，与 run/清理/恢复一致。管理员 wrapper 必须
  用 `exec` 调用真实 CLI，并固定 socket 和必要的 HOME/XDG_RUNTIME_DIR；不要依赖
  宿主 shell 的 DOCKER_HOST/DOCKER_CONTEXT，也不要在仍有活动实例时切换 endpoint。
- Podman inspect 的无前导 `/` 名称与 Docker 的单前导 `/` 名称均可验证。
  多重 `/`、非规范 UUID、owner/generation/管理标签错误或 ID 不一致均不删除；
  活动实例继续保留，清理始终使用完整不可变容器 ID。

rootless 标志是受信任 daemon 的状态报告，不能替代内核隔离测试或防御拥有
daemon/wrapper 管理权限的操作者。应用权限、凭据、MCP 和插件契约保持现有边界。

## 验证

通过公开 `ContainerSandboxPolicy`、`ProcessPluginHost` 与真实 server 入口进行测试；
默认测试中的 Docker/Podman CLI 是外部进程 fixture，不宣称它们是真实 rootless daemon。

红绿过程实际复现了 rootful 被空预检接受、启动在核验前执行 run、Podman 名称恢复失败，
以及 server 忽略配置拼写/本地模式限制和在预检前进入 owner 恢复的问题，再逐项修复。

```sh
cargo test -p veilway-plugin --test runtime_preflight
cargo test -p veilway-plugin --test container_recovery
cargo test -p veilway-server --test sandbox_startup
cargo test -p veilway-credential --features http
```

本机真实 Docker Desktop 的安全选项为 `name=seccomp,profile=builtin` 和
`name=cgroupns`，没有 rootless。使用固定 socket wrapper、内存数据库和临时目录启动
真实 server，已验证退出码 1、错误 `container runtime did not establish rootless mode`，
owner 目录未创建；未启动容器或修改 daemon 配置。这是实际 rootful 拒绝证据。

本次出口结果：

- `cargo test --workspace --quiet`：228 passed、0 failed、14 ignored；其中默认
  Agent 链路使用既有 SSH/Redis/MySQL 协议 fixture，不冒充真实上游矩阵。
- `cargo clippy --workspace --all-targets -- -D warnings` 与
  `cargo fmt --all -- --check` 通过；russh 0.54.5 的既有 future-incompatibility 提示仍在。
- 单独启用真实 Docker `container_host` suite：9 passed（17.86 秒），其中
  8 项行为场景、1 项子进程 helper。使用已有固定摘要 MySQL Linux/Bash 镜像，
  覆盖其 entrypoint，不启动数据库。测试显式设置
  `VEILWAY_TEST_CONTAINER_REQUIRE_ROOTLESS=false`，仅作为原有 Docker 行为回归。
  结束后只读查询 `dev.veilway.test-run` 标签，未发现残留容器。
- 前端源码未改动，本轮不新增前端构建或 E2E 验收声明。

在有 rootless daemon 的部署环境中，可给现有内核/生命周期 suite 增加硬性要求：

```sh
VEILWAY_TEST_CONTAINER_REQUIRE_ROOTLESS=true \
VEILWAY_TEST_CONTAINER_IMAGE=registry.example.com/plugin-base@sha256:<digest> \
VEILWAY_TEST_CONTAINER_RUNTIME=/absolute/path/to/trusted-runtime-wrapper \
  cargo test -p veilway-plugin --test container_host -- --ignored --nocapture --test-threads=1
```

镜像必须预先存在且提供测试脚本需要的 Linux/Bash 用户空间；wrapper 自行固定 endpoint
时不再设置 `VEILWAY_TEST_CONTAINER_ENDPOINT`。该 suite 保留 UID、capabilities、
NoNewPrivs、seccomp、cgroup、只读 mount、断网与停止/取消/崩溃恢复断言。
它只创建并清理自己唯一标签的临时容器，不启动/重配容器引擎。

## 仍未验收

本轮未配置可用的真实 rootless Docker/Podman 服务端；成功预检 fixture 与本机 rootful 拒绝
不能替代真实 rootless 内核、资源限制及崩溃恢复验收。自定义 seccomp/AppArmor、
正式 Linux 插件镜像发布、真实断电、owner 状态丢失和永久 daemon 故障继续开放。
已有插件初始化波动和 russh future-incompatibility 也不由本改动关闭。

凭据补充回归证明的是进程内环境读取/缓存 TTL 和 Vault 每次读取；外部 shell 更新
不会改变运行中进程环境。动态凭据签发、续租、撤销与 Infisical 仍需独立实现。
