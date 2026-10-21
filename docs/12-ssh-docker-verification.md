# 真实 SSH → Docker 验收（2026-09-30）

## 实际执行的边界

管理 API 注册目标/registry → MCP `deploy.image.pull` → 真实 HTTP CONNECT 或 SOCKS5
→ SSH 跳板 → 独立 loopback SSH 目标执行固定 shell 脚本 → 真实 Docker CLI/daemon
→ 独立、带 bcrypt Basic 认证的 Distribution registry。

目标是测试内启动的 russh 服务，执行宿主 `/bin/sh` 与指定的 Docker CLI；不是 OpenSSH
主机兼容性验收，也不是物理远端生产部署。没有 mock Docker 返回值，没有放宽目标/跳板
主机指纹、Agent 参数或 capability 检查。SSH 目标密码和 registry 密码每次随机生成。

已显式执行三项测试，全部通过：

1. HTTP CONNECT + SSH jump：推送唯一空 filesystem 镜像并移除本地 tag 后，通过 MCP
   真实拉取；Docker inspect 的 RepoDigest 必须匹配之前实际推送的内容。
2. SOCKS5 + SSH jump：错误密码让真实 registry 拒绝登录；MCP 为 error、审计为 error，
   没有产生本地镜像，调用的临时 Docker 配置已删除。
3. SOCKS5 + SSH jump：真实缺失 tag 导致拉取失败；随后的合法调用成功，失败与成功
   各有对应审计记录；两次调用的凭据配置均清理，结果/审计不含测试凭据。

命令文本没有 registry password；真实 SSH channel stdin 收到密码。Docker wrapper
仅选择明确的 daemon endpoint 并记录 `--config` 路径，不伪造命令响应。清理断言发生在
fixture Drop 之前。每个测试自己的容器、匿名卷、临时目录和唯一镜像引用在退出时清理；
没有全局 prune、修改用户镜像标签或使用生产凭据。

## 可复现命令

需要已有 Docker daemon、Docker CLI、POSIX sh/tar、支持 bcrypt/stdin 的 `htpasswd`。
镜像须预先拉取；fixture 使用 `--pull=never`，默认测试显式 ignored，缺配置时不能空运行成功。
本次基线：Docker 29.4.3、固定 digest 的 Distribution 3.1.2（不是最新版本声明）。

```sh
docker pull registry@sha256:ddf754342cfc8acc51a56d5d0ab6af06826461864460636d8bd5c546dab2a7b8
VEILWAY_TEST_REGISTRY_IMAGE=registry@sha256:ddf754342cfc8acc51a56d5d0ab6af06826461864460636d8bd5c546dab2a7b8 \
VEILWAY_TEST_DOCKER_RUNTIME=/absolute/path/to/docker \
VEILWAY_TEST_DOCKER_ENDPOINT=unix:///absolute/path/to/docker.sock \
VEILWAY_TEST_HTPASSWD=/absolute/path/to/htpasswd \
VEILWAY_TEST_REGISTRY_NETWORK=daemon-loopback \
  cargo test -p veilway-server --test deploy_image_pull agent_really_ -- --ignored --nocapture --test-threads=1

# 不依赖 Docker 的管理 API / SSH 协议回归，22 项 + 3 项 ignored
cargo test -p veilway-server --test deploy_image_pull
```

`VEILWAY_TEST_REGISTRY_NETWORK` 两种模式：

- `published-loopback`（默认）：bridge 网络，只将 registry 端口发布到宿主 127.0.0.1。
- `daemon-loopback`（本次实测）：仅此可信测试 registry 使用 daemon host network，
  registry 和 debug listener 都显式绑定 127.0.0.1，端口随机；不发布外部端口。容器仍
  非 root、无 capabilities、no-new-privileges、只读根目录、有界内存/PID、临时数据盘。
  这是测试网络拓扑选项，**不是插件 sandbox 的网络配置**，不能用于证明网络隔离。

本机 Docker Desktop 的 `published-loopback` 模式复现了：宿主请求获得 401，但 daemon
访问相同 127.0.0.1 端口连接被拒绝；容器正常运行并监听。故仅通过上述显式选项把测试
registry 放到 daemon 回环；没有更改 Docker Desktop 设置、insecure-registries、系统
CA 或 daemon 配置。HTTP 仅用于该一次性 loopback 测试，不能推导生产应关闭 TLS。

## 实测发现并修复

- 管理 API 原先拒绝所有带端口 registry，导致合法私有仓库不可注册。先通过 API 测试
  复现 400，再允许经过校验的 hostname/IPv4 + 非零 u16 port；继续拒绝 URL、路径、
  userinfo、注入字符和无效端口。表单同步提示，registry 与镜像 authority 仍精确匹配。
- 真实登录失败原先返回 `isError:false` 与 `status:failed`，审计会误记 success。
  executor 现将非成功 exit 转为稳定的 `UPSTREAM_UNAVAILABLE`，只返回安全阶段消息。
  真实 registry 负例和默认 SSH 故障注入回归均验证 MCP 与审计一致，不透传 stderr。

## 未由本轮验证的事项

本检查点另已通过 `cargo test --workspace --quiet`、
`cargo clippy --workspace --all-targets -- -D warnings`、
`cargo fmt --all -- --check` 及 `web` 的 `pnpm build`（vue-tsc/Vite）。
默认 workspace 中三项真实 Docker 测试为 ignored，实测结果来自上面的单独启用命令。
既有 russh future-incompatibility 提示未在本轮解决。

- 外部 OpenSSH/其他 Docker daemon/registry 产品与版本、registry TLS 私有 CA/mTLS。
- 本检查点未验证请求取消；后续原生 OpenSSH TERM/凭据清理实测见
  [取消验收](13-invocation-cancellation-verification.md)，其 Docker 边界是阻塞 fixture。
  断电/SIGKILL/远端不可达的最终清理仍未证明。未执行 Docker 镜像容器，也不声称镜像应用启动成功。
- rootless Docker/Podman、持久化容器 owner reconciliation、自定义 sandbox profile、
  凭据短租约/自动轮换和其他原计划任务。总体目标保持进行中。
