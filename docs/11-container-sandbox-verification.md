# 实际容器 sandbox 验收（2026-09-30）

## 当前已证实范围

真实 `ProcessPluginHost` 通过 Docker 29.4.3 / Linux cgroup v2 运行只读挂载的
测试 Plugin RPC runtime，而不是只比较启动参数。五项测试检查：

1. runtime 内核视角：UID 65532、effective capabilities 为零、`NoNewPrivs=1`、
   seccomp filter 生效、memory.max 为 512 MiB、pids.max 为 32。
2. rootfs 和 runtime mount 不可写；`/tmp` 可写但不能执行；没有 UP 的非 loopback
   网络接口。Linux 可带有默认关闭的 tunnel devices，不能把它们误判为活跃出口。
3. 正常 shutdown、action deadline、invoke future 取消、initialize future 取消、
   owning Host 释放后，对应容器被删除。断言发生在测试兜底清理之前。

测试镜像使用已固定的 MySQL 镜像作为现成 Linux/Bash 用户空间，覆盖其 entrypoint
为挂载的测试脚本；**不会启动 MySQL，也不是产品推荐的最小 plugin base image**。
应用插件仍应独立构建为与目标 Linux 架构兼容的 artifact。

## 执行命令

```sh
docker pull mysql@sha256:6ea90827b1100f8f2ae306a539f86d2c264a26ed435a2a9f75551dd5c3aeb242
VEILWAY_TEST_CONTAINER_IMAGE=mysql@sha256:6ea90827b1100f8f2ae306a539f86d2c264a26ed435a2a9f75551dd5c3aeb242 \
VEILWAY_TEST_CONTAINER_RUNTIME=/absolute/path/to/docker \
VEILWAY_TEST_CONTAINER_ENDPOINT=unix:///absolute/path/to/docker.sock \
  cargo test -p veilway-plugin --test container_host -- --ignored --nocapture --test-threads=1
```

镜像必须预先存在。测试不启动/重配 Docker 服务，不挂载 Docker socket 到插件内，
不使用 privileged 或 host networking。每个测试有唯一标签，失败兜底只删除该标签的
测试容器。默认 workspace suite 将这些测试列为 **ignored**，不会将未连接 Docker 的
空运行记为通过；本检查点已显式执行全部五项。

`ProcessPluginHost` 清理 launcher 环境，不自动继承宿主 `DOCKER_HOST`、
`DOCKER_CONTEXT` 或凭据变量。测试生成受信任 wrapper，用明确的 endpoint 选择 daemon。
生产部署同样需要由服务端配置的可信 launcher 正确选择运行环境，不允许 Agent 指定。

## 实测发现与修复

- macOS 上把 plugin 内存限制重复施加到 OCI CLI 导致 spawn 返回 EINVAL。现在本地
  plugin 仍执行原来的进程限制；容器模式通过 OCI 参数在容器内执行内存/进程/CPU 约束，
  不把这些限制误加给受信任的 launcher。测试确认容器内的实际 cgroup 数值未放宽。
- tmpfs `size=16777216b` 被 Linux mount 拒绝；改为无后缀字节数，并保留只读/不可执行
  等真实内核断言及 argv 回归。
- 杀掉 `docker run` CLI 不会杀掉 daemon 拥有的容器。每次运行现分配不可由插件指定的
  UUID 容器名；RAII 清理持有 runtime/name，在取消、退出或 Host 释放时仅对该容器执行
  `rm --force --volumes`。后台清理有界（三次，每次至多五秒），不依赖下一次业务请求。
- 非 root 配置原来只比较字符串 `"0"`，会接受 `"00"`。新增公开配置入口的失败回归，
  改为数值 UID/GID 校验，拒绝零、保留的 `u32::MAX` 和溢出值。

## 不能据此宣称完成的事项

- 当前 Docker Desktop daemon 的 SecurityOptions 没有 `rootless`；非 root 容器
  **不等于 rootless daemon**。rootless Docker/Podman 的真实验收仍需对应环境，
  不能以本测试结果代替，且本轮未更改宿主服务。
- 默认 seccomp 的存在已验证，但自定义 seccomp/AppArmor profile 与逃逸攻击验证
  尚未完成。宿主文件系统广泛隔离和实际应用 Linux artifact 的发布验证仍须检查。
- 后续已增加持久 owner、独占锁与后台 reconciliation，并真实验证 Core SIGKILL
  重启、控制通道暂时不可达及延迟创建，见 [容器崩溃恢复](15-container-recovery-verification.md)。
  实际断电、owner 状态丢失、永久 daemon 故障等不由这些测试证明。
- 真实 SSH 目标上的 Docker login/pull、registry 失败清理由后续的
  [SSH Docker 验收](12-ssh-docker-verification.md) 独立验证，不由本 sandbox 测试推断。

本记录只完成容器模式的一个真实闭环，不代表所有插件/安全/部署任务完成。

## 启动稳定性记录

单独执行五项用例曾全部通过（5.52 秒）。与全量 workspace 测试和 Clippy 同时执行的
一次重跑出现 initialize 的既有 10 秒超时，以及测试等待容器出现的 5 秒超时；其余
三项通过，失败后也未发现该测试标签下残留容器。尚未证明并发是根因，不能把这次
失败归为已修复或用放宽 timeout 隐藏。后续独立复测仅验证当次状态，不替代稳定性
根因分析；与 [已有启动诊断](10-plugin-runtime-startup-diagnostics.md) 一并保留。
全量测试退出后，不修改 timeout 再独立执行当前五项测试，全部通过（4.91 秒），
包括新增 mountinfo 只读标志检查；随后查询该测试标签，未发现残留容器。
