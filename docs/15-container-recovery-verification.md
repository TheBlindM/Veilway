# Plugin 容器崩溃恢复验收（2026-09-30）

## 实现边界

`ProcessPluginHost::with_container_recovery(directory, runtime)` 是公开配置入口。
owner 的持久化、独占锁、活动实例集合、重试及 daemon 检查封装在内部模块，
不扩展 Agent tool 参数或插件权限；应用插件仍是独立安装的产物。

- Server 容器模式要求 `VEILWAY_PLUGIN_SANDBOX_STATE_DIR`。私有目录/文件分别使用
  0700/0600，检查当前 UID、常规文件、单硬链接、末级非符号链接。状态写入并 fsync
  后才可启动插件。JSON 截断/损坏拒绝启动，不偷偷生成新 owner。
- 持久 UUID 标识 owner，每次 Core 生命周期另有 generation UUID。独占文件锁覆盖
  Host、活动 runtime 和退出清理 worker。SIGKILL 关闭本进程的持锁描述符；若有
  fork→exec 期间继承的副本，锁须等这些副本关闭后才释放。状态 inode 不可在运行
  中删除/替换。第二个 Core 不能用同一状态目录清理第一个 Core 的活动实例。
- 启动时先恢复，再允许新 runtime；daemon 查询失败则启动失败。运行期间每 5 秒
  再检查，失败记录安全错误并在下一轮重试，不把不可达当作已清理。
- 每个启动名在发送 `run` 前登记为活动。扫描只选择本 owner 的受管标签，再检查
  name/generation/完整 ID；活动名称保留。删除使用完整不可变 ID，不能因名称复用
  删除新容器，也不执行 label-only prune/global prune。
- 单个 CLI 子进程最多 5 秒、stdout 最多 1 MiB；一轮最多 4096 个候选且总时限
  30 秒。错误/取消会终止 CLI；后续恢复依据 daemon 的容器状态，而非 CLI PID。
- 正常退出或取消仍立即尝试清理；后台与重启扫描补偿清理窗口之后才出现的实例。
  运行时选择必须与 owner 配置一致，不能让插件选择另一套 daemon。

这些标签不是防御恶意 daemon 管理员的认证机制；有 daemon 控制权的管理员本就在
Core 信任边界内。状态应放在支持 POSIX 权限/锁的持久本地文件系统，并由同一服务
UID 使用；不要复制 owner 状态给其他节点，也不要在未处理旧实例时切换 endpoint。

## 红绿与真实验证

使用已固定的 Linux/Bash 测试镜像、Docker Desktop 29.4.3，同一个公开
`ProcessPluginHost` 与真实 daemon，不模拟内部 runtime。没有启动 MySQL。

1. 红：新独占 owner API 尚不存在，公开配置回归编译失败。实现后同目录排他、
   释放再接管通过。
2. 红：真实子进程运行插件长调用，SIGKILL Core，先断言孤儿容器确实存在；
   只做文件锁、不做恢复时，重启回收断言失败。
3. 绿：相同 owner 重启回收孤儿，另一活跃 Core 的容器仍可正常 invoke；断言在
   测试兜底清理之前完成。测试确实检查了退出信号为 SIGKILL。
4. 暂时不可达：仅让该测试的 Core-side launcher 控制命令失败，取消长调用并证明
   孤儿仍在，恢复控制通道后后台将其删除；同 owner/generation 的另一活动 runtime
   继续可用。**没有重启或修改用户 Docker daemon**。
5. 延迟创建：首次清理之后向真实 daemon 创建携带原 owner 标签的停止态容器，
   后台回收它而保留活动实例。这是受控模拟 daemon 延迟完成，不是假造 ps/inspect。
6. 私有状态测试还验证符号链接/共享权限拒绝、损坏身份不覆盖、启动 daemon 不可达
   失败并释放 lease。

命令：

```sh
cargo test -p veilway-plugin --test container_recovery -- --nocapture
VEILWAY_TEST_CONTAINER_IMAGE=mysql@sha256:6ea90827b1100f8f2ae306a539f86d2c264a26ed435a2a9f75551dd5c3aeb242 \
VEILWAY_TEST_CONTAINER_RUNTIME=/opt/homebrew/bin/docker \
VEILWAY_TEST_CONTAINER_ENDPOINT=unix:///Users/benteli/.docker/run/docker.sock \
  cargo test -p veilway-plugin --test container_host -- --ignored --nocapture --test-threads=1
```

当次结果：4 项状态保护测试通过（0.03 秒）；容器 suite 显示 9 项通过（17.92 秒），
其中 **8 项是行为验收，1 项是重入子进程 helper**，不能把 helper 的空单独运行
算成第 9 项安全场景。默认工作区运行仍将这些 daemon 用例列为 ignored。
测试失败兜底仅删除自己随机 test-run 标签下的容器。

随后 `cargo test --workspace --quiet` 全部通过，包含 17 项 Process Host、25 项
默认 SSH Agent（另 5 项显式 ignored）、14 项 Redis Agent、3 项 MySQL Agent；
这些默认 Agent 用例使用其既有协议 fixture，不能把它们当作本轮重新执行的真实服务
矩阵。`cargo clippy --workspace --all-targets -- -D warnings`、`cargo fmt --all -- --check`
和 Bash fixture 语法检查通过。Docker 查询未发现 test-run 标签残留容器。前端未改动，
本轮不另行声称重新执行前端构建。

## 仍不能宣称完成

- 这验证 Core 进程 SIGKILL 后重启，不是拔电、文件系统损坏或跨机器故障试验。
  若 owner 状态丢失/损坏，须管理员恢复原状态或人工核对，不能安全猜测归属。
- 旧版没有 owner 标签的容器不会被接管；永久 daemon 故障期间无法承诺删除。
- Host 生命周期结束后清理 worker 有界退出；此后迟到的 create 由下次 Core 重启
  处理，不承诺没有运行中 Core 时存在常驻清理进程。
- 本机 Docker Desktop **不是 rootless daemon**；Podman/rootless、自定义
  seccomp/AppArmor、其他部署 OS 及实际断电仍需对应环境验收。
- SSH 远端命令的 SIGKILL/主机断电清理不是本地 plugin 容器所有权问题，不由此关闭。
  现有插件启动波动、russh future-incompatibility 和其他原计划事项仍保留。

## 并发启动进程时的 owner lease 释放回归（2026-10-09）

工作区全量测试暴露了 `recovery_directory_has_one_live_owner` 的竞争窗口：空闲
Host 已被 drop，紧接着从公开 `with_container_recovery` 入口重新打开同一目录，
仍收到 `already in use`。原因是无关子进程在 fork 到 exec 之间继承了锁文件的
open-file-description；`CLOEXEC` 只能在 exec 时关闭该副本，父进程仅关闭自己的
文件描述符不能保证这段时间内立即释放 `flock`。

诊断先用四个并发 `/usr/bin/true` 启动 worker 与 128 轮公开入口的
open → 拒绝竞争 owner → drop → 立即 reopen 重现。首次 0.03 秒内第 7 轮失败；
未修复的测试二进制重复运行 10 次全部失败（第 0–8 轮）。随后通过外部子进程
`pre_exec` 的 UnixStream gate 固定 fork→exec 窗口，确认最后一个 owner 的析构
已经发生，但 gate 释放前仍不能重新取得 lease，exec 后立即恢复；确定性红例
耗时 0.02 秒。临时析构日志和诊断分支已删除，保留公开接口回归测试。

修复在 `ContainerOwner` 的最后一个强引用析构时显式执行 `LOCK_UN`，只重试
`EINTR`，不在获取 lease 的公开路径加入 sleep 或重试。创建时记录 PID，析构时
仅原进程可显式解锁，避免 fork 子进程丢弃复制的 Rust owner 时解锁父进程。
该 PID 防护经过独立静态审查；**没有在多线程 fork 后执行 Rust 析构来冒充动态
验证**。实际 pre-exec fixture 只执行异步信号安全的读写系统调用，并在退出时
释放 gate、回收子进程。

生命周期契约为：空闲 Host 的最后一个 owner 引用 drop 后同步释放 lease；
活动 runtime、正在进行的 reconciliation 和退出 cleanup worker 继续持有各自的
`Arc`，直到工作结束才允许新 Core 接管。新增的外部 CLI gate 测试先证明后台
reconciliation 已进入，再 drop Host，并确认竞争 owner 仍被拒绝；解除 gate 后
才观察异步工作的最终释放。空闲 drop/pre-exec 测试没有使用重试或 sleep。
标签、generation、完整不可变容器 ID 校验及删除策略没有改变。

公开回归命令（同一命令在修复前红、修复后绿）：

```sh
cargo test -p veilway-plugin --test container_recovery --locked \
  idle_recovery_owner_drop_allows_immediate_reopen_under_process_activity -- --exact --nocapture
cargo test -p veilway-plugin --test container_recovery --locked \
  idle_owner_drop_releases_its_lease_while_an_unrelated_child_is_before_exec -- --exact --nocapture
cargo test -p veilway-plugin --test container_recovery --locked -- --nocapture
```

修复后 recovery suite **11 项通过，0 失败，6.40 秒**；128 轮的并发进程回归
在最新测试二进制上重复运行 **10/10 次通过**。补跑以下两个真实 Docker 验收：

```sh
export VEILWAY_TEST_CONTAINER_IMAGE=mysql@sha256:6ea90827b1100f8f2ae306a539f86d2c264a26ed435a2a9f75551dd5c3aeb242
export VEILWAY_TEST_CONTAINER_RUNTIME=/opt/homebrew/bin/docker
export VEILWAY_TEST_CONTAINER_ENDPOINT=unix:///Users/benteli/.docker/run/docker.sock
cargo test -p veilway-plugin --test container_host --locked \
  restart_recovers_killed_core_without_removing_another_owners_container \
  -- --ignored --exact --nocapture --test-threads=1
cargo test -p veilway-plugin --test container_host --locked \
  container_is_removed_when_owning_host_is_dropped \
  -- --ignored --exact --nocapture --test-threads=1
```

- SIGKILL 后重启恢复、保留另一 owner 的活动容器：1 项通过，1.31 秒。
- owning Host drop 后真实容器清理：1 项通过，0.58 秒。
- 两个命令最终 exit 0；`dev.veilway.test-run` 标签容器查询为空。

本轮真实 daemon 仍为本机 Docker Desktop，不能据此宣称 rootless、Podman
或断电场景已验证。上述 11 项本地回归包含 Docker/Podman CLI fixture，必须与
这 2 项真实 Docker 验收区分。修复后冻结源码的全工作区测试、格式与严格
Clippy 均通过；全量为 358 passed、38 ignored，其中包含上述 11 项恢复回归。
统一出口与其他已知限制见[任务计划检查点 26](04-task-plan.md#26-实施检查点2026-10-09-管理员-oidc-与故障审计)。
