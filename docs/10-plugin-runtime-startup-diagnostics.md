# 本地插件首次启动超时调查

日期：2026-09-30。此文记录未关闭的问题，不代表生产修复或正式环境认证。

## 可复现现象

在当前 macOS 15.3 / ARM64 / Rust 1.95.0 环境，多次运行：

```sh
cargo test -p veilway-plugin-redis --test agent certificate -- --nocapture
```

在 `PluginRegistry::enable` 的 initialize 握手处触发 10 秒
`plugin RPC operation timed out`，还没有进入 SSH/Redis 业务认证。单独选择
`agent_reads_through_http_proxy_and_certificate_jump --exact` 也复现过，故不是仅由
三个测试并发引起。测试完成后 Host 终止子进程，没有遗留监听服务。

## 已执行的对照

- 对相同二进制通过 stdin 发送真实 `plugin_rpc:1.0` initialize 帧：响应约 4 ms。
- 相同命令再加 Host 的 macOS 默认限制（CPU 60 秒、独立 session、清空环境、相同 PATH/cwd）：响应约 2 ms。未取消生产策略。
- 不通过 Cargo、直接执行编译出的集成测试：证书用例通过。重新链接 runtime 后直接执行也通过，因而“冷二进制必然失败”不足以解释现象。
- 经 Cargo runner 额外执行 `env -u DYLD_FALLBACK_LIBRARY_PATH` 后，三项证书测试通过。另一个保留并打印该变量、再 `execv` 测试二进制的 Python runner 也通过，故不能把该变量单独认定为根因。两次 runner 都只用于诊断，未写入项目配置。
- 原始 Cargo 路径再次失败时，`sample` 看到 child 约 96 KiB footprint、一个主线程、不可解析的地址及不可用的 image 描述；Host 测试线程在异步 I/O 等待。成功运行的 child 可解析 Rust/Tokio 线程及 stdin read。此差异将调查范围缩到进程加载/启动上下文，但不能据此断言某个 macOS 内核或 loader 缺陷。
- `codesign --verify` 验证当前 runtime 的磁盘签名有效。没有删除 provenance 属性，也未修改系统安全配置。

## 状态与后续

启动超时根因仍未确认：不得以额外 runner、偶尔重跑通过或放宽 timeout 宣称已修复。
应继续对照 Cargo 与直接执行的进程启动上下文，捕获同一次失败的 spawn/exec 边界证据；
诊断不得记录 RPC body、环境 secrets 或凭据。没有增加自动重试、关闭沙箱、延长启动
deadline 或安装系统服务。

后续全工作区回归再次触发：`process_host` 的 17 项中 13 项在 initialize 超时，
4 项纯配置用例通过。没有改变 timeout、sandbox 或增加重试。紧接着单包的
`starts_invokes_health_checks_and_stops_a_separate_process --exact` 通过，
`cargo test --workspace --test process_host -- --nocapture` 的 17 项也通过（1.45 秒）。
这些入口的依赖/测试特性组合并不完全相同，所以仍不能把启动问题标记为修复。
MySQL fixture 的包生命周期缺陷已另行定位和修补，见
[独立记录](14-mysql-protocol-fixture-verification.md)，不能混为同一个根因。

随后未经 runner 覆盖的 `cargo test --workspace --quiet` 通过；紧接着的真实 Redis
模式 12 项测试也通过（8 个临时 Redis daemon + 4 个 mTLS 协议 fixture）。这些结果
证明当前功能回归可完成，但没有解释此前同样入口的启动失败，问题继续保留。

另一个已定位的问题与此不同：合法 broker 调用遇到 workspace 凭据错误时，被计入共享
插件的 runtime crash 熔断。三次配置失败后另一个 workspace 也被阻断。现将返回的 broker
执行错误与 RPC/协议故障区分：丢弃待续传进程，允许下一调用安全重启，不增加 runtime
故障计数；协议违规、进程崩溃和 runtime deadline 的隔离仍保留。Redis MCP 回归验证
错误配置修复后的即时恢复及另一 workspace 可用性。不要把这一修复写成启动超时修复。

## 2026-10-09 检查点 27 的 runtime 预检超时

冻结源码的全工作区命令 `cargo test --workspace --locked --quiet` 在
`runtime_preflight` 套件出现一次失败：
`docker_rootless_daemon_passes_using_a_sanitized_info_command` 返回
`container rootless preflight timed out`；该套件 10 passed、1 failed，6.52 秒。
原日志保留为 `/tmp/veilway-checkpoint27-workspace.log`。

该 fixture 是只有 shell 内建判断和 `printf` 的临时脚本，不启动真实 Docker。
生产预检保持 3 秒期限，且同时等待 stdout EOF 和子进程退出。现有错误不能区分
脚本尚未完成、管道未关闭或异步通知未推进；没有同次失败的阶段观测，不能认定
与此前插件加载波动同源，也没有找到可确认的项目竞态。

直接执行该全工作区产物 `runtime_preflight-a5dd5eedb7b9f74b` 的对照：
失败单项连续 50 次通过（每次 0.090–0.222 秒）；完整 11 项套件连续 10 次通过
（每次 3.021–3.029 秒）。日志 `/tmp/veilway-checkpoint27-preflight-repeat.log`。
一次 Cargo 定向探针因筛选 test target 触发额外 feature 编译而主动中断（exit 130），
未运行测试，不计为验证证据；随后使用已有完整产物，未改变生产或测试源码。

这些对照没有复现本次超时，不能宣称已经修复。未放宽期限、增加自动重试、
删除系统安全属性或关闭隔离。下次若复现，应仅采集 PID、耗时、读取字节数和
read/wait 完成标记，区分等待阶段；不采集 CLI 正文或环境凭据。

随后相同冻结源码的全工作区重跑退出 0：377 passed、0 failed、44 ignored，
预检 suite 11 项通过（3.03 秒）；日志 `/tmp/veilway-checkpoint27-workspace-final.log`。
该结果完成本轮功能回归，不关闭上述启动诊断事项。
