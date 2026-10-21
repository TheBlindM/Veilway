# MySQL 协议测试依赖修补（2026-09-30）

## 故障证据

取消功能后的全工作区回归发现 MySQL 私有 CA/mTLS 用例偶发将绑定字符串读成空值。
隔离运行 TLS 和明文用例未立即复现；五项 broker 用例并发循环可复现，明文也失败。
临时仅捕获受控 `COM_STMT_EXECUTE` 的探针确认：目标收到完整的恶意字面值参数，
测试服务器随后却断言 `Bytes([])`。未记录 AUTH、真实凭据或用户数据库流量。

已确认原因位于 dev-dependency `opensrv-mysql 0.7.0` 的异步 packet reader：
同次读取包含多个协议包时，返回的 packet 仍借用旧 Vec，而代码已把 Vec 替换为
剩余包副本。unsafe slice 绕过了生命周期检查。SQLx 禁用 statement cache 时正常
连续发送 EXECUTE/CLOSE，使此问题随调度出现；不是 TLS 校验或代理数据改写。

## 修复和防回归

- 新测试通过真实 broker/SQLx/网络接口，主动把 EXECUTE 和 CLOSE 合并交给协议
  fixture，继续严格断言恶意输入只作为单个绑定字面值，以及返回的投影行。
- 修复前 `MallocScribble=1` 执行该测试得到错误的空 rows 并失败；修复后同一命令通过。
  系统内存填充只用于诊断；普通回归仍默认开启。
- 将依赖发布源码保留在 `vendor/opensrv-mysql`，仅修补异步包所有权。保留原始
  copyright、Apache-2.0、发布 checksum 和 commit；详细范围见该目录 `PATCHES.md`。
- Core 的真实 SQLx、prepared statement、只读事务、连接路由和 TLS 未放宽。两个
  MySQL crate 仍只在 dev-dependencies 引用此 fixture，server normal graph 不包含它。
- 临时 `[DEBUG-mysql-wire]` 探针已移除，不保留认证或参数调试日志。

```sh
MallocScribble=1 cargo test -p veilway-mysql --test broker coalesced_execute_and_close -- --nocapture
for attempt in {1..50}; do
  MallocScribble=1 cargo test -q -p veilway-mysql --test broker || exit $?
done
cargo test --workspace --quiet
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all -- --check
```

普通 broker 套件现在为 6 项。此修补消除已复现的测试基础设施生命周期错误；不据此
宣称完成所有真实数据库版本、原生客户端或其余任务，也不把重复跑绿当作无关启动
超时的根因修复。后续检查以实际命令输出为准。

当前已实跑：带 `MallocScribble=1` 的六项并发 broker 套件连续 50 轮全部通过，
新增 MySQL Agent 取消/恢复用例通过，严格全工作区 Clippy 和格式检查通过。
之后的全量测试曾被另一个已记录的插件 initialize 超时中断，不能把这轮未完成
的全量回归写成通过；该问题及定向对照见 [启动调查](10-plugin-runtime-startup-diagnostics.md)。

随后对新增取消测试后的当前工作区执行完整默认回归已通过，包括 3 项 MySQL Agent、
14 项 Redis Agent 和 25 项 SSH Agent；真实 MySQL 模式 3 项、真实 Redis 配置模式
14 项、原生 OpenSSH 2 项也已单独启用通过，范围见 [取消验收](13-invocation-cancellation-verification.md)。
保留前一次启动超时的失败记录，不以这次完整通过声称间歇启动问题被解决。
