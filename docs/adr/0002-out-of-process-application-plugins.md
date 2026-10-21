# Keep application integrations as out-of-process plugins

状态：accepted。Veilway 的应用接入不编译进 Core，也不以 Rust `cdylib` 作为第一版扩展接口；生产插件使用带签名和 immutable digest 的 OCI artifact，通过版本化 Plugin RPC 由独立 Plugin Host 运行。这样可以让 Core 保持小而稳定，并让每个应用插件独立升级、回滚、限制 egress/资源和隔离故障；代价是需要维护插件 catalog、签名验证、进程间协议和运行时生命周期。

