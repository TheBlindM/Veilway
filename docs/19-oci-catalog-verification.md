# OCI 插件目录与安装验收（2026-10-09）

## 配置与信任边界

`SignedOciPluginCatalogSource` 通过 OCI Distribution 的 manifest/blob API 读取签名目录。
管理员固定 registry origin、完整目录 repository 和 tag 或 `sha256:<64位小写十六进制>`；
管理 API 与 Agent 均不能提交 registry URL、repository 或 tag。目录条目的插件制品始终固定 digest。

| 环境变量 | 含义 |
| --- | --- |
| `VEILWAY_PLUGIN_CATALOG_OCI_URL` | HTTPS registry origin，例如 `https://registry.example.com` |
| `VEILWAY_PLUGIN_CATALOG_OCI_REPOSITORY` | 完整目录 repository，例如 `veilway/catalog`，不追加 plugin id |
| `VEILWAY_PLUGIN_CATALOG_OCI_REFERENCE` | 目录 tag（例如 `stable`）或固定 manifest digest |
| `VEILWAY_PLUGIN_CATALOG_OCI_BEARER_TOKEN` | 可选静态 Bearer token，仅允许通过 HTTPS 发送 |
| `VEILWAY_PLUGIN_CATALOG_TRUST_KEYS_JSON` | 必需且非空，`{"catalog-key":"<base64 Ed25519 public key>"}` |
| `VEILWAY_PLUGIN_CATALOG_ALLOW_INSECURE_HTTP` | 仅用于开发 loopback registry 的显式 HTTP 开关 |

设置任一 OCI 专用字段后，URL、repository、reference 三项必须完整且非空；非法 Unicode 拒绝启动。
本地 `VEILWAY_PLUGIN_CATALOG_PATH`、签名 HTTPS `VEILWAY_PLUGIN_CATALOG_URL` 与 OCI 来源互斥。
目录签名信任使用独立配置；`VEILWAY_PLUGIN_TRUST_KEYS_JSON` 的插件发布者信任不能替代它。

目录选择安装继续使用已有管理 API。要在同一请求完成远端插件包拉取、验签与 SBOM 准入，还需配置
`VEILWAY_PLUGIN_PACKAGE_DIR`、`VEILWAY_PLUGIN_REGISTRY_URL`、
`VEILWAY_PLUGIN_REGISTRY_REPOSITORY_PREFIX` 和 `VEILWAY_PLUGIN_TRUST_KEYS_JSON`。
包 repository 派生为 `<prefix>/<plugin-id>`，与完整的目录 repository 配置含义不同。

## OCI artifact 格式

目录 manifest 使用以下固定结构。`index.json` 是含 `expires_at` 和 `plugins` 数组的原始 UTF-8 JSON；
条目 schema 沿用 `PluginCatalogEntry`。`index.json.sig` 是序列化的 `PluginSignature`，
包含 `key_id`、`algorithm: "ed25519"` 和 base64 `value`。

```json
{
  "schemaVersion": 2,
  "mediaType": "application/vnd.oci.image.manifest.v1+json",
  "artifactType": "application/vnd.veilway.plugin.catalog.v1+json",
  "config": {
    "mediaType": "application/vnd.oci.empty.v1+json",
    "digest": "sha256:44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a",
    "size": 2,
    "data": "e30="
  },
  "layers": [
    {
      "mediaType": "application/vnd.veilway.plugin.catalog.v1+json",
      "digest": "sha256:<index.json 的摘要>",
      "size": 1234
    },
    {
      "mediaType": "application/vnd.veilway.plugin.catalog.signature.v1+json",
      "digest": "sha256:<index.json.sig 的摘要>",
      "size": 160
    }
  ]
}
```

示例中的 layer 摘要和大小必须替换成实际原始字节的值，不能原样发布。
config 固定为 `{}` 的摘要和大小，内联 `data` 可省略；若存在，必须为 `e30=`。
layers 必须恰好两项，各 media type 一项，不接受内联 layer data；不会访问 descriptor URL 或解包归档。

签名内容为 `b"dev.veilway.plugin-catalog.v1\0"` 加上 `index.json` 的完整原始字节，
可用公开 `catalog_signing_payload` 构造。签名后不要重新格式化 JSON。
`expires_at` 必须为 RFC3339，验签时尚未到期且至多在未来 30 天。
条目还必须通过 manifest 身份/权限/契约验证、唯一 plugin id/namespace 与固定包 digest 验证。

发布者先通过 `/v2/<repository>/blobs/uploads/` 上传 `{}`、目录和签名 blob，
再向 `/v2/<repository>/manifests/<tag>` PUT 上述 manifest，Content-Type 为 OCI image manifest 类型。
应先完成插件包及 detached attestation 发布，再发布引用其 digest 的目录。
更新目录时上传新 blobs、最后更新 tag；消费者若在更新中遇到缺失/不匹配内容会拒绝。

## 读取、刷新与安装语义

- 启动时即读取 `/v2/<repository>/manifests/<reference>` 并完成全部验证。
  固定 reference digest、响应中存在的 `Docker-Content-Digest`、每个 blob 的大小及 SHA-256 均需匹配。
  registry 只提供内容；受信任 Ed25519 签名才决定目录内容是否被接受。
- 目录缓存最多 300 秒，同时受签名的绝对到期时间限制；到期后的下一访问重新获取。
  刷新失败不延长缓存，也不返回陈旧目录。取消刷新释放锁，后续访问可以重新获取。
- OCI manifest 上限 64 KiB，目录上限 2 MiB，签名上限 4 KiB。
  流式读取逐块检查上限，不依赖 Content-Length，也不等待超限 body 的 EOF。
  整次目录读取（含刷新锁等待）最多 30 秒，连接最多 5 秒；禁止重定向。
- `GET /api/v1/plugin-catalog` 返回经验证的条目；
  `POST /api/v1/plugin-catalog/<id>/install` 的 `artifact_digest` 必须等于当前目录值。
  旧选择失败且不会创建安装记录。包独立验签后，其完整 manifest 必须与目录声明一致；
  不一致拒绝并隔离。成功状态为 `installed` / `verified`，不会自动启用、绑定 workspace 或授予 Capability。

## 验证记录

新增公开 source seam 的首个测试先复现缺失 `SignedOciPluginCatalogSource`，再实现真实 OCI 读取。
使用独立 Ed25519 目录/包签名与实际 TCP HTTP Distribution fixture 验证：

```sh
cargo test -p veilway-plugin --test oci_catalog
cargo test -p veilway-server --test catalog_startup --test oci_catalog_install
cargo test -p veilway-plugin --lib catalog::
cargo test -p veilway-plugin --lib registry::
```

source suite 覆盖正常 tag/digest、manifest digest 错误、blob 篡改、错误签名/信任、过期索引、
歧义/超限 descriptor、刷新失败恢复、取消恢复、无 EOF 的 chunked 超限、非法 origin/reference/token。
server suite 覆盖部分配置、来源互斥、独立信任要求、真实 server 启动读取以及真实 source 经管理 API 的验证安装/不一致拒绝。
管理 API 测试使用真实临时 SQLite 和 OCI sources，插件执行边界使用 `MockPluginHost`；不宣称执行了插件。

本轮定向结果：OCI source 8 passed / 1 ignored，server 配置 2 passed，
管理 API/真实启动 3 passed，既有 catalog 和 registry 单元回归各 4 passed。
`cargo clippy -p veilway-plugin -p veilway-server --all-targets -- -D warnings`
及修改文件的 rustfmt 检查通过；保留依赖 russh 0.54.5 的既有 future-incompatibility 提示。

已额外实际运行一次性 registry：
`registry@sha256:ddf754342cfc8acc51a56d5d0ab6af06826461864460636d8bd5c546dab2a7b8`，
端口只绑定 `127.0.0.1`，非 root UID、只读根目录、丢弃 capabilities、禁止提权、临时数据 tmpfs。
通过 Distribution upload API 上传签名目录及 config，PUT manifest 后，tag 和固定 digest 读取均通过。
容器 `226063fe363567ebac253ea08b8189030aa983b154e3e5e8d8440ffc5a3a91d5` 已删除并确认无残留。
可对专门创建的匿名 loopback registry 复现：

```sh
VEILWAY_TEST_OCI_REGISTRY_ENDPOINT=http://127.0.0.1:<port> \
  cargo test -p veilway-plugin --test oci_catalog \
  live_registry_publishes_and_reads_a_signed_catalog_artifact -- --ignored --nocapture
```

本验收没有修改正式 registry。默认测试保留该真实环境用例为 ignored，不能把它计入默认通过数量。

## 范围限制

当前认证支持管理员配置的静态 Bearer token；不实现 registry challenge/token exchange、Basic 认证、
云身份自动续期或任意 URL 拉取。真实 registry 验收为匿名 loopback HTTP，HTTPS 私有 registry 的
认证部署矩阵需另行验证。签名到期与 tag 刷新不提供持久化单调版本号或对仍有效旧签名目录的回滚防护。
目录发布工具、签名密钥生命周期和 registry ACL 由部署方管理；未把 OCI tag 当成插件安装身份。
