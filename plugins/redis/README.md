# Veilway Redis cache plugin

Independent, on-demand application runtime. It is not a `veilway-server` dependency.
The plugin exposes **only** `project.cache.get` in the `cache-reader` Direct pack.
No raw Redis command, URL, database selector, shell or TCP API is exposed.

```bash
cargo build -p veilway-plugin-redis --release
cargo test -p veilway-plugin-redis --test agent
```

For an actual Redis service run (including ACL rotation and revocation), set
`VEILWAY_TEST_REDIS_SERVER` to an absolute `redis-server` executable path. The
test starts disposable loopback-only children with isolated temporary data and
does not connect to an existing database. The same Agent tests passed against
Redis 8.0.5 on 2026-09-30 through HTTP CONNECT and SOCKS5 plus an SSH jump host.
This is a pinned compatibility test baseline, not a latest-version claim.

The additional mutual-TLS Agent test always uses a local rustls protocol fixture
and covers private CA + mTLS through SOCKS5 and SSH, including binding restoration.
Operators may set `tls_ca_ref` (a PEM CA bundle) and `tls_client_identity_ref`
(a secret JSON string containing `certificate_chain_pem` and `private_key_pem`).
These remain Core-only; see `docs/09-connection-routing.md` for limits and examples.

Package `target/release/veilway-plugin-redis` with this manifest and an SBOM,
sign the artifact through the existing package-admission workflow, then explicitly
install, enable, bind to a workspace and grant `project.cache.get`. It is never
automatically installed or enabled by a Core build.

The runtime asks for broker alias `cache`, operation `redis.get` and a namespace-local
key. The Core checks the signed operation and the workspace connection, resolves
the ACL secret internally, applies TLS and the configured proxy/jump route, and
returns bounded application data. The runtime does not receive connection settings
or Redis authentication bytes and contains no Redis client SDK.

See [connection routing](../../docs/09-connection-routing.md) for the binding JSON,
TLS limitations, least-privilege ACL guidance and tested security boundaries.
The tests launch the real plugin binary and real local proxy/SSH transports;
the Redis endpoint itself is a deterministic RESP fixture, not a Redis daemon.
