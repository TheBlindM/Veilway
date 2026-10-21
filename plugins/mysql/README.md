# Veilway MySQL recent-orders plugin

Independent, on-demand application runtime exposing only `orders.recent.list`
in the `orders-reader` Direct pack. It is not linked into `veilway-server`;
building Core neither installs nor enables it. No raw SQL, URL, shell, database
selector, credential or arbitrary network tool is exposed to an Agent.

```bash
cargo build -p veilway-plugin-mysql --release
cargo test -p veilway-plugin-mysql --test runtime
cargo test -p veilway-plugin-mysql --test agent -- --nocapture
cargo test -p veilway-mysql --test broker -- --nocapture
```

Package `target/release/veilway-plugin-mysql`, this manifest and an SBOM using the
existing signed admission workflow. Install, enable, bind to a workspace and grant
the action for explicitly authorized `customer_id` resources. Installation alone
does not grant access. Example administrator binding:

```http
POST /api/v1/workspaces/ops/plugin-bindings/com.veilway.mysql
Authorization: Bearer <admin-token>
Content-Type: application/json
```

```json
{
  "packs": ["orders-reader"],
  "credential_refs": {"orders": "orders-reader-prod"},
  "connections": {
    "orders": {
      "protocol": "mysql",
      "endpoint": {"host": "mysql.internal", "port": 3306},
      "database": "ops",
      "tls": true,
      "tls_ca_ref": "mysql-ca",
      "tls_client_identity_ref": "mysql-client-identity",
      "route": {"proxy": null, "jump_hosts": []},
      "queries": {
        "orders.recent.list": {
          "view": "recent_orders",
          "columns": ["order_id", "status", "created_at"],
          "filters": {"customer_id": "customer_id"},
          "order_by": [{"column": "created_at", "direction": "desc"}],
          "max_rows": 50
        }
      }
    }
  }
}
```

Store the database credential as `username:password` in the privileged credential
backend. The optional CA reference contains a PEM bundle; the optional client
identity reference contains a JSON secret with `certificate_chain_pem` and
`private_key_pem`. Never put those secret bytes into the binding. Omit references
that are not needed. TLS defaults to enabled, verifies the original endpoint
hostname and never falls back to plaintext. SQLx **adds** a configured CA to its
public roots; this is not an exclusive CA pin (unlike the Redis custom-root mode).

The same administrator-owned [proxy/SSH route](../../docs/09-connection-routing.md)
is supported. MySQL negotiation and TLS remain end-to-end through the route. The
current SQLx adapter uses a one-shot Unix socket in a private directory, checks the
peer UID and PID against Core, and forwards only the current invocation. It does
not open a general TCP relay. Platforms without usable peer-process credentials
fail closed; a Windows driver transport is not implemented. This is not a
substitute for the separately required OS sandbox boundary.

## Read-plan constraints

- Core owns the generic `mysql.read` protocol adapter (`veilway-mysql` + SQLx);
  business actions, schemas and projection remain in the independent plugin.
- Plans contain identifiers, not SQL text or expressions. Database, view and column
  names are unqualified ASCII identifiers of at most 64 characters. There are
  1–32 plans, 1–32 selected columns, 1–16 required equality filters and at most
  8 ordering columns. Output column names cannot repeat.
- Core compiles a prepared `SELECT`, binds all filter values and the limit, and
  runs it in a read-only transaction. Use a dedicated MySQL user granted only
  `SELECT` on the intended view. Read-only transactions do not replace grants;
  administrator-selected views must not invoke side-effecting stored functions.
- The `recent_orders` view must expose `customer_id` plus non-null `order_id`,
  `status` and `created_at`. Selected values are cast to text. Core retains SQL
  NULL, but this action requires non-null strings and rejects incompatible rows.
- Agent inputs are `customer_id` and optional `limit` (1–50, default 10). The
  capability must restrict `customer_id`; no automatic wildcard grant is made.
- Core enforces a 30-second operation deadline, at most 100 plan rows, 16 KiB
  per cell, 256 KiB of value text, and 2 MiB per transport direction. This action
  further limits results to 50 rows and 50,000 serialized output bytes.
- Upstream error messages and exact database credential echoes are not returned.
  Each invocation resolves credentials and opens a fresh connection; provider
  caching semantics still apply. Cancellation drops forwarding and jump sessions.

## Verification scope (2026-09-30)

The Agent tests run a signed independent plugin, real management API/MCP routing,
real HTTP CONNECT and SOCKS5 proxies, a real SSH jump, and a MySQL protocol server
fixture with certificate verification and mutual TLS. They verify parameter
override rejection, workspace database separation, persistence/restoration,
auditing without secrets and immediate disable/revocation. Broker tests cover
prepared hostile parameter text, wrong CA/hostname, missing client identity,
plaintext downgrade rejection, cancellation and unsafe responses.

By default these are **protocol fixtures, not a MySQL/MariaDB daemon**. An opt-in
mode runs the same Agent tests against an isolated, real MySQL container:

```sh
docker pull mysql@sha256:6ea90827b1100f8f2ae306a539f86d2c264a26ed435a2a9f75551dd5c3aeb242
VEILWAY_TEST_MYSQL_IMAGE=mysql@sha256:6ea90827b1100f8f2ae306a539f86d2c264a26ed435a2a9f75551dd5c3aeb242 \
  cargo test -p veilway-plugin-mysql --test agent -- --nocapture --test-threads=1
```

Both real paths passed against **MySQL 8.4.11 (arm64)** on 2026-09-30. This is a
recorded compatibility baseline, not a claim about the newest release. They use
`caching_sha2_password`, server identity verification and a `REQUIRE X509` user.
In addition to the normal Agent assertions, the daemon tests prove that base-table
access and missing client certificates fail; password rotation invalidates the
old secret, updated credentials restore access; revoking one view leaves the
other database usable; locking the account blocks new invocations.

The fixture uses a random, labelled container, loopback-only published port,
non-root `mysql` user, dropped capabilities and `no-new-privileges`. It removes
only its own container and anonymous volume, plus generated test certificates.
The image must already be present and digest-pinned; tests never start Docker or
connect to an existing database. A TCP+TLS readiness probe excludes the image's
temporary socket-only bootstrap daemon. Test CA and leaf subjects are distinct:
the original same-subject chain worked with the Rust protocol fixture but was
rejected by the real MySQL OpenSSL verifier (`UnknownCA`).

This is not rootless-daemon or plugin-sandbox acceptance. Other MySQL/MariaDB
versions and native-client compatibility remain unverified. Do not treat this
checkpoint as a complete production release.
