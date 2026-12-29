# Contributing to Veilway

Thank you for your interest in contributing to **Veilway**! This guide covers the local development setup, verification suites, domain conventions, and submission guidelines.

---

## Toolchain Prerequisites

Veilway pins its build toolchain so local checks match CI (`check.yml`) and the container [`Dockerfile`](Dockerfile):

- **Rust `1.95.0`** (automatically selected by [`rust-toolchain.toml`](rust-toolchain.toml) with `rustfmt` and `clippy`)
- **Node.js `24+`** (the Console build requires Node.js `>=24`; the `@veilway/agent` client supports Node.js `22+`)
- **`pnpm` `11.22.0`** (`corepack enable` or `npm install --global pnpm@11.22.0`)
- **Docker** (optional, required only for container image builds and [`scripts/container-smoke.sh`](scripts/container-smoke.sh))
- **OpenSSL CLI** (`openssl`, used by local TLS test fixtures and development key generation)

Install web dependencies once from the repository root:

```sh
make install-web
```

---

## Repository Layout

```text
crates/
  veilway-domain/       Core domain types, invariants, and activity/recording schemas
  veilway-identity/     OIDC provider, RS256 session JWTs, and ES256 DPoP verification
  veilway-policy/       Capability and policy evaluation primitives
  veilway-credential/   Secret backend providers (HashiCorp Vault / OpenBao) and secret-echo guards
  veilway-connect/      Outbound dialer, address policy, HTTP/SOCKS proxies, and SSH jump chains
  veilway-persistence/  Embedded SQLite (sqlx) store, AES-256-GCM keyring, .vwrec recordings, LiveFeedHub
  veilway-mcp/          MCP catalog discovery and JSON-RPC surface
  veilway-approval/     Isolated experimental L7 operation guards, templates, AI review, and online approval (ADR-0034)
  veilway-transport/    Axum HTTP/SSE/WS routes and native protocol engines (MySQL, Postgres, Redis, HTTP, SSH)
  veilway-server/       Gateway binary entrypoint and environment configuration
web/                    Vue 3 + TypeScript + Tailwind CSS v4 management console
tools/agent-dpop-client/ Node.js MCP stdio adapter, browser device pairing, and local loopback tunnel CLI
docs/                   Architecture specs, threat model, operations guides, and ADRs (docs/adr/)
scripts/                Container entrypoint, smoke tests, and screenshot automation
```

---

## Running Veilway Locally

Veilway fails closed unless all cryptographic keys and origins are explicitly configured. For local development over loopback HTTP, create an isolated scratch directory (outside tracked files) and start the Rust backend plus Vite dev server:

### 1. Prepare a local development keyring and environment

```sh
mkdir -p .scratch/local-dev
chmod 700 .scratch/local-dev

openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out .scratch/local-dev/agent-private.pem
chmod 600 .scratch/local-dev/agent-private.pem
openssl pkey -in .scratch/local-dev/agent-private.pem -pubout -out .scratch/local-dev/agent-public.pem

cat > .scratch/local-dev/keyring.json <<EOF
{
  "active_kid": "dev-local",
  "signing_private_key_file": "$PWD/.scratch/local-dev/agent-private.pem",
  "verification_keys": [
    {
      "kid": "dev-local",
      "public_key_pem_file": "$PWD/.scratch/local-dev/agent-public.pem"
    }
  ]
}
EOF
```

### 2. Start the Rust gateway (`127.0.0.1:8088`)

Vite proxies `/api`, `/mcp`, and `/healthz` from `http://127.0.0.1:5173` to `http://127.0.0.1:8088` by default (see [`web/vite.config.ts`](web/vite.config.ts)):

```sh
VEILWAY_DEV_MODE=true \
VEILWAY_LISTEN_ADDR=127.0.0.1:8088 \
VEILWAY_PUBLIC_ORIGIN=http://127.0.0.1:5173 \
VEILWAY_AGENT_PUBLIC_BASE_URL=http://127.0.0.1:8088 \
VEILWAY_AGENT_AUDIENCE=http://127.0.0.1:8088 \
VEILWAY_AGENT_ISSUER=http://127.0.0.1:8088/issuer \
VEILWAY_AGENT_KEYRING_PATH="$PWD/.scratch/local-dev/keyring.json" \
VEILWAY_DATA_DIR="$PWD/.scratch/local-dev/data" \
VEILWAY_DATABASE_URL="sqlite://$PWD/.scratch/local-dev/veilway.db" \
VEILWAY_ADMIN_AUTH_MODE=local \
VEILWAY_MASTER_KEY="$(openssl rand -hex 32)" \
cargo run -p veilway-server --locked
```

### 3. Start the Console frontend with HMR (`127.0.0.1:5173`)

In a second terminal:

```sh
pnpm --dir web dev
```

Open **`http://127.0.0.1:5173`** to initialize a local administrator account. To test the single-origin production bundle without Vite, run `pnpm --dir web build` and pass `VEILWAY_WEB_DIST="$PWD/web/dist"` with `VEILWAY_PUBLIC_ORIGIN=http://127.0.0.1:8088`.

---

## Verification & Testing

Run the full default CI gate locally before opening a pull request:

```sh
# Formatting, Clippy (-D warnings), Rust workspace tests, Web format/lint/typecheck/unit/build, and Agent client unit tests
make check
```

Additional end-to-end and container verification targets defined in [`Makefile`](Makefile):

| Command | Coverage |
| --- | --- |
| `make rust-check` | `cargo fmt --check`, `cargo clippy --all-targets -D warnings`, workspace unit/integration tests, and `veilway-credential` no-default-features check |
| `make web-check` | Prettier check, ESLint (`--max-warnings 0`), `vue-tsc`, Vitest unit tests, and Vite production build |
| `make agent-client-check` | Node.js unit test suite for `@veilway/agent` (`tools/agent-dpop-client/test/*.test.mjs`) |
| `make browser-check` | Playwright browser E2E suite against mocked/fixture endpoints |
| `make live-browser-check` | Playwright E2E suite against a real compiled `veilway-server` and `web/dist` |
| `make agent-live-check` | Live DPoP token exchange and MCP gateway verification (`gateway-live.mjs`) |
| `make shared-space-live-check` | Disposable 5-account live test covering Personal Scope, Shared Spaces, native HTTPS tunnels, policy denials, revocation, and gateway restart persistence |
| `scripts/container-smoke.sh veilway:local` | Verifies read-only rootfs, UID `10001`, `--migrate` idempotency, empty-volume setup, and key persistence across container recreation |
| `node scripts/capture-readme-screenshots.mjs` | Regenerates the three `2880×1800` live Retina product screenshots under `docs/assets/` |

---

## Domain Language & Architecture Decisions

- **Ubiquitous Language ([`CONTEXT.md`](CONTEXT.md))** — Keep domain names consistent across Rust types, REST endpoints, Vue components, and documentation (for example: *Application*, *Inline Application Credential*, *Credential*, *Secret Backend*, *SSH CA Credential*, *Installation*, *Connection Session*, *Session Activity*, *Live Activity Feed*, *Terminal Recording*, *Personal Scope*, and *Shared Space*).
- **Architecture Decision Records ([`docs/adr/`](docs/adr/))** — Material changes to security boundaries, cryptographic protocols, storage schemas, or the MCP surface should be accompanied by an ADR (see [ADR-0029](docs/adr/0029-open-source-v0-1-native-gateway-boundary.md) for the current `v0.1.0` product boundary).
- **Security Invariants** — Never log or persist raw upstream secrets, DPoP private keys, `VEILWAY_MASTER_KEY`, or client SSH keystrokes. Keep temporary databases and scratch keys out of git status.

---

## Reporting Security Vulnerabilities

Please **do not** open public GitHub issues or pull requests for suspected security vulnerabilities. Follow our private disclosure process in [`SECURITY.md`](SECURITY.md).

---

## License

By contributing to Veilway, you agree that your contributions will be licensed under the [Apache License, Version 2.0](LICENSE).
