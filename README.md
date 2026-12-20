**English** | [简体中文](README.zh-CN.md)

# Veilway

**Secretless access gateway for AI agents.**

> Agents get access. Secrets stay behind.

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-0f172a.svg)](LICENSE)
[![CI Check](https://github.com/TheBlindM/Veilway/actions/workflows/check.yml/badge.svg)](https://github.com/TheBlindM/Veilway/actions/workflows/check.yml)
[![Container: ghcr.io/theblindm/veilway](https://img.shields.io/badge/GHCR-ghcr.io%2Ftheblindm%2Fveilway-2563eb.svg)](https://github.com/TheBlindM/Veilway/pkgs/container/veilway)

---

## Why Veilway

Coding agents such as Claude Code, Codex, Cursor, Windsurf, and custom MCP runtimes are dramatically more useful when they can query real databases, call internal HTTP services, and inspect servers over SSH. Handing raw `.env` database passwords, SSH private keys, or long-lived bearer tokens to an agent workspace, however, exposes those credentials to prompt injection, context exfiltration, and unscoped lateral movement.

**Veilway** sits between AI agents and your infrastructure. Agents discover authorized applications over MCP and open authenticated local loopback ports on the developer workstation, using unmodified native tools (`psql`, `mysql`, `redis-cli`, `curl`, `ssh`) and language SDKs. Upstream passwords, API tokens, private keys, and ephemeral Vault/OpenBao SSH certificates remain sealed inside the gateway—never entering model prompts, environment files, or local disk.

---

## Product Tour

![Veilway Overview and Live Activity Feed](docs/assets/overview-live-feed.png)
*Real-time Gateway Flow Map and SSE Live Activity Feed tracking enrolled Agent devices across all five native protocols with instant `ok`, `blocked`, and `error` verdicts.*

![SSH Application Secretless Policy and Channel Guardrails](docs/assets/application-secretless-policy.png)
*Application configuration combining secretless credential bindings (inline encrypted secrets or dynamic 5-minute Vault SSH CA certificates) with default-closed SSH channel switches (`Allow SFTP file transfer`, forwarding controls, and raw byte output policy).*

![Connection Session Detail and Output-Only Terminal Replay](docs/assets/session-timeline-replay.png)
*First-class connection session audit featuring decrypted protocol activity timelines alongside an output-only SSH terminal replay player (with `.cast` asciicast v2 export) that never records client keystrokes.*

---

## How It Works

```mermaid
flowchart LR
  subgraph WS["Agent Workstation"]
    MCP["Coding Agent (MCP Client)"]
    CLI["Native Clients (psql, mysql, redis-cli, curl, ssh)"]
    ADAPTER["@veilway/agent Loopback Tunnel (P-256 Installation + RS256 JWT + ES256 DPoP)"]
    MCP -->|"Discovery & tunnel lifecycle"| ADAPTER
    CLI -->|"127.0.0.1 ephemeral port"| ADAPTER
  end

  subgraph GW["Veilway Gateway (Single Container + /data Volume)"]
    AUTH["DPoP Verification & Live Authorization"]
    CRED["Credential Injection & Ephemeral Vault / OpenBao SSH CA"]
    POLICY["Channel & HTTP Guardrails (allow_sftp, forwarding, method/path/secret-echo)"]
    OBS["Read-Only WireObservers & Output-Only SSH Recorder"]
    STORE["Embedded SQLite (WAL) + AES-256-GCM .vwrec + SSE LiveFeedHub"]

    AUTH --> POLICY --> CRED --> OBS
    OBS -.->|"Non-blocking stream"| STORE
  end

  subgraph UP["Upstream Infrastructure (Direct / SSH Jump Chain / HTTP & SOCKS Proxy)"]
    PG["PostgreSQL"]
    MY["MySQL"]
    RD["Redis"]
    HTTP["HTTP / Internal APIs"]
    SSH["SSH Servers"]
  end

  ADAPTER <-->|"HTTPS / WSS"| AUTH
  CRED <--> PG
  CRED <--> MY
  CRED <--> RD
  CRED <--> HTTP
  CRED <--> SSH
```

---

## Key Capabilities

- **Native Protocol Tunnels, Not Wrapper Tools** — First-class native protocol connections for **PostgreSQL**, **MySQL**, **Redis**, **HTTP/1.1**, and **SSH**. Agents and developers run standard `psql`, `mysql`, `redis-cli`, `curl`, SDK drivers, and OpenSSH `ControlMaster` against local loopback listeners. MCP is scoped strictly to catalog discovery (`applications.list`, `applications.describe`) and local tunnel lifecycle (`veilway_tunnel_open`, `veilway_tunnel_list`, `veilway_tunnel_close`).
- **Secretless Credentials & Ephemeral Vault SSH CA** — Store AES-256-GCM encrypted Inline Application Credentials or reusable workspace Credentials sealed under `VEILWAY_MASTER_KEY` (with zero-downtime `VEILWAY_MASTER_KEY_OLD` rotation), or connect **HashiCorp Vault / OpenBao** Secret Backends for live `secret://` field resolution and zero-private-key 5-minute SSH user certificates (`ssh_ca`). HTTP responses that reflect injected secrets are automatically blocked before reaching the client.
- **Granular Channel & Route Guardrails** — Default-off SSH `allow_sftp`, fail-closed rejection of unknown SSH subsystems, independent local/remote/Unix-socket/agent/X11 forwarding switches, pinned SSH host keys, multi-hop SSH jump-host route snapshots, and HTTP method/path/header allowlists. For multi-step privileged maintenance on accounts requiring a password, `veilway tty` coordinates a visible local terminal PTY handoff so a human enters `sudo` once out-of-band without exposing the password to the agent.
- **Real-Time Live Activity Feed & Privacy-First Encrypted Recording** — Stream `ok`, `blocked`, and `error` protocol operations over Server-Sent Events (SSE); inspect structured SQL, Redis, HTTP, and SSH timelines encrypted under domain-separated AES-256-GCM `.vwrec` envelopes; and replay interactive SSH sessions in the browser or export asciicast v2 `.cast` files. Terminal recordings capture **downlink output only** and **never** capture client keystrokes.
- **Account-Bound Pairing, Personal Scope & Shared Spaces** — Pair each workstation once via browser device approval (`/device`) backed by a non-exportable local P-256 keypair. Work immediately in your Personal Scope and share Applications into team Shared Spaces without duplicating secrets; revoking a share, member, or device cuts off active tunnels within one second. Built-in `local` accounts support TOTP Two-Step Verification, recovery codes, and WebAuthn Passkeys alongside enterprise `oidc`.
- **Zero External Database Dependencies** — Deploys as a single hardened non-root (`10001:10001`), read-only container (`cap_drop: [ALL]`, `no-new-privileges`) backed by embedded SQLite (WAL mode) and self-hosts its own SHA-256-verified `@veilway/agent` launcher and runtime package.

---

## 30-Second Quickstart (Docker Compose)

### 1. Generate a master encryption key and start Veilway

Clone the repository (or download [`compose.yaml`](compose.yaml)) and generate a 32-byte hex `VEILWAY_MASTER_KEY`:

```sh
git clone https://github.com/TheBlindM/Veilway.git
cd Veilway

printf 'VEILWAY_MASTER_KEY=%s\n' "$(openssl rand -hex 32)" > .env
chmod 600 .env

docker compose up -d
```

> **Important:** Back up `VEILWAY_MASTER_KEY` in your password manager or secret store alongside snapshots of the `/data` volume (`veilway-data`). Veilway never writes `VEILWAY_MASTER_KEY` to `/data`; without it, encrypted credentials and `.vwrec` recordings cannot be decrypted.

### 2. Initialize your administrator account and add an Application

1. Open **`http://127.0.0.1:8080`** in your browser and create the initial `local` administrator account.
2. Go to **Applications → New application**, pick a protocol (`PostgreSQL`, `MySQL`, `Redis`, `HTTP API`, or `SSH`), enter the upstream target and inline credential (or bind a Vault Secret Backend under **Settings**), and click **Save and connect**.
3. Go to **MCP** (`/agents`), copy the gateway-hosted MCP configuration JSON into your coding agent (requires **Node.js 22+** on the client workstation), and approve the browser pairing prompt on **`/device`**.

### 3. Open native tunnels from the CLI or MCP

Once paired, your agent can open tunnels automatically via `veilway_tunnel_open`, or you can drive the same identity from your terminal:

```sh
# Authenticate and pair this workstation via browser approval
veilway login

# Inspect local installation and registration metadata
veilway status

# Open an authenticated local loopback tunnel to an authorized Application
veilway tunnel <application-id>
```

The tunnel prints an ephemeral `client_config_path` (or `ssh_config_path`) protected by `0600` permissions so `psql`, `mysql`, `redis-cli`, `curl`, or `ssh` connects directly over `127.0.0.1` with zero upstream secrets on disk. See the [Veilway Agent Guide](tools/agent-dpop-client/README.md) for per-protocol CLI and SDK examples.

---

## Production & Custom Deployment

### HTTPS Reverse Proxy & Private LAN Deployment

Cross-machine agent connections always require trusted HTTPS (including on private LANs) because DPoP proofs bind the exact `VEILWAY_PUBLIC_ORIGIN`. Set `VEILWAY_PUBLIC_ORIGIN=https://veilway.example.com` in `.env` and terminate TLS at a reverse proxy forwarding HTTP and WebSocket upgrades to `127.0.0.1:8080` with an idle timeout above 45 seconds.

For internal networks without a public domain, Caddy can issue certificates from an internal CA for a fixed LAN IP or internal DNS name; distribute the root CA PEM to clients and set `NODE_EXTRA_CA_CERTS=/path/to/veilway-root.crt` in the agent environment. Full step-by-step Caddy configuration is documented in [Native Connection Operations](docs/84-native-connection-operations.md).

### Enterprise OIDC & External Keyring

- **Enterprise OIDC (`VEILWAY_ADMIN_AUTH_MODE=oidc`)** — Authenticate human operators through your identity provider by configuring `VEILWAY_PUBLIC_ORIGIN`, `VEILWAY_OIDC_ISSUER`, `VEILWAY_OIDC_CLIENT_ID`, `VEILWAY_OIDC_CLIENT_SECRET`, and `VEILWAY_OIDC_ADMIN_SUBJECTS_JSON` (JSON array of administrator `sub` claims).
- **External Agent JWT Keyring (`VEILWAY_AGENT_KEYRING_PATH`)** — By default, the container entrypoint generates and persists an RSA signing keypair under `/data/agent-identity/keyring.json`. Production deployments can mount an external `0600`-protected RSA keyring JSON to manage signing key rotation explicitly.
- **Zero-Downtime Master Key Rotation (`VEILWAY_MASTER_KEY_OLD`)** — Promote a new 32-byte key to `VEILWAY_MASTER_KEY` while listing previous keys (comma-separated) in `VEILWAY_MASTER_KEY_OLD`; existing credentials and recordings continue to decrypt seamlessly.

### Building from Source

```sh
# Build a local container image
docker build -t veilway:local .

# Or build native frontend + Rust release binary directly (Node.js 24+, pnpm 11.22+, Rust 1.95.0)
pnpm --dir web install --frozen-lockfile
pnpm --dir web build
cargo build --release --locked -p veilway-server
```

---

## Documentation Index

- **Domain & Architecture**
  - [Domain Context & Glossary (`CONTEXT.md`)](CONTEXT.md)
  - [System Architecture Design](docs/03-architecture-design.md)
  - [MCP Discovery & Tunnel Surface Design](docs/05-mcp-design.md)
  - [Native Connection Proxy Specification](docs/82-connection-proxy-spec.md)
  - [Threat Model & Trust Boundaries](docs/25-threat-model.md)
- **Operations, Identity & Governance**
  - [Native Connection Operations & LAN HTTPS Guide](docs/84-native-connection-operations.md)
  - [Veilway Agent CLI & Native Client Guide](tools/agent-dpop-client/README.md)
  - [Personal Scope & Shared Spaces Specification](docs/77-personal-scope-and-shared-spaces.md)
  - [Account Security, TOTP & Passkeys Specification](docs/73-account-security-spec.md)
- **Key Architecture Decision Records (`docs/adr/`)**
  - [ADR-0021: Account-Bound Agent Access](docs/adr/0021-account-bound-agent-access.md)
  - [ADR-0022: Native Connection Sessions](docs/adr/0022-native-connection-sessions.md)
  - [ADR-0023: SQLite Storage and Proxy Boundary](docs/adr/0023-sqlite-storage-and-proxy-boundary.md)
  - [ADR-0024: SSH Route Snapshots](docs/adr/0024-ssh-route-snapshots.md)
  - [ADR-0025: Keyring Rotation and Vault SSH CA](docs/adr/0025-keyring-rotation-and-vault-ssh-ca.md)
  - [ADR-0026: Connection Session Audit and Recording](docs/adr/0026-connection-session-audit-and-recording.md)
  - [ADR-0027: Inline Application Credentials](docs/adr/0027-inline-application-credentials.md)
  - [ADR-0028: SSH SFTP Policy and Live Activity Feed](docs/adr/0028-ssh-sftp-policy-and-live-activity-feed.md)
  - [ADR-0029: Open-Source v0.1.0 Native Gateway Boundary](docs/adr/0029-open-source-v0-1-native-gateway-boundary.md)
- **Community & Security**
  - [Contributing Guide (`CONTRIBUTING.md`)](CONTRIBUTING.md)
  - [Security Policy (`SECURITY.md`)](SECURITY.md)

---

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
