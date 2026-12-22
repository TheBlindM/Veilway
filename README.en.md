<p align="right">
  <a href="./README.md">简体中文</a> · <strong>English</strong>
</p>

<p align="center">
  <img src="./assets/readme/en/hero.gif" width="100%" alt="Veilway: Secretless native protocol access gateway for AI agents—connect to PostgreSQL, MySQL, Redis, HTTP, and SSH over local loopback tunnels while keeping every secret sealed behind the gateway.">
</p>

<p align="center">
  <a href="./LICENSE"><img src="https://img.shields.io/badge/License-Apache_2.0-18181b.svg" alt="License: Apache-2.0"></a>
  <a href="https://github.com/TheBlindM/Veilway/actions/workflows/check.yml"><img src="https://github.com/TheBlindM/Veilway/actions/workflows/check.yml/badge.svg" alt="CI Check"></a>
  <a href="https://github.com/TheBlindM/Veilway/pkgs/container/veilway"><img src="https://img.shields.io/badge/GHCR-ghcr.io%2Ftheblindm%2Fveilway-2563eb.svg" alt="GHCR Package: ghcr.io/theblindm/veilway"></a>
  <a href="https://github.com/TheBlindM/Veilway/releases/latest"><img src="https://img.shields.io/badge/Release-v0.1.1-059669.svg" alt="Release v0.1.1"></a>
</p>

**Veilway** sits between coding agents (Claude Code, Codex, Cursor, Windsurf, and any MCP runtime) and your live infrastructure. Agents open cryptographically authenticated local loopback listeners on the workstation and run **unmodified native tools** (`psql`, `mysql`, `redis-cli`, `curl`, `ssh`, and standard language SDKs), while database passwords, API tokens, SSH private keys, and 5-minute dynamic Vault SSH certificates stay **permanently sealed in gateway memory**—never entering model prompts, `.env` files, or local disk.

<p align="center">
  <img src="./assets/readme/en/before-after.svg" width="100%" alt="Before vs After: exposing raw .env passwords and SSH keys in an agent workspace versus opening Veilway secretless local loopback tunnels with gateway-side guardrails and passive audit.">
</p>

<p align="center">
  <img src="./docs/assets/architecture-en.png" width="100%" alt="Veilway How It Works architecture diagram: workstations hold only non-exportable P-256 device keys and short-lived DPoP tunnel proofs while Veilway enforces channel guardrails, injects secrets in memory, and records passive read-only audit streams across five native protocols.">
</p>

<p align="center">
  <img src="./assets/readme/en/section-proof.svg" width="100%" alt="01 Live Console and Passive Audit: See Every Native Agent Connection Live">
</p>

<p align="center">
  <img src="./docs/assets/overview-live-feed.png" width="100%" alt="Veilway Overview and Live Activity Feed showing real-time Gateway Flow Map and SSE protocol verdicts across enrolled Agent devices.">
</p>

**Real-Time Flow Map & SSE Live Activity Feed** — Observe which enrolled workstations are talking to which upstream services in real time, streaming instant `ok`, `blocked`, and `error` verdicts with per-application latency telemetry.

<p align="center">
  <img src="./docs/assets/application-secretless-policy.png" width="100%" alt="SSH Application Secretless Policy and Channel Guardrails combining inline encrypted secrets or 5-minute Vault SSH CA certificates with default-closed SFTP and forwarding switches.">
</p>

**Secretless Bindings & Default-Closed Channel Guardrails** — Bind inline AES-256-GCM credentials or dynamic 5-minute HashiCorp Vault / OpenBao SSH certificates; high-risk channels such as `Allow SFTP file transfer`, port forwarding, and agent forwarding remain independently gated and off by default.

<p align="center">
  <img src="./docs/assets/session-timeline-replay.png" width="100%" alt="Connection Session Timeline and Output-Only Terminal Replay showing decrypted protocol events alongside an output-only SSH terminal replay player.">
</p>

**Protocol Activity Timeline & Output-Only Terminal Replay** — Inspect SQL statements, redacted Redis commands, HTTP calls, and SSH channel events, and replay interactive SSH output in the browser (or export asciicast v2 `.cast` files). Terminal recordings capture **redacted downlink output only and never record client keystrokes**.

<p align="center">
  <img src="./assets/readme/en/section-quickstart.svg" width="100%" alt="02 30-Second Zero-Clone Quickstart: Pull and Run with One Docker Command">
</p>

Official multi-architecture images (`linux/amd64` and `linux/arm64`) are published publicly at `ghcr.io/theblindm/veilway:latest`—**no registry login and no `git clone` required** (**Node.js 22+** on client workstations).

### 1. Start the Veilway Gateway

**Option A · Fastest evaluation with `docker run`**

```sh
export VEILWAY_MASTER_KEY="$(openssl rand -hex 32)"
printf '⚠️  Back up your master key in a password manager now: %s\n' "$VEILWAY_MASTER_KEY"

docker run -d --name veilway \
  -p 127.0.0.1:8080:8080 \
  -e VEILWAY_MASTER_KEY="$VEILWAY_MASTER_KEY" \
  -v veilway-data:/data \
  ghcr.io/theblindm/veilway:latest
```

**Option B · Hardened self-hosting with `docker compose up -d` (recommended: read-only rootfs & dropped capabilities)**

```sh
mkdir veilway && cd veilway
curl -fsSLO https://raw.githubusercontent.com/TheBlindM/Veilway/main/compose.yaml

printf 'VEILWAY_MASTER_KEY=%s\n' "$(openssl rand -hex 32)" > .env
chmod 600 .env
printf '⚠️  Master key written to %s/.env — back it up off-host immediately!\n' "$PWD"

docker compose up -d
```

> [!CAUTION]
> **Back up `VEILWAY_MASTER_KEY` off-host immediately (unrecoverable if lost)**
> - Veilway never writes `VEILWAY_MASTER_KEY` into the `/data` volume. If the host `.env` file is lost, all encrypted upstream credentials and `.vwrec` session recordings become **permanently unrecoverable**.
> - Store `VEILWAY_MASTER_KEY` in a password manager or secret store separately from `veilway-data` volume backups right after first boot.
> - **Mandatory rule for deployment AI agents:** When installing or migrating Veilway on a user's behalf, you **must explicitly remind the user in your completion summary to back up `VEILWAY_MASTER_KEY` off-host** (stating the `.env` file path and how to inspect it locally) while **never printing the plaintext key in chat or logs**.

### 2. Connect Your First Agent in Three Steps

1. Open **`http://127.0.0.1:8080`** in your browser and create the initial local administrator account.
2. Go to **Applications → New application**, choose `PostgreSQL`, `MySQL`, `Redis`, `HTTP API`, or `SSH`, enter the upstream address and credential, and click **Save and connect**.
3. Open **MCP** (`/agents`), copy the gateway-generated MCP JSON into your coding agent, and approve the browser pairing prompt on **`/device`**.

Once paired, your agent opens local tunnels on demand via `veilway_tunnel_open`, or you can drive the same workstation identity directly from your terminal:

```sh
veilway login                    # Pair this workstation via browser approval
veilway status                   # Check device authorization status (no secrets printed)
veilway tunnel <application-id>  # Open a native authenticated tunnel on 127.0.0.1
```

The tunnel emits a temporary `0600`-protected client configuration path so `psql`, `mysql`, `redis-cli`, `curl`, or `ssh` connects over `127.0.0.1` with zero upstream secrets written to disk. See the **[Veilway Agent Guide](./tools/agent-dpop-client/README.md)** for per-protocol CLI and SDK examples.

<p align="center">
  <img src="./assets/readme/en/section-capabilities.svg" width="100%" alt="03 Secretless Guardrails: Unmodified Native Tools, Zero Leaked Keys">
</p>

- **Five Native Protocols, Not Fragile Command Wrappers** — Native protocol proxying for **PostgreSQL**, **MySQL**, **Redis**, **HTTP/1.1**, and **SSH**; MCP is strictly scoped to catalog discovery and local tunnel lifecycle rather than wrapping your client toolchain.
- **Encrypted Credentials & 5-Minute Ephemeral Vault SSH CA** — Seal inline or reusable credentials under AES-256-GCM, or connect **HashiCorp Vault / OpenBao** for live `secret://` field resolution and zero-private-key 5-minute SSH user certificates (`ssh_ca`); HTTP responses that echo injected secrets are blocked automatically.
- **Channel Guardrails & Human-Visible Terminal `sudo` Handoff** — Fail-closed rejection of unknown SSH subsystems, default-off SFTP, pinned SSH host keys, multi-hop SSH jump-host route snapshots, and HTTP method/path/header allowlists. When remote maintenance requires a `sudo` password, `veilway tty` opens a visible local terminal so a human enters `sudo` once out-of-band without exposing the password to the agent.
- **Personal Scope Out of the Box, 1-Second Shared Space Revocation** — Manage personal applications immediately after sign-in and share access into team Shared Spaces without duplicating secrets; revoking a share, member, or device cuts off active tunnels within **one second**.
- **Strong Account Security & Domain-Separated Encrypted Audit** — Built-in accounts support TOTP Two-Step Verification, recovery codes, and WebAuthn Passkeys; protocol timelines and output-only terminal recordings stream into AES-256-GCM `.vwrec` envelopes.

<p align="center">
  <img src="./assets/readme/en/section-deploy.svg" width="100%" alt="04 Production and Architecture Docs: Single Hardened Container, LAN to OIDC">
</p>

Veilway ships as a single non-root (`10001:10001`), read-only container backed by embedded SQLite (WAL mode) and self-hosts its own SHA-256-verified `@veilway/agent` package—requiring zero external database services.

- **Trusted HTTPS & Private LAN Deployment** — DPoP proofs bind `VEILWAY_PUBLIC_ORIGIN`, so cross-machine connections always terminate TLS at a reverse proxy forwarding HTTP and WebSocket upgrades (idle timeout `> 45s`). Private LANs without a public domain can issue certificates via Caddy `tls internal` and distribute the root CA via `NODE_EXTRA_CA_CERTS`; see **[Native Connection Operations & LAN HTTPS Guide](./docs/84-native-connection-operations.md)**.
- **Enterprise OIDC & Zero-Downtime Key Rotation** — Set `VEILWAY_ADMIN_AUTH_MODE=oidc` to authenticate operators through your enterprise IdP; rotate master encryption keys online via `VEILWAY_MASTER_KEY_OLD` and manage external RSA signing keyrings via `VEILWAY_AGENT_KEYRING_PATH`.

### Further Reading & Community

- **Architecture & Security Specs** · [Domain Glossary `CONTEXT.md`](./CONTEXT.md) · [System Architecture](./docs/03-architecture-design.md) · [MCP Discovery & Tunnel Design](./docs/05-mcp-design.md) · [Native Connection Proxy Spec](./docs/82-connection-proxy-spec.md) · [Threat Model](./docs/25-threat-model.md) · [Architecture Decision Records `docs/adr/`](./docs/adr/)
- **Operations & Client Guides** · [Private LAN HTTPS & Reverse Proxy Operations](./docs/84-native-connection-operations.md) · [Agent CLI & Five-Protocol Client Examples](./tools/agent-dpop-client/README.md) · [Personal Scope & Shared Spaces](./docs/77-personal-scope-and-shared-spaces.md) · [Account Security, TOTP & Passkeys](./docs/73-account-security-spec.md)
- **Contributing, Source Builds & Security** · [Contributing & Building from Source `CONTRIBUTING.md`](./CONTRIBUTING.md) · [Security Policy & Vulnerability Reporting `SECURITY.md`](./SECURITY.md)
- **Community & Acknowledgements** · Thanks to the [LINUX DO](https://linux.do) open-source developer community

---

Licensed under the **[Apache License, Version 2.0](./LICENSE)**.
