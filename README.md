<p align="right">
  <strong>English</strong> · <a href="./README.zh-CN.md">简体中文</a>
</p>

<p align="center">
  <img src="./assets/readme/en/hero.svg" width="100%" alt="Veilway: Let AI use your databases and servers without ever seeing a password.">
</p>

<p align="center">
  <a href="./LICENSE"><img src="https://img.shields.io/badge/License-Apache_2.0-18181b.svg" alt="License: Apache-2.0"></a>
  <a href="https://github.com/TheBlindM/Veilway/actions/workflows/check.yml"><img src="https://github.com/TheBlindM/Veilway/actions/workflows/check.yml/badge.svg" alt="CI Check"></a>
  <a href="https://github.com/TheBlindM/Veilway/pkgs/container/veilway"><img src="https://img.shields.io/badge/GHCR-ghcr.io%2Ftheblindm%2Fveilway-2563eb.svg" alt="GHCR Package: ghcr.io/theblindm/veilway"></a>
  <a href="https://github.com/TheBlindM/Veilway/releases/latest"><img src="https://img.shields.io/badge/Release-v0.1.1-059669.svg" alt="Release v0.1.1"></a>
</p>

Want Claude Code, Cursor, or Codex to query your databases and debug Linux servers—without putting passwords in `.env` or exposing `~/.ssh` private keys?

**Veilway** lets coding agents use native clients such as `psql`, `mysql`, `redis-cli`, `curl` and `ssh` through a local tunnel. The gateway authenticates to upstream services. You can grant access without distributing the upstream password, API token or SSH private key to the agent.

- **Import servers in one prompt** — Migrate existing `OpenSSH`, `T-Shell`, `Tabby`, `FinalShell`, or `WindTerm` hosts without leaking a single password or key to the AI.
- **Safe by default** — SFTP file transfers are blocked by default; when `sudo` is needed, a local terminal pops up so you type the password yourself.
- **Shared access and revocation** — Management changes trigger revalidation. Active connections also recheck every second. A check can take up to two seconds before timing out. Actual disconnect latency depends on load.

### What can the agent actually do?

| Access mode | What the gateway checks |
| --- | --- |
| Basic | Connection admission, credential binding and configured protocol limits. Existing applications keep their permissions on upgrade. A database account with write access can still write. |
| Enforced | Checks each supported operation. SQL reads are limited to allowed tables and columns. Joins, subqueries and unsupported syntax are rejected. Native clients may need different options. |

**Development build.** The enforced policies, JumpServer inventory and recording controls described here are newer than the `v0.1.1` tag. Build the workspace to try them. Use a least-privilege account and check other routes to the same resource.

[Try the MySQL demo](docs/96-orders-and-benchmark.md) · [Protocol support](docs/94-operation-policy.md) · [Local measurements](docs/96-orders-and-benchmark.md#benchmark) · [Sustained load and revocation](docs/97-sqlite-soak.md)

The demo reads order 1 and blocks a second query for `orders.private_note`. The console shows the policy version and decision. The fixture also checks MySQL’s general log.

![Allowed order query and denied private column in the audit console](./docs/assets/orders-denied.png)

<p align="center">
  <img src="./assets/readme/en/section-proof.svg" width="100%" alt="01 Live Console and Zero-Leak Onboarding: Live Stream and 1-Prompt SSH Import">
</p>

<p align="center">
  <img src="./docs/assets/overview-live-feed.png" width="100%" alt="Veilway Overview and Live Activity Feed showing real-time SQL and SSH activity across Claude Code and Codex.">
</p>

**Live Activity Stream** — Review supported protocol events and channel denials when activity recording is enabled.

<table>
  <tr>
    <td width="50%" valign="top">
      <img src="./docs/assets/ssh-onboarding-confirm.png" width="100%" alt="Veilway SSH Onboarding Confirmation page reviewing hosts scanned from T-Shell and OpenSSH.">
      <br>
      <strong>1-Prompt SSH Import</strong> — Your agent scans local SSH clients without seeing secrets; you review and approve in the browser.
    </td>
    <td width="50%" valign="top">
      <img src="./docs/assets/session-timeline-replay.png" width="100%" alt="Veilway SSH Terminal Replay player.">
      <br>
      <strong>Timeline &amp; Terminal Replay</strong> — Opt in to record server output. It may include echoed input.
    </td>
  </tr>
</table>

<p align="center">
  <img src="./assets/readme/en/section-quickstart.svg" width="100%" alt="02 30-Second Zero-Clone Quickstart: One Docker Command, Zero External Databases">
</p>

No `git clone`, no external database, and no registry login required (**Node.js 22+** on your computer).

### 1. Start Veilway

```sh
export VEILWAY_MASTER_KEY="$(openssl rand -hex 32)"
printf 'Save your master key in a password manager: %s\n' "$VEILWAY_MASTER_KEY"

docker run -d --name veilway \
  -p 127.0.0.1:8080:8080 \
  -e VEILWAY_MASTER_KEY="$VEILWAY_MASTER_KEY" \
  -v veilway-data:/data \
  ghcr.io/theblindm/veilway:latest
```

> [!IMPORTANT]
> Save `VEILWAY_MASTER_KEY` in a password manager if you plan to keep this instance—encrypted credentials cannot be recovered without it.

<details>
<summary><strong>Production setup with Docker Compose (read-only container)</strong></summary>

```sh
mkdir veilway && cd veilway
curl -fsSLO https://raw.githubusercontent.com/TheBlindM/Veilway/main/compose.yaml

printf 'VEILWAY_MASTER_KEY=%s\n' "$(openssl rand -hex 32)" > .env
chmod 600 .env
docker compose up -d
```

Back up `.env` in your password manager right after first boot.

</details>

### 2. Connect Your Agent in 3 Steps

1. Open **`http://127.0.0.1:8080`** and create your admin account.
2. Open **MCP** (`/agents`), paste the generated JSON into Claude Code / Cursor / Codex, and click **Approve** in the browser.
3. Ask your agent **"Import my local SSH servers into Veilway"**, or add a database / API in **Applications → New application**.

Your agent can now open local tunnels automatically, or you can run them yourself from the terminal:

```sh
veilway login                    # Pair this computer in the browser
veilway tunnel <application-id>  # Open a local 127.0.0.1 tunnel for psql / mysql / redis-cli / curl / ssh
```

See the **[Agent Client Guide](./tools/agent-dpop-client/README.md)** for `psql`, `mysql`, `redis-cli`, `curl`, `ssh`, language SDK, and `veilway tty` examples.

<p align="center">
  <img src="./assets/readme/en/section-capabilities.svg" width="100%" alt="03 Why Veilway and Agent Guardrails: Built for AI Agents, Not Human PAMs">
</p>

The workstation stores a local P-256 device key protected by file permissions. Processes running as the same OS user share that trust boundary. Gateway-managed credentials are encrypted at rest. New scopes record activity summaries by default. Full bodies and SSH terminal output require separate opt-in.

**[Application permissions and operation audit](docs/94-operation-policy.md)** let owners restrict SQL tables and columns, Redis commands and key prefixes, HTTP routes and fields, SSH commands, and JumpServer assets and accounts. Review decisions and outcomes in **Logs → Operation audit**. Existing applications retain their previous permissions until the owner switches modes.

- **Five Native Protocols** — Native wire proxying for **PostgreSQL**, **MySQL**, **Redis**, **HTTP/1.1**, and **SSH**; MCP is used only to discover apps and open local tunnels.
- **Zero-Leak SSH Onboarding** — Locally scan **OpenSSH**, **T-Shell**, **Tabby**, **FinalShell**, and **WindTerm** via opaque handles; encrypted credentials upload directly to a staged batch and activate only after browser confirmation ([ADR-0030](./docs/adr/0030-zero-leakage-ssh-onboarding.md)).
- **Human `sudo` Popup (`veilway tty`) & Channel Guardrails** — SFTP and port/agent forwarding default to **off**. When `sudo` is required, `veilway tty` opens a local terminal window so you enter the password once out-of-band without exposing it to the model.
- **Encrypted Vault & 5-Minute Ephemeral SSH CA** — Seal secrets with AES-256-GCM, or connect **HashiCorp Vault / OpenBao** for live `secret://` resolution and zero-private-key 5-minute SSH user certificates (`ssh_ca`).
- **[SSH verification and JumpServer](./docs/92-ssh-interactive-auth.md)** let you answer SSH login prompts in your personal console. For JumpServer SSH and web password sign-in, enter an OTP manually or choose a personal TOTP credential to submit codes with your confirmation or automatically. [Manage multiple assets in one JumpServer application](./docs/93-jumpserver-inventory.md), schedule a JumpServer v4.10.16 inventory sync with a saved access key, browse folders, import CSV files and grant Agents non-PTY command access per asset and account. You can also choose an asset in a private browser terminal. The upstream server enforces MFA.

<details>
<summary><strong>Preview SSH channel guardrails &amp; Vault 5-minute SSH CA settings</strong></summary>
<br>
<p align="center">
  <img src="./docs/assets/application-secretless-policy.png" width="100%" alt="Veilway SSH Application Forwarding and Channel Guardrails showing default-closed SFTP and independent forwarding switches.">
</p>
</details>

<p align="center">
  <img src="./assets/readme/en/section-deploy.svg" width="100%" alt="04 Production Self-Hosting and Docs: Single Hardened Container, LAN to OIDC">
</p>

Veilway ships as a single non-root (`10001:10001`), read-only container with embedded SQLite (WAL mode) and self-hosts its own SHA-256-verified `@veilway/agent` package.

- **Cross-Machine & Private LAN HTTPS** — Cross-machine ES256 DPoP connections run behind your HTTPS reverse proxy (HTTP + WebSocket upgrades, idle timeout `> 45s`). For private LANs without a public domain, use Caddy `tls internal` + `NODE_EXTRA_CA_CERTS`; see **[LAN HTTPS & Operations Guide](./docs/84-native-connection-operations.md)**.
- **Enterprise OIDC, Passkeys & Key Rotation** — Supports local accounts with TOTP & WebAuthn Passkeys, enterprise OIDC (`VEILWAY_ADMIN_AUTH_MODE=oidc`), and online key rotation (`VEILWAY_MASTER_KEY_OLD`).

### Documentation & Community

- **Architecture & Security** · [Domain Glossary `CONTEXT.md`](./CONTEXT.md) · [System Architecture](./docs/03-architecture-design.md) · [Connection Proxy Spec](./docs/82-connection-proxy-spec.md) · [Threat Model](./docs/25-threat-model.md) · [Zero-Leak SSH Onboarding `ADR-0030`](./docs/adr/0030-zero-leakage-ssh-onboarding.md) · [All ADRs](./docs/adr/)
- **Guides** · [LAN HTTPS & Reverse Proxy](./docs/84-native-connection-operations.md) · [Agent CLI & SDK Examples](./tools/agent-dpop-client/README.md) · [Personal Scope & Shared Spaces](./docs/77-personal-scope-and-shared-spaces.md) · [Account Security & Passkeys](./docs/73-account-security-spec.md)
- **Contributing & Security** · [`CONTRIBUTING.md`](./CONTRIBUTING.md) · [`SECURITY.md`](./SECURITY.md) · Thanks to the [LINUX DO](https://linux.do) community

---

Licensed under the **[Apache License, Version 2.0](./LICENSE)**.
