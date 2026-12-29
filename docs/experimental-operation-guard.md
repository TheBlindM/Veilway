# Experimental Operation Guard & Online Approval (Beta)

> Authoritative decision record: [ADR-0034](adr/0034-isolated-experimental-operation-guard-and-approval.md)

Veilway's default native data plane forwards authorized TCP, HTTP, and SSH tunnels transparently without L7 query rewriting or per-operation persistence. For high-sensitivity environments where an upstream database or host account holds broad privileges that cannot be narrowed upstream, **Operation Guard & Online Approval (Beta)** provides an opt-in, bulkhead-isolated L7 inspection and online human approval pipeline.

## Dual-Gate Activation & Fail-Closed Protection

1. **Platform Administrator Switch (`Settings -> Operation guard & online approval (Beta)`)**:
   - Disabled (`false`) by default. When disabled, no sidecar `experimental_approval.db` file is created on fresh deployments, and the Console hides experimental navigation and log views.
2. **Per-Application Opt-In (`Application -> Capabilities -> Enable operation guard`)**:
   - Standard applications never traverse `veilway-approval` parsers, semaphores, or sidecar SQLite locks.
   - Application owners can uncheck **Enable operation guard** at any time to return immediately to standard transparent forwarding (no downgrade lock-in).
3. **Fail-Closed Global Shutdown**:
   - If an administrator turns off the global Beta switch while an application still has `experimental_approval.enabled = true`, new connections and connection checks for that application fail closed with `experimental_feature_disabled` until the application owner unchecks the guard or the global Beta switch is re-enabled.
   - Compiling `veilway-server` or `veilway-transport` with `--no-default-features` omits `veilway-approval` entirely while preserving this Fail-Closed check.

## Five-Layer Bulkhead Architecture

- **Physical Crate & Lazy UI Boundary**: All L7 SQL/Redis/HTTP/SSH guard compilers, versioned permission templates, AI circuit breaker, and approval queue live in `crates/veilway-approval` and lazy-loaded `web/src/features/experimental-approval/`.
- **Sidecar SQLite Storage (`<VEILWAY_DATA_DIR>/experimental_approval.db`)**: Policy snapshots, templates, `operation_decisions`, and `operation_outcomes` use an isolated WAL pool and write mutex. Main `veilway.db` contains zero experimental tables and zero experimental `TRIGGER`s on `applications`, `credentials`, or `workspaces`.
- **Bounded Session & Buffer Semaphores**: `ApprovalRuntime` enforces independent caps on concurrent guarded sessions (`128`), shared response buffer memory (`64 MiB`), and pending human approvals (`256` global, `8` per session, `60s` timeout).
- **Task-Level Panic Isolation**: Guarded protocol tasks run inside `AssertUnwindSafe(...).catch_unwind()`, closing only the affected experimental connection with `experimental_guard_error` on any unexpected parser fault.

## Protocol Guard Compatibility

All guarded database protocols honor the application's own `tls` setting (supporting both TLS and non-TLS internal/container upstreams):

- **MySQL (`8.0+`)**: Supports upstream MySQL `8.0+`, AWS RDS / Aurora, Percona Server, and Linux distribution version suffixes (verifying `utf8mb4`, `SET SESSION TRANSACTION READ ONLY`, and allowed table/column schemas). Rejects unauthorized tables, columns, or write statements locally with `VW_RESOURCE_DENIED` before any bytes reach upstream.
- **PostgreSQL (`13+`)**: Enforces `SET SESSION CHARACTERISTICS AS TRANSACTION READ ONLY`, `default_transaction_read_only = on`, and table/column allowlists across Simple and Extended Query protocols.
- **Redis (`RESP2` / `RESP3`)**: Restricts commands to read-only operations matching configured key prefixes.
- **HTTP**: Enforces route templates, query parameter allowlists, and flat JSON request/response field allowlists.
- **SSH**: Supports fixed `exec` command allowlists and controlled interactive shells (`diagnostic`, `operations`, or custom presets).

## AI Risk Reviewer Privacy Tiers & Online Approval

- **Privacy Tiers**:
  - **Default (`include_redacted_summary = false`)**: Sends only protocol, operation group, and session allow/deny counts — zero SQL, command text, table names, or parameters leave the gateway.
  - **Opt-In Skeleton (`include_redacted_summary = true`)**: Appends a deterministic literal-stripped skeleton (`'...'`, numbers, UUIDs, HTTP path IDs, query values, and Redis keys scrubbed to `?` / `:id`). Credentials and response payloads are never included.
  - **Environment Fallback**: When UI endpoint/model fields are blank, falls back to `VEILWAY_REVIEW_URL` (or `VEILWAY_REVIEW_ENDPOINT`), `VEILWAY_REVIEW_MODEL`, and `VEILWAY_REVIEW_KEY` (or `VEILWAY_REVIEW_API_KEY`).
  - **3-Second Timeout & Circuit Breaker**: Reuses a single no-redirect HTTP client (`3s` timeout, concurrency `16`). Three consecutive failures open the circuit for `45s`, bypassing network calls and escalating directly to human approval.
- **Anti-Self-Approval (`local` & `oidc`)**:
  - Personal scope connections can be approved only by the application owner.
  - Shared Space connections can be approved only by the application owner or a Shared Space `owner` — ordinary `member` / `editor` initiators cannot self-approve (`403`).
  - Controlled interactive SSH commands support `Allow once`, `Allow 10m` (within the active session), and `Deny`; live connection access is re-verified immediately before releasing an approved operation.
