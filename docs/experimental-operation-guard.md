# Experimental Operation Guard & Online Approval (Beta)

> See [ADR-0034](adr/0034-isolated-experimental-operation-guard-and-approval.md) and [ADR-0037](adr/0037-folder-mapping-and-inherited-guard-policies.md).

Veilway's default native data plane forwards authorized TCP, HTTP, and SSH tunnels transparently without L7 query rewriting or per-operation persistence. For high-sensitivity environments where an upstream database or host account holds broad privileges that cannot be narrowed upstream, **Operation Guard & Online Approval (Beta)** provides an opt-in, bulkhead-isolated L7 inspection and online human approval pipeline.

## Dual-Gate Activation & Fail-Closed Protection

1. **Platform Administrator Switch (`Settings -> Operation guard & online approval (Beta)`)**:
   - Disabled (`false`) by default. When disabled, no sidecar `experimental_approval.db` file is created on fresh deployments, and the Console hides experimental navigation and log views.
2. **Owner opt-in**:
   - Use **Application → Capabilities → Enable operation guard** for an individual application. For future SSH imports, the owner can authorize a preset in **Folder permissions (Beta)**.
   - Standard applications never traverse `veilway-approval` parsers, semaphores, or sidecar SQLite locks.
   - Application owners can uncheck **Enable operation guard** at any time to return immediately to standard transparent forwarding (no downgrade lock-in).
3. **Fail-Closed Global Shutdown**:
   - If an administrator turns off the global Beta switch while an application still has `experimental_approval.enabled = true`, new connections and connection checks for that application fail closed with `experimental_feature_disabled` until the application owner unchecks the guard or the global Beta switch is re-enabled.
   - Compiling `veilway-server` or `veilway-transport` with `--no-default-features` omits `veilway-approval` entirely while preserving this Fail-Closed check.

## Map JumpServer folders and inherit restrictions

1. In **Applications**, create a destination folder such as `Ops`. Enable Beta in Settings and publish a permission template for the protocol you want to restrict.
2. Open **Folder permissions (Beta)** from the folder menu. Choose a template for SQL, Redis, HTTP, fixed SSH or controlled shell. Pin a version or follow the latest publication. A binding applies to guarded applications in this folder and its descendants. It grants no access to a host or shared space.
3. To guard future imports, select **Set an SSH guard for newly synced hosts** and choose fixed commands or a controlled shell. Select a matching template on this same folder and confirm the change. The preset and sync source must have the same owner. Existing applications keep their SSH settings. To protect them, explicitly enable their guards.
4. On the JumpServer source, choose **Map folders**. For a new source, select **Choose folders before the first sync**. Load the authorized folders in one organization and map each source to a destination. Mapping `East/Production` to `Ops` creates `Ops/Production` with all visible descendants, including empty folders. The full path can be up to eight levels deep.
5. Select **Preview changes**. Check the new guarded hosts, manual placements and applications leaving scope. **Save mappings & sync** reads the upstream inventory again. If it changed, the final result can differ. Scheduled runs reuse saved mappings. Removing every mapping restores full sync of authorized hosts in that organization.

An application inherits all matching templates along its primary folder path. A child folder or application can add restrictions. Denials take priority over approvals. Any request for AI review is retained. **Restore inheritance** removes only local selections. An owner must review bindings before moving a protected branch out of their scope. Rule changes can close active sessions and invalidate pending approvals. The operation audit retains the rules and template sources used for the session.

The closest SSH preset initializes each newly synced application before it can be used, even if the source enables new hosts by default. This applies to both manual and scheduled sync. Later syncs preserve edits and explicit opt-outs. A host that leaves the selection or loses upstream access is paused and disconnected. Once it returns, enable it manually.

Local users manage these bindings in their personal scope. OIDC bindings are isolated by issuer and subject. Existing native tunnel requirements still apply, including a local account for the installation and application ownership.

## Five-Layer Bulkhead Architecture

- **Physical Crate & Lazy UI Boundary**: All L7 SQL/Redis/HTTP/SSH guard compilers, versioned permission templates, AI circuit breaker, and approval queue live in `crates/veilway-approval` and lazy-loaded `web/src/features/experimental-approval/`.
- **Sidecar SQLite storage**. Policy snapshots, templates, session rule sources and operation audit records use an isolated WAL pool and write mutex in `<VEILWAY_DATA_DIR>/experimental_approval.db`. The main database stores the folder's template references, owner, optional SSH preset and revision alongside the folder. No experimental triggers are installed.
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
