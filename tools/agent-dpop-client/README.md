# Veilway Agent

Veilway keeps upstream SSH keys, passwords and API credentials in the gateway.
This package is a Node.js 22+ MCP stdio adapter with browser device pairing.
The public npm prerelease must be published before Registry-based npx examples
are usable. During development the console exports a tested gateway-hosted npm
package identified by its SHA-256 digest.

Set `VEILWAY_URL` to the gateway origin, `VEILWAY_WORKSPACE` to its public slug,
and `VEILWAY_USER_ID` to the signed-in account ID exported by the console.
Production requires HTTPS with certificate verification. Loopback HTTP is allowed
for local development. No installation code, client key, JWT or private key is
included in the MCP configuration.

```json
{
  "mcpServers": {
    "veilway": {
      "command": "npx",
      "args": ["--yes", "--package", "<gateway package URL>", "veilway", "connect"],
      "env": {
        "VEILWAY_URL": "https://gateway.example.com",
        "VEILWAY_WORKSPACE": "acme",
        "VEILWAY_USER_ID": "<account UUID from the console>"
      }
    }
  }
}
```

Use the console's Windows configuration when the Host needs `cmd /c npx`.
The console also generates Codex TOML. Copying this public configuration to
another computer registers a different installation with its own P-256 key.
A private identity file is never a shareable MCP configuration.

## Commands

- `veilway connect` (also the default): MCP stdio. Initialization does not wait
  for login. First startup opens the pairing browser automatically;
  `veilway.status` and `veilway.login` show or reopen the request.
- `veilway login`: open the system browser with the pairing code already filled in,
  then wait for approval. Sign in to the console if necessary; sign-in returns
  to the same request. Explicit login reopens a closed pairing tab.
- `veilway login --force`: register a fresh local identity after loss/revocation.
  This does not revoke the previous device; manage it in the console.
- `veilway status`: show local registration metadata, not an online-status claim.
- `veilway devices`: show the locally registered installation for this profile.
  Manage all registered computers in the console's Devices page.
- `veilway logout`: clear the local identity. The gateway device remains registered
  until explicitly revoked in the console.

`VEILWAY_CLIENT_TYPE` is optional display information, not an authorization claim.
`VEILWAY_STATE_DIR` is an optional absolute directory for isolated test profiles.
Default storage uses the platform state/config directory and isolates Gateway +
Workspace + User. Unix files/directories use 0600/0700; Windows uses current-user ACLs.
These protect against other users, not malicious processes running as this user.
Set `VEILWAY_OPEN_BROWSER=0` in headless environments to use the returned URL
instead. Browser launch failures do not cancel registration or block MCP
initialization. Concurrent windows automatically open only one tab per request.
Only the public pairing code is carried in the URL fragment, never the private
pairing credential, JWT or device key. Opening the page never approves access.

Private key material is stored locally and never uploaded. The short-lived private
pairing credential is removed when registration is complete.

## Authentication and concurrency

The gateway requires the matching signed-in account to approve the pairing code
and explicitly selected resources. Owners can grant their own operations at pairing;
other members can select only operations already granted by their workspace owner.
Editor access alone does not grant execution. Viewer access permits only explicitly
granted read operations, never SSH execution. Nothing is selected by default.
Public workspace/installation IDs cannot authorize requests. An Installation
gets access only after approval and sender-bound consumption.

Local state is written atomically. A crash-released loopback listener serializes
registration/state updates. Processes reuse the same identity; polling scheduling
is shared, but JWTs, nonce caches and MCP sessions are per process. Each process
has a distinct server-side runtime session; token renewal keeps that runtime ID.
No daemon is required.

Short-lived RS256 JWTs are obtained using the Installation's P-256 possession
proof. Each gateway request carries a new ES256 DPoP proof. TLS verification,
nonce processing, URI/method/token binding and rejection of credential redirects
remain enabled. Business calls are not automatically retried after uncertainty.

Installation revocation rejects already issued JWTs and future token requests.
Lost keys require new browser approval. Device names and hostnames are not
proof of an uncloneable physical machine.

The old `VEILWAY_CONNECTION_CONFIG`/installation-code registration is removed.

Changing or removing workspace membership and operation grants applies to existing
JWTs on every new invocation. Removing a member permanently revokes their devices;
joining again requires fresh pairing. Existing bootstrap devices must be explicitly
claimed during first-account setup and receive separate operation grants.
