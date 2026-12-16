# Security Policy

## Reporting a Vulnerability

Please report security vulnerabilities privately using GitHub's Private Vulnerability Reporting tool on this repository rather than opening a public issue.

Include a clear description of the boundary crossed, the deployment mode (`local`, `oidc`, or `bootstrap`), and minimal reproduction steps. You can expect an initial response within a few days.

---

Veilway considers the following trusted inputs:

* Contents of the connected SQLite database and its host storage volume.
* Process environment configuration (`VEILWAY_MASTER_KEY`, `VEILWAY_MASTER_KEY_OLD`, `VEILWAY_AGENT_KEYRING_PATH`, OIDC / Vault / Infisical settings) and private key files whose ownership and `0600` permissions Veilway verifies on startup.
* Control-plane HTTP requests made by a session previously authenticated as a platform administrator, or by an authenticated resource owner / workspace role acting within its documented scope.
* Configured secret backends (HashiCorp Vault, OpenBao, Infisical) for secret values, while still validating issued SSH certificates locally before presenting them to targets.
* Network infrastructure and the operator-configured addresses, TLS authorities, and pinned SSH host keys of upstream targets, jump hosts, and proxies.

In particular, this does **not** include:

* Requests, tool arguments, DPoP proofs, or native protocol bytes sent by an enrolled Agent or a prompt-injected client.
* Responses, banners, redirects, credential echoes, or forwarded channel requests returned by upstream targets.

---

Additional scope clarifications:

* Privileged-by-design actors turning hostile (host `root`, container runtime / volume operators, process environment owners, database administrators, or platform administrators) are out of scope, regardless of how many tiers exist.
* Encryption at rest (`VEILWAY_MASTER_KEY`) protects database files, backups, and volume snapshots separated from runtime secrets; it does not defend against an attacker with root or same-UID access to the live gateway process.
* Hardening suggestions are welcome; their absence is not itself a vulnerability unless an independent exploit path crosses a documented trust boundary.
* Malicious or vulnerable transitive dependencies are in scope only with a confirmed exploit path in Veilway, not from an advisory match alone.
* A trusted identity provider's own authenticated users acting maliciously within permissions granted to them is between those users and the IdP / workspace owner, not Veilway.
* Authorized Agents reading or modifying upstream data that the resource owner explicitly granted them access to is an accepted capability boundary, provided upstream credentials themselves are not disclosed and ungranted targets/operations remain unreachable.
* Only code shipped in a tagged release requires a formal security advisory.
* Severity is judged against the most direct alternative capability the same actor already holds.
