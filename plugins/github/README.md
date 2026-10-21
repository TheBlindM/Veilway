# Veilway GitHub plugin

This is a reference, read-only application plugin. It is deliberately not a
dependency of `veilway-server`; it is built and packaged as an immutable,
signed artifact and installed only when an operator selects GitHub.

```bash
cargo build -p veilway-plugin-github --release
```

The runtime implements `github.repository.read` through the versioned Plugin
RPC and requests only:

- credential alias `github`;
- operation `http`;
- `GET /repos/{owner}/{repo}`;
- host `api.github.com` declared in `manifest.json`.

The plugin never receives a GitHub token. The Core broker performs the
request, rejects credential-shaped response data, and sends back only the
bounded upstream response for projection.
