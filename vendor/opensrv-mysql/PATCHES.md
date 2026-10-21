# Veilway test-only patch of opensrv-mysql 0.7.0

This directory contains the library sources from the published 0.7.0 crate:

- Upstream: `https://github.com/datafuselabs/opensrv`, package path `mysql`.
- Upstream commit: `53a741f395389807ca83f58af4f73291a60bcd98` (see `UPSTREAM_VCS.json`).
- Published crate SHA-256: `4148ab944991b0a33be74d2636a815268974578812a9e4cf7dc785325e858154`.
- License: Apache-2.0; original source copyright notices are preserved.
- Original manifest: `Cargo.toml.orig`. The local manifest omits upstream
  examples/dev-dependencies and disables its library test harness; Veilway
  exercises this fixture through its public protocol integration tests.

The root `[patch.crates-io]` selects this copy for the **dev-dependencies** of
`veilway-mysql` and `veilway-plugin-mysql`. It is excluded from workspace members.
It is not part of the Core/server normal dependency graph or plugin artifacts.

## 2026-09-30: async coalesced packet use-after-free

`PacketReader::next_async` returned a packet borrowing `self.bytes`, after
replacing that allocation with `rest.to_vec()` when another packet was buffered.
An unsafe slice hid the borrow from Rust. SQLx legitimately sends uncached
`COM_STMT_EXECUTE` followed by `COM_STMT_CLOSE`; depending on TCP/read scheduling,
both arrive in one read and the returned execute packet points at freed memory.

Local source change: only `src/packet_reader.rs`. The async path copies the
completed packet before replacing its backing buffer, removes its unsafe
lifetime escape, and owns parse-error text before mutating that buffer. No SQL,
authentication, TLS, parameter assertions, or production transport is changed.

Regression: `coalesced_execute_and_close_preserve_bound_parameters` in
`crates/veilway-mysql/tests/broker.rs` forces valid packet coalescing at the
external protocol boundary. On macOS, the allocator's released-memory fill
turns the old lifetime bug into a repeatable failure:

```sh
MallocScribble=1 cargo test -p veilway-mysql --test broker coalesced_execute_and_close -- --nocapture
cargo test -p veilway-mysql --test broker
cargo test -p veilway-plugin-mysql --test agent
```

The first command failed against the unpatched release and passes with this
patch. `MallocScribble` is a macOS diagnostic, not a portable safety proof.
The standard integration test remains enabled on all supported Unix hosts.
Remove this override only after verifying an upstream replacement against the
same regression and the Agent suite; do not replace it with sleeps, serialized
tests, disabled statement close, or weaker parameter assertions.
