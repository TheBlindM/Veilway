//! Read-only constant-memory wire-protocol observers for native TCP tunnels.
//!
//! All observers obey three invariants:
//! 1. Read-only: never alter or reject forwarded bytes.
//! 2. Constant-memory prefix buffering: payloads larger than `max_summary_bytes`
//!    are skipped by byte count without allocating.
//! 3. Fail-safe degradation: any framing desync emits one `ObserverDegraded`
//!    activity event and turns the observer into a zero-cost no-op.

pub(super) mod mysql;
pub(super) mod postgres;
pub(super) mod redis;

pub(super) fn truncate_utf8_summary(
    bytes: &[u8],
    max_bytes: usize,
    already_truncated: bool,
) -> (String, bool) {
    let truncated = already_truncated || bytes.len() > max_bytes;
    let slice = &bytes[..bytes.len().min(max_bytes)];
    let text = String::from_utf8_lossy(slice);
    // Avoid trailing replacement char caused by slicing in the middle of a UTF-8 char.
    let cleaned = if truncated && text.ends_with('\u{FFFD}') {
        text.trim_end_matches('\u{FFFD}').to_owned()
    } else {
        text.into_owned()
    };
    (cleaned, truncated)
}
