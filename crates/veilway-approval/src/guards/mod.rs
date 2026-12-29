//! Protocol-specific L7 operation guards isolated inside `veilway-approval` (`ADR-0034`).

pub mod http;
pub mod mysql;
pub mod postgres;
pub mod redis;
pub mod ssh;
