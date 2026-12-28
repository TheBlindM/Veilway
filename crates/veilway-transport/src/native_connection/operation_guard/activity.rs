//! One in-flight activity per request/channel, independent of the durable
//! policy decision. No protocol data is written to the operation tables.
use super::{ActivityAudit, ActivityEmitter, BackpressureMode, Duration, Instant, Uuid};
use veilway_domain::SessionActivityPayload as Payload;

pub(super) struct Capture {
    pub(super) emitter: ActivityEmitter,
    payload: Option<Payload>,
    pub(super) review: Option<serde_json::Value>,
    pending: Option<(ActivityAudit, Instant)>,
}

// HTTP streams and SSH channels clone a session guard. Only the sink is
// shared, never the previous request or its completion state.
impl Clone for Capture {
    fn clone(&self) -> Self {
        Self::new(self.emitter.clone())
    }
}

impl Capture {
    pub(super) fn new(emitter: ActivityEmitter) -> Self {
        Self {
            emitter: emitter.with_content(),
            payload: None,
            pending: None,
            review: None,
        }
    }

    pub(super) fn limit(&self) -> Option<usize> {
        self.emitter
            .is_enabled()
            .then(|| self.emitter.max_summary_bytes())
    }

    pub(super) fn set(&mut self, payload: Payload) {
        if self.emitter.is_enabled() {
            self.payload = Some(payload);
        }
    }

    pub(super) fn payload_mut(&mut self) -> Option<&mut Payload> {
        self.payload.as_mut()
    }

    pub(super) async fn before_dispatch(&self) -> Result<(), &'static str> {
        if self.emitter.mode() == BackpressureMode::Strict {
            self.emitter.wait_strict_capacity().await?;
        }
        Ok(())
    }

    pub(super) fn begin(
        &mut self,
        id: Uuid,
        operation: &'static str,
        kind: Option<&'static str>,
        denial: Option<&'static str>,
        started: Instant,
    ) {
        if !self.emitter.is_enabled() {
            self.review = None;
            return;
        }
        debug_assert!(self.pending.is_none());
        // Category-only recording for framing errors, timeouts and commands
        // with no safe preview. Both names are server-defined constants.
        self.payload
            .get_or_insert_with(|| Payload::ProtocolOperation {
                operation: operation.into(),
                summary: kind.unwrap_or(operation).into(),
                truncated: false,
            });
        self.pending = Some((
            ActivityAudit {
                denial_detail: None,
                review: self.review.take(),
                operation_id: id,
                operation: operation.into(),
                outcome: String::new(),
                denial: denial.map(String::from),
                rows: 0,
                bytes: 0,
                latency_ms: 0,
            },
            started,
        ));
    }

    fn take(
        &mut self,
        outcome: &str,
        rows: u64,
        bytes: u64,
        elapsed: Duration,
    ) -> Option<(Payload, ActivityAudit)> {
        let (mut audit, _) = self.pending.take()?;
        let mut payload = self.payload.take()?;
        audit.outcome = outcome.into();
        audit.rows = rows;
        audit.bytes = bytes;
        audit.latency_ms = elapsed.as_millis() as u64;
        annotate(&mut payload, &audit);
        Some((payload, audit))
    }

    pub(super) async fn finish(
        &mut self,
        outcome: &str,
        rows: u64,
        bytes: u64,
        elapsed: Duration,
    ) -> Result<(), &'static str> {
        if let Some((payload, audit)) = self.take(outcome, rows, bytes, elapsed) {
            let next = self.emitter.with_content();
            let emitter = std::mem::replace(&mut self.emitter, next);
            emitter.emit_with_audit(payload, Some(audit)).await?;
        }
        Ok(())
    }
}

impl Drop for Capture {
    fn drop(&mut self) {
        // A task may be cancelled after dispatch (disconnect or revocation).
        // Leave the authoritative outcome unknown and do not invent a reply.
        let partial = match self.payload.as_ref() {
            Some(Payload::SshExec { bytes_out, .. } | Payload::HttpRequest { bytes_out, .. }) => {
                *bytes_out
            }
            _ => 0,
        };
        if let Some((_, started)) = &self.pending
            && let Some((payload, audit)) = self.take("interrupted", 0, partial, started.elapsed())
        {
            self.emitter.emit_with_audit_sync(payload, Some(audit));
        }
    }
}

fn annotate(payload: &mut Payload, audit: &ActivityAudit) {
    let status_label = match audit.outcome.as_str() {
        _ if audit.denial.is_some() => "denied",
        "success" | "local" => "ok",
        "interrupted" => "interrupted",
        _ => "error",
    };
    match payload {
        Payload::MysqlQuery {
            status, latency_ms, ..
        }
        | Payload::MysqlStmtPrepare {
            status, latency_ms, ..
        }
        | Payload::MysqlStmtExecute {
            status, latency_ms, ..
        }
        | Payload::MysqlInitDb {
            status, latency_ms, ..
        }
        | Payload::MysqlResetConnection { status, latency_ms }
        | Payload::PostgresQuery {
            status, latency_ms, ..
        }
        | Payload::PostgresExecute {
            status, latency_ms, ..
        }
        | Payload::RedisCommand {
            status, latency_ms, ..
        } => {
            *status = status_label.into();
            *latency_ms = Some(audit.latency_ms);
        }
        Payload::HttpRequest {
            outcome,
            latency_ms,
            ..
        } => {
            *outcome = match audit.outcome.as_str() {
                _ if audit.denial.is_some() => "policy_blocked",
                "success" => "completed",
                value => value,
            }
            .into();
            *latency_ms = audit.latency_ms;
        }
        Payload::SshExec {
            latency_ms,
            bytes_out,
            ..
        } => {
            *latency_ms = audit.latency_ms;
            *bytes_out = audit.bytes;
        }
        Payload::SshShell { duration_ms, .. } => *duration_ms = audit.latency_ms,
        Payload::SshSubsystem {
            duration_ms,
            outcome,
            ..
        } => {
            *duration_ms = audit.latency_ms;
            *outcome = channel_issue(audit);
        }
        Payload::SshForwarding { outcome, .. } => *outcome = channel_issue(audit),
        Payload::ProtocolOperation { .. }
        | Payload::PostgresParse { .. }
        | Payload::PostgresClose { .. }
        | Payload::MysqlStmtClose { .. }
        | Payload::ObserverDegraded { .. } => {}
    }
}

fn channel_issue(audit: &ActivityAudit) -> Option<String> {
    audit.denial.clone().or_else(|| {
        (!matches!(audit.outcome.as_str(), "success" | "dispatched")).then(|| audit.outcome.clone())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use veilway_domain::{AgentId, ConnectorId, UserId, WorkspaceId};
    use veilway_persistence::{
        DatabaseStore, Keyring, MasterKey, connect_and_migrate,
        connection_audit::StartConnectionSession, execution_logs::ExecutionLogPolicy,
        live_feed::LiveFeedTone, session_recording::SessionActivityRecorder,
    };

    #[tokio::test]
    async fn independent_requests_record_denial_completion_and_cancellation_once() {
        let dir = tempfile::tempdir().unwrap();
        let store = DatabaseStore::with_keyring(
            connect_and_migrate("sqlite::memory:").await.unwrap(),
            Keyring::from_single(MasterKey::generate_ephemeral()),
        )
        .with_recording_dir(dir.path().to_owned());
        let ws = WorkspaceId::new();
        let sid = Uuid::new_v4();
        let owner = UserId::new();
        store
            .start_connection_session(&StartConnectionSession {
                id: sid,
                workspace_id: ws,
                user_id: Some(owner),
                resource_owner_user_id: owner,
                device_id: AgentId::new(),
                application_id: ConnectorId::new(),
                protocol: "ssh".into(),
                source_kind: "personal",
                config_version: 1,
                context: serde_json::from_str("{}").unwrap(),
                started_at: time::OffsetDateTime::now_utc(),
            })
            .await
            .unwrap();
        let policy = ExecutionLogPolicy {
            record_protocol_content: true,
            backpressure_mode: BackpressureMode::Strict,
            ..Default::default()
        };
        let mut feed = store.live_feed_subscribe();
        let recorder = SessionActivityRecorder::start(store.clone(), ws, sid, "ssh", &policy);
        let ids = [Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4()];
        {
            let mut cancelled = Capture::new(recorder.emitter());
            cancelled.set(Payload::ProtocolOperation {
                operation: "ssh_pty".into(),
                summary: "PTY".into(),
                truncated: false,
            });
            cancelled.begin(ids[2], "ssh_pty", None, None, Instant::now());
            let mut other = cancelled.clone();
            assert!(other.payload_mut().is_none());
            other.begin(
                ids[0],
                "ssh_env",
                None,
                Some("CHANNEL_DENIED"),
                Instant::now(),
            );
            other
                .finish("not_sent", 0, 0, Duration::ZERO)
                .await
                .unwrap();
            other.begin(ids[1], "ssh_forward", None, None, Instant::now());
            other
                .finish("success", 0, 16, Duration::from_millis(7))
                .await
                .unwrap();
        }
        let stats = recorder.finish().await;
        assert!(!stats.write_failed);
        assert_eq!((stats.item_count, stats.dropped_events), (3, 0));
        let page = store
            .read_session_activities(ws, sid, None, 0, 10)
            .await
            .unwrap();
        assert_eq!(page.total, 3);
        for (i, event) in page.events.iter().enumerate() {
            let audit = event.audit.as_ref().unwrap();
            assert_eq!(audit.operation_id, ids[i]);
            assert_eq!(audit.outcome, ["not_sent", "success", "interrupted"][i]);
            let live = feed.try_recv().unwrap();
            assert_eq!(
                live.tone,
                [LiveFeedTone::Blocked, LiveFeedTone::Ok, LiveFeedTone::Error][i]
            );
        }
        let success = page.events[1].audit.as_ref().unwrap();
        assert_eq!((success.bytes, success.latency_ms), (16, 7));
    }

    #[tokio::test]
    async fn disabled_capture_does_not_hold_request_data() {
        let mut capture = Capture::new(ActivityEmitter::disabled("mysql"));
        assert_eq!(capture.limit(), None);
        capture.begin(
            Uuid::new_v4(),
            "query",
            Some("SELECT"),
            None,
            Instant::now(),
        );
        capture
            .finish("success", 1, 2, Duration::ZERO)
            .await
            .unwrap();
        assert!(capture.payload_mut().is_none() && capture.pending.is_none());
    }
}
