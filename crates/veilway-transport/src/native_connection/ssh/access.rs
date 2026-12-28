//! Channel authorization is independent of the target account's capabilities.
//! Only a registered command can be selected in fixed mode. Never interpret
//! user arguments, substitutions or shell quoting.
use super::{
    super::operation_guard::{Guard, Permit},
    SessionForwards,
    activity::{self, Channel, Forward},
};
use russh::ChannelMsg;
use std::sync::Arc;
use veilway_domain::{SessionActivityPayload, SshAccessPolicy};
use veilway_persistence::session_recording::ActivityEmitter;

#[derive(Clone)]
pub(super) struct Rules {
    pub(super) guard: Guard,
    pub(super) policy: Arc<SshAccessPolicy>,
    pub(super) unguarded: ActivityEmitter,
}

pub(super) struct Ticket {
    pub(super) guard: Guard,
    id: uuid::Uuid,
    delivered: u64,
}

pub(super) struct Authorization {
    pub(super) guard: Guard,
    pub(super) permit: Permit,
}

impl Authorization {
    pub(super) fn release(self) -> Ticket {
        let id = self.permit.id;
        drop(self.permit);
        Ticket {
            guard: self.guard,
            id,
            delivered: 0,
        }
    }
}

impl Ticket {
    /// A cancellation can happen after any downstream write, including a
    /// final flush of the output filter. The capture only needs the count.
    pub(super) fn sent(&mut self, bytes: usize) {
        self.delivered = self.delivered.saturating_add(bytes as u64);
        if let Some(SessionActivityPayload::SshExec { bytes_out, .. }) = self.guard.activity_mut() {
            *bytes_out = self.delivered;
        }
    }

    pub(super) fn progress(
        &mut self,
        recording: Option<uuid::Uuid>,
        status: Option<u32>,
        signal: Option<&str>,
    ) {
        if let Some(payload) = self.guard.activity_mut() {
            activity::progress(payload, recording, status, signal);
        }
    }

    pub(super) async fn finish(mut self, outcome: &'static str) -> Result<(), &'static str> {
        self.guard.finish(self.id, outcome, 0, self.delivered).await
    }
}

pub(super) fn inspect(
    policy: &SshAccessPolicy,
    message: &mut ChannelMsg,
    forwards: &SessionForwards,
    pty: bool,
) -> Option<(&'static str, Option<&'static str>)> {
    let fixed = matches!(policy.exec.as_str(), "fixed" | "controlled");
    let (operation, allowed) = match message {
        ChannelMsg::RequestPty { .. } => (
            "ssh_pty",
            !pty && policy.allow_pty && !fixed && !forwards.exec_only(),
        ),
        ChannelMsg::RequestShell { .. } => (
            "ssh_shell",
            policy.allow_shell && !fixed && !forwards.exec_only(),
        ),
        ChannelMsg::Exec { command, .. } => {
            let valid = !command.is_empty() && command.len() <= 8192 && !command.contains(&0);
            let approved = match policy.exec.as_str() {
                "any" => valid && !forwards.exec_only(),
                "fixed" if valid && !pty => {
                    if let Some(selected) = policy
                        .commands
                        .iter()
                        .find(|c| c.as_bytes() == command.as_slice())
                    {
                        *command = selected.as_bytes().to_vec();
                        true
                    } else {
                        false
                    }
                }
                _ => false,
            };
            return Some(("ssh_exec", (!approved).then_some("COMMAND_DENIED")));
        }
        ChannelMsg::SetEnv { .. } => ("ssh_env", false),
        ChannelMsg::AgentForward { .. } => ("ssh_forward", !fixed && forwards.agent_available()),
        ChannelMsg::RequestX11 { .. } => ("ssh_forward", !fixed && forwards.x11_available()),
        ChannelMsg::RequestSubsystem { name, .. } => (
            "ssh_subsystem",
            !fixed && name == "sftp" && forwards.sftp_available(),
        ),
        ChannelMsg::Data { .. } | ChannelMsg::ExtendedData { .. } => ("ssh_stdin", false),
        ChannelMsg::Signal { .. } => ("ssh_signal", false),
        _ => return None,
    };
    Some((operation, (!allowed).then_some("CHANNEL_DENIED")))
}

pub(super) enum Review {
    Skip,
    Reject,
    Allow(Authorization),
}
// A stalled channel or a missing callback must not indefinitely delay revocation.
pub(super) async fn bounded<F: std::future::Future>(
    approval: &Option<Authorization>,
    action: F,
) -> Result<F::Output, &'static str> {
    if approval.is_none() {
        return Ok(action.await);
    }
    tokio::time::timeout(std::time::Duration::from_secs(1), action)
        .await
        .map_err(|_| "ssh_forward_request_timeout")
}

pub(super) async fn open_forward<T>(
    rules: Option<&Rules>,
    detail: Forward,
    action: impl std::future::Future<Output = Result<T, russh::Error>>,
) -> Result<T, russh::Error> {
    let Some(rules) = rules else {
        return action.await;
    };
    let approval = rules.forward(true, detail).await?;
    if approval.is_none() {
        return Err(russh::Error::Disconnect);
    }
    // russh combines sending an open and awaiting the acknowledgement. Bound
    // the whole handshake and release before auditing or relaying stream data.
    let result = bounded(&approval, action)
        .await
        .map_err(|_| russh::Error::Disconnect)?;
    if let Some(approval) = approval {
        let ticket = approval.release();
        let outcome = match &result {
            Ok(_) => "success",
            Err(russh::Error::RequestDenied | russh::Error::ChannelOpenFailure(_)) => {
                "upstream_denied"
            }
            Err(_) => return result,
        };
        ticket
            .finish(outcome)
            .await
            .map_err(|_| russh::Error::Disconnect)?;
    }
    result
}

impl Rules {
    pub(super) async fn channel_guard(
        &self,
        channel: Channel<'_>,
        message: &ChannelMsg,
        op: &'static str,
    ) -> Result<Guard, &'static str> {
        let mut guard = self.guard.clone();
        if let Some(limit) = guard.activity_limit() {
            let payload = channel.request(message, op, limit);
            if let (
                ChannelMsg::Exec { command, .. },
                SessionActivityPayload::SshExec {
                    truncated: true, ..
                },
            ) = (message, &payload)
            {
                // Denials are finalized within begin(). Capture the full text
                // before acquiring the revocation permit, including late exec.
                activity::Content::Restricted(&guard)
                    .command(channel.connection, command)
                    .await?;
            }
            guard.set_activity(payload);
        }
        Ok(guard)
    }

    pub(super) async fn reject_late_request(
        &self,
        message: &ChannelMsg,
        channel: Channel<'_>,
    ) -> Result<(), &'static str> {
        let op = match message {
            ChannelMsg::RequestPty { .. } => "ssh_pty",
            ChannelMsg::RequestShell { .. } => "ssh_shell",
            ChannelMsg::RequestSubsystem { .. } => "ssh_subsystem",
            ChannelMsg::SetEnv { .. } => "ssh_env",
            ChannelMsg::AgentForward { .. } | ChannelMsg::RequestX11 { .. } => "ssh_forward",
            ChannelMsg::Exec { .. } => "ssh_exec",
            _ => return Ok(()),
        };
        let mut guard = self.channel_guard(channel, message, op).await?;
        drop(guard.begin(op, None, Some("CHANNEL_DENIED")).await?);
        Ok(())
    }

    pub(super) async fn review(
        &self,
        message: &mut ChannelMsg,
        forwards: &SessionForwards,
        channel: Channel<'_>,
    ) -> Result<Review, &'static str> {
        let Some((operation, deny)) = inspect(&self.policy, message, forwards, channel.pty) else {
            return Ok(Review::Skip);
        };
        let mut guard = self.channel_guard(channel, message, operation).await?;
        let deny = if deny.is_none()
            && self.policy.exec == "fixed"
            && let ChannelMsg::Exec { command, .. } = message
        {
            guard
                .review_groups(&["exec"], String::from_utf8_lossy(command).into_owned())
                .await?
        } else {
            deny
        };
        let permit = guard.begin(operation, None, deny).await?;
        Ok(if deny.is_some() {
            Review::Reject
        } else {
            Review::Allow(Authorization { guard, permit })
        })
    }
    pub(super) async fn reject_input(
        &self,
        operation: &'static str,
        channel: Channel<'_>,
    ) -> Result<(), &'static str> {
        let mut guard = self.guard.clone();
        if guard.activity_limit().is_some() {
            guard.set_activity(channel.event(operation, operation));
        }
        drop(guard.begin(operation, None, Some("INPUT_DENIED")).await?);
        Ok(())
    }

    // These transport-level refusals happen before an operation is admitted.
    // Do not acquire a revocation permit while holding the listener registry.
    pub(super) fn refused(&self, detail: Forward, outcome: &'static str) {
        self.unguarded.emit_sync(detail.payload(Some(outcome)));
    }

    pub(super) async fn forward(
        &self,
        allowed: bool,
        detail: Forward,
    ) -> Result<Option<Authorization>, russh::Error> {
        let mut guard = self.guard.clone();
        if guard.activity_limit().is_some() {
            guard.set_activity(detail.payload(None));
        }
        let permitted = allowed && !matches!(self.policy.exec.as_str(), "fixed" | "controlled");
        let permit = guard
            .begin(
                "ssh_forward",
                None,
                (!permitted).then_some("CHANNEL_DENIED"),
            )
            .await
            .map_err(|_| russh::Error::Disconnect)?;
        if permitted {
            Ok(Some(Authorization { guard, permit }))
        } else {
            Ok(None)
        }
    }
}
