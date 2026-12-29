//! Guarded SSH fixed-command & controlled interactive shell proxy (`ADR-0034`).
//!
//! Terminates downstream SSH channels locally inside `veilway-approval`:
//! - Rejects port forwarding, Unix socket forwarding, agent/X11 forwarding, and SFTP.
//! - In `fixed` mode, allows only exact configured `exec` commands.
//! - In `controlled` mode, terminates interactive shell (`veilway> ` prompt) and `exec`
//!   locally, enforcing `ControlledShellPolicy`, versioned templates, AI risk review,
//!   and 60s online human approval (including 10-minute session grant reuse) before
//!   executing approved commands on the upstream `SshConnection`.

use std::{collections::HashMap, sync::Arc, time::Duration};

use futures_util::{StreamExt, stream::FuturesUnordered};
use russh::{Channel, ChannelMsg, ChannelReadHalf, ChannelWriteHalf, keys::PublicKey, server};
use tokio::{
    io::DuplexStream,
    sync::{mpsc, oneshot},
    time::{Instant, timeout, timeout_at},
};
use veilway_connect::SshConnection;

use crate::{
    GuardedOperationRequest, GuardedSessionContext,
    policy::{ControlledShellPolicy, DeniedObject, SshGuardPolicy},
};

const MAX_SSH_CHANNELS: usize = 16;
const SHELL_PROMPT: &[u8] = b"veilway> ";
const SHELL_HELP: &[u8] = b"Controlled shell commands:\r\n  id [-u|-g|-un|-gn], whoami, groups, hostname, uptime, nproc, uname [-a|-s|-r|-m], date [-u], free [-h|-m], df [-h|-i|-Th], lsblk\r\n  systemctl status|is-active|restart <unit.service>, journalctl -u <unit.service> -n 1..500\r\n  help, exit\r\n";

struct OpenGuardedChannel {
    channel: Channel<server::Msg>,
    requests: mpsc::Receiver<GuardedChannelReq>,
    reply: server::ChannelOpenHandle,
}

enum GuardedChannelReq {
    Pty {
        reply: oneshot::Sender<bool>,
    },
    Shell {
        reply: oneshot::Sender<bool>,
    },
    Exec {
        command: Vec<u8>,
        reply: oneshot::Sender<bool>,
    },
    Deny {
        reply: oneshot::Sender<bool>,
    },
}

struct GuardedSshServer {
    identity: PublicKey,
    authenticated: Option<oneshot::Sender<()>>,
    open_tx: mpsc::Sender<OpenGuardedChannel>,
    channels: HashMap<russh::ChannelId, mpsc::Sender<GuardedChannelReq>>,
}

impl GuardedSshServer {
    async fn ask_channel(
        &self,
        channel: russh::ChannelId,
        make: impl FnOnce(oneshot::Sender<bool>) -> GuardedChannelReq,
        session: &mut server::Session,
    ) -> Result<(), russh::Error> {
        let accepted = if let Some(tx) = self.channels.get(&channel) {
            let (reply, rx) = oneshot::channel();
            tx.send(make(reply)).await.is_ok() && rx.await == Ok(true)
        } else {
            false
        };
        if accepted {
            session.channel_success(channel)?;
        } else {
            session.channel_failure(channel)?;
        }
        Ok(())
    }
}

impl server::Handler for GuardedSshServer {
    type Error = russh::Error;

    async fn auth_publickey_offered(
        &mut self,
        user: &str,
        key: server::PublicKeyOffer<'_>,
    ) -> Result<server::Auth, Self::Error> {
        if user == "veilway" && self.identity.key_data() == key.public_key.key_data() {
            Ok(server::Auth::Accept)
        } else {
            Ok(server::Auth::reject())
        }
    }

    async fn auth_publickey(
        &mut self,
        user: &str,
        key: server::VerifiedPublicKey<'_>,
    ) -> Result<server::Auth, Self::Error> {
        if user == "veilway" && self.identity.key_data() == key.public_key.key_data() {
            Ok(server::Auth::Accept)
        } else {
            Ok(server::Auth::reject())
        }
    }

    async fn auth_succeeded(&mut self, _: &mut server::Session) -> Result<(), Self::Error> {
        if let Some(tx) = self.authenticated.take() {
            let _ = tx.send(());
        }
        Ok(())
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<server::Msg>,
        reply: server::ChannelOpenHandle,
        _: &mut server::Session,
    ) -> Result<(), Self::Error> {
        self.channels.retain(|_, tx| !tx.is_closed());
        if self.channels.len() >= MAX_SSH_CHANNELS {
            reply
                .reject(russh::ChannelOpenFailure::ResourceShortage)
                .await;
            return Ok(());
        }
        let id = channel.id();
        let (tx, rx) = mpsc::channel(4);
        if self
            .open_tx
            .try_send(OpenGuardedChannel {
                channel,
                requests: rx,
                reply,
            })
            .is_ok()
        {
            self.channels.insert(id, tx);
        }
        Ok(())
    }

    async fn channel_close(
        &mut self,
        channel: russh::ChannelId,
        _: &mut server::Session,
    ) -> Result<(), Self::Error> {
        self.channels.remove(&channel);
        Ok(())
    }

    async fn channel_open_direct_tcpip(
        &mut self,
        _: Channel<server::Msg>,
        _: &str,
        _: u32,
        _: &str,
        _: u32,
        reply: server::ChannelOpenHandle,
        _: &mut server::Session,
    ) -> Result<(), Self::Error> {
        reply
            .reject(russh::ChannelOpenFailure::AdministrativelyProhibited)
            .await;
        Ok(())
    }

    async fn channel_open_direct_streamlocal(
        &mut self,
        _: Channel<server::Msg>,
        _: &str,
        reply: server::ChannelOpenHandle,
        _: &mut server::Session,
    ) -> Result<(), Self::Error> {
        reply
            .reject(russh::ChannelOpenFailure::AdministrativelyProhibited)
            .await;
        Ok(())
    }

    async fn tcpip_forward(
        &mut self,
        _: &str,
        _: &mut u32,
        _: &mut server::Session,
    ) -> Result<bool, Self::Error> {
        Ok(false)
    }

    async fn streamlocal_forward(
        &mut self,
        _: &str,
        _: &mut server::Session,
    ) -> Result<bool, Self::Error> {
        Ok(false)
    }

    async fn agent_request(
        &mut self,
        _: russh::ChannelId,
        _: &mut server::Session,
    ) -> Result<bool, Self::Error> {
        Ok(false)
    }

    async fn x11_request(
        &mut self,
        channel: russh::ChannelId,
        _: bool,
        _: &str,
        _: &str,
        _: u32,
        session: &mut server::Session,
    ) -> Result<(), Self::Error> {
        self.ask_channel(channel, |reply| GuardedChannelReq::Deny { reply }, session)
            .await
    }

    async fn subsystem_request(
        &mut self,
        channel: russh::ChannelId,
        _: &str,
        session: &mut server::Session,
    ) -> Result<(), Self::Error> {
        self.ask_channel(channel, |reply| GuardedChannelReq::Deny { reply }, session)
            .await
    }

    async fn env_request(
        &mut self,
        channel: russh::ChannelId,
        _: &str,
        _: &str,
        session: &mut server::Session,
    ) -> Result<(), Self::Error> {
        self.ask_channel(channel, |reply| GuardedChannelReq::Deny { reply }, session)
            .await
    }

    async fn pty_request(
        &mut self,
        channel: russh::ChannelId,
        _: &str,
        _: u32,
        _: u32,
        _: u32,
        _: u32,
        _: &[(russh::Pty, u32)],
        session: &mut server::Session,
    ) -> Result<(), Self::Error> {
        self.ask_channel(channel, |reply| GuardedChannelReq::Pty { reply }, session)
            .await
    }

    async fn shell_request(
        &mut self,
        channel: russh::ChannelId,
        session: &mut server::Session,
    ) -> Result<(), Self::Error> {
        self.ask_channel(channel, |reply| GuardedChannelReq::Shell { reply }, session)
            .await
    }

    async fn exec_request(
        &mut self,
        channel: russh::ChannelId,
        data: &[u8],
        session: &mut server::Session,
    ) -> Result<(), Self::Error> {
        let command = data.to_vec();
        self.ask_channel(
            channel,
            |reply| GuardedChannelReq::Exec { command, reply },
            session,
        )
        .await
    }
}

async fn write_channel_out(
    out: &ChannelWriteHalf<server::Msg>,
    interactive_pty: bool,
    stderr: bool,
    bytes: &[u8],
) -> Result<(), &'static str> {
    if bytes.is_empty() {
        return Ok(());
    }
    if stderr && !interactive_pty {
        out.extended_data(1, bytes)
            .await
            .map_err(|_| "client_closed")
    } else {
        out.data(bytes).await.map_err(|_| "client_closed")
    }
}

async fn execute_upstream_command(
    connection: &Arc<SshConnection>,
    command: &str,
    out: &ChannelWriteHalf<server::Msg>,
    interactive_pty: bool,
    max_output_bytes: u64,
    exec_timeout: Duration,
) -> Result<(u32, u64), &'static str> {
    let mut active = connection
        .open_command()
        .await
        .map_err(|_| "upstream_channel_failed")?;
    let mut total_bytes = 0u64;
    let mut exit_code = 0u32;

    let res = timeout(exec_timeout, async {
        let mut filter_out = connection.output_filter();
        let mut filter_err = connection.output_filter();
        let (ch, exited) = active.channel();
        ch.exec(true, command)
            .await
            .map_err(|_| "upstream_exec_failed")?;
        let mut accepted = false;
        while let Some(msg) = ch.wait().await {
            match msg {
                ChannelMsg::Success => accepted = true,
                ChannelMsg::Failure if !accepted => return Err("upstream_exec_rejected"),
                ChannelMsg::Data { data } => {
                    let filtered = filter_out.filter(&data);
                    total_bytes = total_bytes.saturating_add(filtered.len() as u64);
                    if total_bytes > max_output_bytes {
                        return Err("output_limit");
                    }
                    let formatted = if interactive_pty {
                        normalize_crlf(&filtered)
                    } else {
                        filtered
                    };
                    write_channel_out(out, interactive_pty, false, &formatted).await?;
                }
                ChannelMsg::ExtendedData { ext: 1, data } => {
                    let filtered = filter_err.filter(&data);
                    total_bytes = total_bytes.saturating_add(filtered.len() as u64);
                    if total_bytes > max_output_bytes {
                        return Err("output_limit");
                    }
                    let formatted = if interactive_pty {
                        normalize_crlf(&filtered)
                    } else {
                        filtered
                    };
                    write_channel_out(out, interactive_pty, true, &formatted).await?;
                }
                ChannelMsg::ExitStatus { exit_status } => {
                    exit_code = exit_status;
                }
                ChannelMsg::Close => {
                    *exited = true;
                    break;
                }
                _ => {}
            }
        }
        let tail_out = filter_out.finish();
        if !tail_out.is_empty() {
            total_bytes = total_bytes.saturating_add(tail_out.len() as u64);
            let formatted = if interactive_pty {
                normalize_crlf(&tail_out)
            } else {
                tail_out
            };
            write_channel_out(out, interactive_pty, false, &formatted).await?;
        }
        let tail_err = filter_err.finish();
        if !tail_err.is_empty() {
            total_bytes = total_bytes.saturating_add(tail_err.len() as u64);
            let formatted = if interactive_pty {
                normalize_crlf(&tail_err)
            } else {
                tail_err
            };
            write_channel_out(out, interactive_pty, true, &formatted).await?;
        }
        Ok::<(), &'static str>(())
    })
    .await;

    match res {
        Ok(Ok(())) => Ok((exit_code, total_bytes)),
        Ok(Err(e)) => Err(e),
        Err(_) => Err("ssh_exec_timeout"),
    }
}

fn normalize_crlf(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len() + 8);
    let mut prev = 0u8;
    for &b in data {
        if b == b'\n' && prev != b'\r' {
            out.push(b'\r');
        }
        out.push(b);
        prev = b;
    }
    out
}

#[allow(clippy::too_many_arguments)]
async fn run_command_through_guard(
    session: &GuardedSessionContext,
    connection: &Arc<SshConnection>,
    out: &ChannelWriteHalf<server::Msg>,
    interactive_pty: bool,
    raw_line: &[u8],
    policy: &SshGuardPolicy,
    max_output_bytes: u64,
    exec_timeout: Duration,
) -> Result<u32, &'static str> {
    let started = Instant::now();
    let raw_str = String::from_utf8_lossy(&raw_line[..raw_line.len().min(256)]).into_owned();

    let parsed: Result<(&'static str, String, bool), (&'static str, Option<DeniedObject>)> =
        match policy.mode.as_str() {
            "fixed" => {
                let exact = std::str::from_utf8(raw_line)
                    .ok()
                    .filter(|s| !s.is_empty() && !s.contains('\0'))
                    .and_then(|s| policy.commands.iter().find(|c| *c == s));
                if let Some(cmd) = exact {
                    Ok(("exec", cmd.clone(), false))
                } else {
                    Err((
                        "COMMAND_DENIED",
                        Some(DeniedObject::SshCommand {
                            command: raw_str.clone(),
                        }),
                    ))
                }
            }
            "controlled" => {
                let Some(ctrl) = &policy.controlled else {
                    return Err("experimental_guard_error");
                };
                if let Some(action) = ctrl.parse(raw_line) {
                    Ok((action.group, action.command, action.approval))
                } else {
                    Err((
                        "COMMAND_DENIED",
                        Some(DeniedObject::SshCommand {
                            command: raw_str.clone(),
                        }),
                    ))
                }
            }
            _ => return Err("experimental_guard_error"),
        };

    let (group, canonical_cmd, policy_requires_approval, static_denial, denied_object) =
        match parsed {
            Ok((g, cmd, req_app)) => (g, Some(cmd), req_app, None, None),
            Err((code, obj)) => (
                if policy.mode == "fixed" {
                    "exec"
                } else {
                    "system"
                },
                None,
                false,
                Some(code),
                obj,
            ),
        };

    let summary = canonical_cmd
        .clone()
        .unwrap_or_else(|| "denied_ssh_command".into());
    let eval = session
        .evaluate_and_record_with_extra_approval(
            GuardedOperationRequest {
                protocol: "ssh",
                operation: "ssh_exec",
                groups: &[group],
                statement_kind: Some(group),
                summary_label: summary.clone(),
                raw_operation: Some(&summary),
                static_denial,
                denied_object,
                reusable_ssh_command: policy.mode != "fixed",
            },
            policy_requires_approval,
            policy.controlled.as_ref().is_some_and(|ctrl| ctrl.ai),
        )
        .await?;

    if let Some(reason) = eval.denial {
        let _ = session
            .complete_operation(
                eval.operation_id,
                "not_sent",
                0,
                0,
                started.elapsed(),
                false,
            )
            .await;
        let line_end = if interactive_pty { "\r\n" } else { "\n" };
        let msg = format!("VW_{reason} ({}){line_end}", eval.operation_id);
        let _ = write_channel_out(out, interactive_pty, true, msg.as_bytes()).await;
        return Ok(126);
    }

    let Some(cmd_to_run) = canonical_cmd else {
        return Ok(126);
    };
    let _buf_permit =
        session.acquire_buffer_budget(max_output_bytes.min(16 * 1024 * 1024) as usize)?;

    match execute_upstream_command(
        connection,
        &cmd_to_run,
        out,
        interactive_pty,
        max_output_bytes,
        exec_timeout,
    )
    .await
    {
        Ok((exit_code, bytes)) => {
            session
                .complete_operation(
                    eval.operation_id,
                    if exit_code == 0 { "ok" } else { "nonzero_exit" },
                    0,
                    bytes,
                    started.elapsed(),
                    false,
                )
                .await?;
            Ok(exit_code)
        }
        Err(err) => {
            let _ = session
                .complete_operation(eval.operation_id, err, 0, 0, started.elapsed(), true)
                .await;
            let line_end = if interactive_pty { "\r\n" } else { "\n" };
            let msg = format!("VW_UPSTREAM_ERROR ({}){line_end}", eval.operation_id);
            let _ = write_channel_out(out, interactive_pty, true, msg.as_bytes()).await;
            Ok(1)
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_interactive_shell(
    session: &GuardedSessionContext,
    connection: &Arc<SshConnection>,
    mut input: ChannelReadHalf,
    out: &ChannelWriteHalf<server::Msg>,
    pty: bool,
    policy: &SshGuardPolicy,
    _ctrl: &ControlledShellPolicy,
    max_output_bytes: u64,
    exec_timeout: Duration,
) -> Result<u32, &'static str> {
    write_channel_out(out, pty, false, SHELL_PROMPT).await?;
    let mut line_buf: Vec<u8> = Vec::with_capacity(128);
    let mut last_exit = 0u32;

    while let Some(msg) = input.wait().await {
        if !session.runtime.is_enabled() {
            return Err("experimental_feature_disabled");
        }
        match msg {
            ChannelMsg::Data { data } => {
                for &b in data.as_ref() {
                    match b {
                        b'\r' | b'\n' => {
                            if pty {
                                write_channel_out(out, true, false, b"\r\n").await?;
                            }
                            let trimmed: Vec<u8> = line_buf.as_slice().trim_ascii().to_vec();
                            line_buf.clear();
                            if trimmed.is_empty() {
                                write_channel_out(out, pty, false, SHELL_PROMPT).await?;
                                continue;
                            }
                            if trimmed == b"exit" || trimmed == b"logout" {
                                return Ok(last_exit);
                            }
                            if trimmed == b"help" {
                                write_channel_out(out, pty, false, SHELL_HELP).await?;
                                write_channel_out(out, pty, false, SHELL_PROMPT).await?;
                                continue;
                            }
                            last_exit = run_command_through_guard(
                                session,
                                connection,
                                out,
                                pty,
                                &trimmed,
                                policy,
                                max_output_bytes,
                                exec_timeout,
                            )
                            .await?;
                            write_channel_out(out, pty, false, SHELL_PROMPT).await?;
                        }
                        0x03 => {
                            // Ctrl-C clears current input buffer
                            line_buf.clear();
                            write_channel_out(out, pty, false, b"^C\r\n").await?;
                            write_channel_out(out, pty, false, SHELL_PROMPT).await?;
                        }
                        0x04 if line_buf.is_empty() => {
                            // Ctrl-D on empty line exits
                            if pty {
                                write_channel_out(out, true, false, b"\r\n").await?;
                            }
                            return Ok(last_exit);
                        }
                        0x08 | 0x7f => {
                            let popped = line_buf.pop().is_some();
                            if popped && pty {
                                write_channel_out(out, true, false, b"\x08 \x08").await?;
                            }
                        }
                        b if (0x20..=0x7e).contains(&b) && line_buf.len() < 512 => {
                            line_buf.push(b);
                            if pty {
                                write_channel_out(out, true, false, &[b]).await?;
                            }
                        }
                        _ => {}
                    }
                }
            }
            ChannelMsg::Eof | ChannelMsg::Close => break,
            _ => {}
        }
    }
    Ok(last_exit)
}

async fn handle_ssh_channel(
    open: OpenGuardedChannel,
    connection: Arc<SshConnection>,
    policy: Arc<SshGuardPolicy>,
    session: GuardedSessionContext,
    max_output_bytes: u64,
    exec_timeout: Duration,
) -> &'static str {
    let OpenGuardedChannel {
        channel,
        mut requests,
        reply,
    } = open;
    reply.accept().await;
    let (input, output) = channel.split();
    let mut has_pty = false;

    while let Some(req) = requests.recv().await {
        if !session.runtime.is_enabled() {
            return "experimental_feature_disabled";
        }
        match req {
            GuardedChannelReq::Deny { reply } => {
                let _ = reply.send(false);
            }
            GuardedChannelReq::Pty { reply } => {
                let allow_pty = policy.mode == "controlled" && !has_pty;
                if allow_pty {
                    has_pty = true;
                }
                let _ = reply.send(allow_pty);
            }
            GuardedChannelReq::Shell { reply } => {
                if policy.mode != "controlled" {
                    let _ = reply.send(false);
                    continue;
                }
                let Some(ctrl) = &policy.controlled else {
                    let _ = reply.send(false);
                    return "experimental_guard_error";
                };
                let _ = reply.send(true);
                drop(requests);
                match run_interactive_shell(
                    &session,
                    &connection,
                    input,
                    &output,
                    has_pty,
                    &policy,
                    ctrl,
                    max_output_bytes,
                    exec_timeout,
                )
                .await
                {
                    Ok(code) => {
                        let _ = output.exit_status(code).await;
                        let _ = output.eof().await;
                        let _ = output.close().await;
                        return "closed";
                    }
                    Err(stop) => {
                        let _ = output.close().await;
                        return stop;
                    }
                }
            }
            GuardedChannelReq::Exec { command, reply } => {
                let _ = reply.send(true);
                drop(requests);
                drop(input);
                match run_command_through_guard(
                    &session,
                    &connection,
                    &output,
                    has_pty,
                    &command,
                    &policy,
                    max_output_bytes,
                    exec_timeout,
                )
                .await
                {
                    Ok(code) => {
                        let _ = output.exit_status(code).await;
                        let _ = output.eof().await;
                        let _ = output.close().await;
                        return "closed";
                    }
                    Err(stop) => {
                        let _ = output.close().await;
                        return stop;
                    }
                }
            }
        }
    }
    let _ = output.close().await;
    "closed"
}

#[allow(clippy::too_many_arguments)]
pub async fn serve<F, Fut>(
    client: DuplexStream,
    host_key_config: Arc<server::Config>,
    client_identity: PublicKey,
    connect_upstream_and_establish: F,
    policy: SshGuardPolicy,
    session: GuardedSessionContext,
    max_output_bytes: u64,
    exec_timeout: Duration,
    auth_deadline: Instant,
) -> &'static str
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = Result<Arc<SshConnection>, &'static str>>,
{
    let (auth_tx, auth_rx) = oneshot::channel();
    let (open_tx, mut open_rx) = mpsc::channel(MAX_SSH_CHANNELS);

    let handshake = timeout_at(
        auth_deadline,
        server::run_stream(
            host_key_config,
            client,
            GuardedSshServer {
                identity: client_identity,
                authenticated: Some(auth_tx),
                open_tx,
                channels: HashMap::new(),
            },
        ),
    )
    .await;

    let mut server_task = match handshake {
        Ok(Ok(s)) => s,
        Ok(Err(_)) => return "ssh_handshake_failed",
        Err(_) => return "authentication_timeout",
    };

    let establish = async {
        match timeout_at(auth_deadline, auth_rx).await {
            Ok(Ok(())) => {}
            Ok(Err(_)) => return Err("ssh_authentication_failed"),
            Err(_) => return Err("authentication_timeout"),
        }
        connect_upstream_and_establish().await
    };

    let connection = tokio::select! {
        biased;
        res = establish => match res {
            Ok(conn) => conn,
            Err(reason) => return reason,
        },
        _ = &mut server_task => return "client_closed",
    };

    let policy = Arc::new(policy);
    let mut channels = FuturesUnordered::new();
    let mut outcome = "client_closed";

    loop {
        tokio::select! {
            biased;
            Some(reason) = channels.next() => {
                match reason {
                    "experimental_feature_disabled" | "experimental_guard_error" | "access_revoked" | "session_expired" => return reason,
                    "closed" => outcome = "closed",
                    other => outcome = other,
                }
            }
            _ = &mut server_task => return outcome,
            _ = connection.wait_for_disconnect() => return "upstream_transport_error",
            Some(open) = open_rx.recv() => {
                channels.push(handle_ssh_channel(
                    open,
                    connection.clone(),
                    policy.clone(),
                    session.clone(),
                    max_output_bytes,
                    exec_timeout,
                ));
            }
        }
    }
}
