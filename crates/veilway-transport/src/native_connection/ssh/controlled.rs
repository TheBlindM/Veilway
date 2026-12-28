//! Terminate the client's terminal locally. Never allocate a PTY on the target,
//! request a remote shell, or forward keyboard input to an upstream program.
use super::*;
use access::{Authorization, Rules, Ticket};
use veilway_domain::controlled_shell::ShellPolicy;

type Result<T> = std::result::Result<T, &'static str>;
const PROMPT: &[u8] = b"veilway> ";
const HELP:&[u8]=b"id [-u|-g|-un|-gn], whoami, groups, hostname, uptime, nproc, uname [-a|-s|-r|-m], date [-u], free [-h|-m], df [-h|-i|-Th], lsblk\r\nsystemctl status|is-active|restart UNIT, journalctl -u UNIT -n 1..500 (subject to policy), help, exit\r\n";
struct Terminal<'a> {
    rules: &'a Rules,
    policy: &'a ShellPolicy,
    channel: activity::Channel<'a>,
    output: &'a ChannelWriteHalf<server::Msg>,
    frontend: &'a server::Handle,
    id: russh::ChannelId,
    timeout: Duration,
    limit: u64,
    audit: ChannelAuditFinalizer,
    interactive: bool,
    buffered: VecDeque<ChannelMsg>,
    buffered_len: usize,
}

pub(super) async fn serve(
    application: &Application,
    frontend: &server::Handle,
    open: OpenSession,
    connection: Arc<SshConnection>,
    cleanup: Arc<CleanupSignal>,
    audit: ChannelAuditContext,
    rules: Rules,
) -> &'static str {
    let Some(policy) = rules.policy.controlled.as_ref() else {
        return "invalid_access_policy";
    };
    let OpenSession {
        channel,
        mut requests,
        reply,
    } = open;
    let id = channel.id();
    let (mut input, output) = channel.split();
    let mut terminal = Terminal {
        rules: &rules,
        policy,
        frontend,
        id,
        output: &output,
        interactive: false,
        buffered: VecDeque::new(),
        buffered_len: 0,
        channel: activity::Channel {
            connection: &connection,
            id: audit.channel_seq,
            pty: false,
            term: "xterm-256color",
            cols: 80,
            rows: 24,
        },
        timeout: Duration::from_secs(application.policy.max_duration_seconds.into()),
        limit: if application.config["stream_exec_output"] == true {
            u64::MAX
        } else {
            application.config["max_output_bytes"]
                .as_u64()
                .unwrap_or(65536)
        },
        audit: ChannelAuditFinalizer {
            cleanup,
            audit,
            program: Program::Shell,
            channel_started: Instant::now(),
            exec_command: None,
            subsystem_name: None,
            pty: false,
            term_label: "xterm-256color".into(),
            initial_cols: 80,
            initial_rows: 24,
            terminal_recorder: None,
            terminal_recording_id: None,
            exit_status: None,
            exit_signal: None,
            total_bytes_out: 0,
            finished: false,
        },
    };
    reply.accept().await;
    let result = terminal.run(&mut input, &mut requests).await;
    drop(requests);
    let _ = output.close().await;
    if let Err(reason) = terminal.audit.finish().await {
        return reason;
    }
    result.err().unwrap_or("closed")
}

impl Terminal<'_> {
    async fn write(&mut self, stderr: bool, data: &[u8]) -> Result<()> {
        if data.is_empty() {
            return Ok(());
        }
        if let Some(rec) = &mut self.audit.terminal_recorder {
            rec.record_output(stderr, data).await?;
        }
        if stderr && !self.interactive {
            self.output.extended_data(1, data).await
        } else {
            self.output.data(data).await
        }
        .map_err(|_| "client_closed")
    }
    async fn run(
        &mut self,
        input: &mut ChannelReadHalf,
        requests: &mut mpsc::Receiver<oneshot::Sender<bool>>,
    ) -> Result<()> {
        let status = loop {
            let msg = input.wait().await.ok_or("client_closed")?;
            match &msg {
                ChannelMsg::RequestPty {
                    col_width,
                    row_height,
                    ..
                } if !self.channel.pty => {
                    let mut guard = self
                        .rules
                        .channel_guard(self.channel, &msg, "ssh_pty")
                        .await?;
                    let permit = guard.begin("ssh_pty", None, None).await?;
                    let ticket = Authorization { guard, permit }.release();
                    self.channel.pty = true;
                    self.channel.cols = if *col_width == 0 {
                        80
                    } else {
                        (*col_width).min(500)
                    };
                    self.channel.rows = if *row_height == 0 {
                        24
                    } else {
                        (*row_height).min(200)
                    };
                    ticket.finish("success").await?;
                    reply(requests, true).await?;
                }
                ChannelMsg::RequestShell { .. } => {
                    let mut guard = self
                        .rules
                        .channel_guard(self.channel, &msg, "ssh_shell")
                        .await?;
                    let permit = guard.begin("ssh_shell", None, None).await?;
                    let mut ticket = Authorization { guard, permit }.release();
                    self.interactive = true;
                    let a = &mut self.audit;
                    a.initial_cols = self.channel.cols;
                    a.initial_rows = self.channel.rows;
                    a.pty = self.channel.pty;
                    a.terminal_recorder = a.audit.store.as_ref().and_then(|s| {
                        TerminalStreamRecorder::start(
                            s.clone(),
                            a.audit.workspace_id,
                            a.audit.session_id,
                            format!("controlled#{}", a.audit.channel_seq),
                            a.initial_cols,
                            a.initial_rows,
                            a.term_label.clone(),
                            &a.audit.policy,
                        )
                    });
                    a.terminal_recording_id =
                        a.terminal_recorder.as_ref().map(|r| r.recording_id());
                    ticket.progress(a.terminal_recording_id, None, None);
                    reply(requests, true).await?;
                    let result = self.shell(input, requests).await;
                    ticket.progress(
                        self.audit.terminal_recording_id,
                        result.is_ok().then_some(0),
                        None,
                    );
                    ticket
                        .finish(if result.is_ok() {
                            "success"
                        } else {
                            "interrupted"
                        })
                        .await?;
                    result?;
                    break 0;
                }
                ChannelMsg::Exec { command, .. } => {
                    // Plain exec gets its SSH result asynchronously. A PTY exec
                    // cannot block russh's packet loop during a human decision.
                    if self.channel.pty {
                        self.rules.reject_late_request(&msg, self.channel).await?;
                        reply(requests, false).await?;
                        return Err("ssh_policy_denied");
                    }
                    let Some(status) = self.execute(command, input).await? else {
                        let _ = self.frontend.channel_failure(self.id).await;
                        return Err("ssh_policy_denied");
                    };
                    break status;
                }
                ChannelMsg::Close | ChannelMsg::Eof => return Err("client_closed"),
                ChannelMsg::WindowAdjusted { .. } | ChannelMsg::WindowChange { .. } => continue,
                _ => self.refuse(&msg, requests).await?,
            }
        };
        self.frontend
            .exit_status_request(self.id, status)
            .await
            .map_err(|_| "client_closed")?;
        self.output.eof().await.map_err(|_| "client_closed")
    }

    async fn refuse(
        &self,
        msg: &ChannelMsg,
        requests: &mut mpsc::Receiver<oneshot::Sender<bool>>,
    ) -> Result<()> {
        match msg {
            ChannelMsg::Data { .. }
            | ChannelMsg::ExtendedData { .. }
            | ChannelMsg::Signal { .. } => {
                self.rules
                    .reject_input(
                        if matches!(msg, ChannelMsg::Signal { .. }) {
                            "ssh_signal"
                        } else {
                            "ssh_stdin"
                        },
                        self.channel,
                    )
                    .await?;
            }
            ChannelMsg::RequestPty { .. }
            | ChannelMsg::RequestShell { .. }
            | ChannelMsg::RequestSubsystem { .. }
            | ChannelMsg::SetEnv { .. }
            | ChannelMsg::AgentForward { .. }
            | ChannelMsg::RequestX11 { .. }
            | ChannelMsg::Exec { .. } => {
                self.rules.reject_late_request(msg, self.channel).await?;
                if matches!(msg, ChannelMsg::Exec { .. }) && !self.channel.pty {
                    let _ = self.frontend.channel_failure(self.id).await;
                } else {
                    reply(requests, false).await?;
                }
                if !matches!(
                    msg,
                    ChannelMsg::SetEnv { .. }
                        | ChannelMsg::AgentForward { .. }
                        | ChannelMsg::RequestX11 { .. }
                ) {
                    return Err("ssh_policy_denied");
                }
            }
            _ => {}
        }
        Ok(())
    }

    async fn resize(&mut self, cols: u32, rows: u32) -> Result<()> {
        if cols == 0 || rows == 0 {
            return Ok(());
        }
        if let Some(rec) = &mut self.audit.terminal_recorder {
            rec.record_resize(cols.min(500), rows.min(200)).await?;
        }
        Ok(())
    }

    async fn shell(
        &mut self,
        input: &mut ChannelReadHalf,
        requests: &mut mpsc::Receiver<oneshot::Sender<bool>>,
    ) -> Result<()> {
        self.write(
            false,
            b"Veilway controlled shell. Type help for commands.\r\n",
        )
        .await?;
        self.write(false, PROMPT).await?;
        let mut line = Vec::new();
        let mut invalid = false;
        let mut cr = false;
        loop {
            let msg = match self.buffered.pop_front() {
                Some(msg) => {
                    if let ChannelMsg::Data { data } = &msg {
                        self.buffered_len -= data.len();
                    }
                    msg
                }
                None => match input.wait().await {
                    Some(msg) => msg,
                    None => break,
                },
            };
            match msg {
                ChannelMsg::WindowChange {
                    col_width,
                    row_height,
                    ..
                } => self.resize(col_width, row_height).await?,
                ChannelMsg::Eof | ChannelMsg::Close => break,
                ChannelMsg::Data { data } => {
                    for &b in data.iter() {
                        let skip = cr && b == b'\n';
                        cr = b == b'\r';
                        if skip {
                            continue;
                        }
                        match b {
                            b'\r' | b'\n' => {
                                // Store the filtered submitted line, never individual keystrokes.
                                if let Some(rec) = &mut self.audit.terminal_recorder {
                                    let (s, _) =
                                        activity::summary(self.channel.connection, &line, 512);
                                    rec.record_output(false, s.as_bytes()).await?;
                                }
                                self.write(false, b"\r\n").await?;
                                if invalid {
                                    line.push(b'?');
                                }
                                match line.as_slice() {
                                    b"exit" | b"logout" => return Ok(()),
                                    b"help" => self.write(false, HELP).await?,
                                    b"" => {}
                                    _ => {
                                        self.execute(&line, input).await?;
                                    }
                                }
                            }
                            3 | 21 => self.write(false, b"^C\r\n").await?,
                            4 if line.is_empty() && !invalid => return Ok(()),
                            8 | 127 if !invalid => {
                                if line.pop().is_some() {
                                    self.output
                                        .data(&b"\x08 \x08"[..])
                                        .await
                                        .map_err(|_| "client_closed")?;
                                }
                                continue;
                            }
                            32..=126 if line.len() < 512 && !invalid => {
                                line.push(b);
                                self.output
                                    .data(&[b][..])
                                    .await
                                    .map_err(|_| "client_closed")?;
                                continue;
                            }
                            _ => {
                                invalid = true;
                                continue;
                            }
                        }
                        invalid = false;
                        line.clear();
                        self.write(false, PROMPT).await?;
                    }
                }
                _ => self.refuse(&msg, requests).await?,
            }
        }
        Ok(())
    }

    async fn execute(
        &mut self,
        command: &[u8],
        input: &mut ChannelReadHalf,
    ) -> Result<Option<u32>> {
        let msg = ChannelMsg::Exec {
            want_reply: true,
            command: command.to_vec(),
        };
        let mut guard = self
            .rules
            .channel_guard(self.channel, &msg, "ssh_exec")
            .await?;
        let Some(mut action) = self.policy.parse(command) else {
            guard.reviews.rejected();
            guard.review_evidence(serde_json::json!({"decision":"policy_denied"}));
            drop(
                guard
                    .begin("ssh_exec", Some("policy_denied"), Some("COMMAND_DENIED"))
                    .await?,
            );
            if self.interactive {
                self.write(
                    false,
                    b"Denied by policy. Type help for supported commands.\r\n",
                )
                .await?;
            }
            return Ok(None);
        };
        guard.recheck().await?;
        if guard.rules.denies(action.group) {
            guard.reviews.rejected();
            guard.review_evidence(
                serde_json::json!({"group":action.group,"decision":"template_denied"}),
            );
            drop(
                guard
                    .begin("ssh_exec", Some("template_denied"), Some("TEMPLATE_DENIED"))
                    .await?,
            );
            if self.interactive {
                self.write(false, b"Denied by permission template.\r\n")
                    .await?
            }
            return Ok(None);
        }
        action.approval |= guard.rules.reviews(action.group);
        let ai = self.policy.ai || guard.rules.ai;
        if self.interactive && (action.approval || ai) {
            self.write(
                false,
                b"Review pending. Check Logs in the Veilway console.\r\n",
            )
            .await?;
        }
        let verdict = {
            let review = guard.reviews.review(&guard.scope, &action, ai);
            tokio::pin!(review);
            loop {
                tokio::select! {
                    biased;
                    message=input.wait(), if action.approval||ai=>match message{
                        Some(ChannelMsg::WindowChange{col_width,row_height,..})=>self.resize(col_width,row_height).await?,
                        Some(ChannelMsg::WindowAdjusted{..})=>{},
                        Some(ChannelMsg::Eof) if !self.interactive=>{},
                        Some(ChannelMsg::Data{data}) if self.interactive && self.buffered_len+data.len()<=8192 && self.buffered.len()<128 && !data.contains(&3)=>{
                            self.buffered_len+=data.len();
                            self.buffered.push_back(ChannelMsg::Data{data});
                        }
                        _=>break crate::operation_reviews::Verdict{allowed:false,reason:"review_cancelled",evidence:serde_json::json!({"decision":"review_cancelled"})}
                    },
                    v=&mut review=>break v,
                }
            }
        };
        let reason = verdict.reason;
        guard.review_evidence(verdict.evidence);
        if !verdict.allowed {
            drop(
                guard
                    .begin("ssh_exec", Some(reason), Some("COMMAND_DENIED"))
                    .await?,
            );
            if reason == "review_cancelled" {
                return Err("client_closed");
            }
            if self.interactive {
                let notice = match reason {
                    "review_rejected" => "Denied by reviewer.",
                    "review_timeout" => "Denied. Approval expired.",
                    "review_busy" => "Denied. Approval queue is full.",
                    "ai_denied" => "Denied by AI review.",
                    _ => "Denied.",
                };
                self.write(false, format!("{notice}\r\n").as_bytes())
                    .await?;
            }
            return Ok(None);
        }
        if self.interactive && reason != "policy_allow" {
            let notice = match reason {
                "approved_once" => "Approved once.",
                "approved_10m" => "Approved for 10 minutes on this connection.",
                "approval_reused" => "Using temporary approval.",
                _ => "Approved.",
            };
            self.write(false, format!("{notice}\r\n").as_bytes())
                .await?;
        }
        let mut upstream = tokio::time::timeout(
            CHANNEL_REPLY_TIMEOUT,
            self.channel.connection.open_session(),
        )
        .await
        .map_err(|_| "ssh_channel_open_failed")?
        .map_err(|_| "ssh_channel_open_failed")?;
        let permit = guard.begin("ssh_exec", Some(reason), None).await?;
        let auth = Authorization { guard, permit };
        let sent = tokio::time::timeout(
            Duration::from_secs(1),
            upstream.exec(true, action.command.into_bytes()),
        )
        .await;
        let mut ticket = auth.release();
        if !matches!(sent, Ok(Ok(()))) {
            ticket.finish("interrupted").await?;
            return Err("ssh_exec_failed");
        }
        let result = tokio::time::timeout(self.timeout, self.receive(&mut upstream, &mut ticket))
            .await
            .unwrap_or(Err("ssh_exec_timeout"));
        let _ = upstream.close().await;
        ticket
            .finish(match result {
                Ok(0) => "success",
                Ok(_) => "upstream_error",
                Err("ssh_exec_rejected") => "upstream_denied",
                Err(_) => "interrupted",
            })
            .await?;
        let status = result?;
        if self.interactive {
            self.write(false, format!("\r\n[exit {status}]\r\n").as_bytes())
                .await?;
        }
        Ok(Some(status))
    }
    async fn receive(
        &mut self,
        upstream: &mut Channel<client::Msg>,
        ticket: &mut Ticket,
    ) -> Result<u32> {
        let mut filters = [
            self.channel.connection.output_filter(),
            self.channel.connection.output_filter(),
        ];
        let mut status = None;
        let mut totals = [0u64; 2];
        let mut started = false;
        upstream
            .eof()
            .await
            .map_err(|_| "upstream_transport_error")?;
        while let Some(msg) = upstream.wait().await {
            let (stderr, data) = match msg {
                ChannelMsg::Success if !started => {
                    started = true;
                    if !self.interactive {
                        self.frontend
                            .channel_success(self.id)
                            .await
                            .map_err(|_| "client_closed")?;
                    }
                    continue;
                }
                ChannelMsg::Failure => {
                    if !self.interactive {
                        let _ = self.frontend.channel_failure(self.id).await;
                    }
                    return Err("ssh_exec_rejected");
                }
                ChannelMsg::Data { data } => (false, data),
                ChannelMsg::ExtendedData { ext: 1, data } => (true, data),
                ChannelMsg::ExitStatus { exit_status } => {
                    status = Some(exit_status);
                    ticket.progress(None, status, None);
                    continue;
                }
                ChannelMsg::ExitSignal { signal_name, .. } => {
                    ticket.progress(None, None, Some(&format!("{signal_name:?}")));
                    break;
                }
                ChannelMsg::Close => break,
                _ => continue,
            };
            let i = usize::from(stderr);
            totals[i] += data.len() as u64;
            if totals[i] > self.limit {
                return Err("output_limit");
            }
            self.deliver(ticket, stderr, &filters[i].filter(&data))
                .await?;
        }
        for (i, filter) in filters.into_iter().enumerate() {
            self.deliver(ticket, i == 1, &filter.finish()).await?;
        }
        status.ok_or("ssh_exit_unknown")
    }

    async fn deliver(&mut self, ticket: &mut Ticket, stderr: bool, data: &[u8]) -> Result<()> {
        if ticket.guard.activity_limit().is_some() {
            activity::Content::Restricted(&ticket.guard)
                .output(stderr, data)
                .await?;
        }
        self.write(stderr, data).await?;
        ticket.sent(data.len());
        Ok(())
    }
}
async fn reply(requests: &mut mpsc::Receiver<oneshot::Sender<bool>>, ok: bool) -> Result<()> {
    requests
        .recv()
        .await
        .ok_or("client_closed")?
        .send(ok)
        .map_err(|_| "client_closed")
}
