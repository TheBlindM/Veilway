//! Human-only terminal. A CSRF-protected POST reserves a short-lived slot.
//! Upgrading consumes that slot once, in the same local browser session.
use super::*;
use crate::{applications, connection_budget::IdleActivity, shutdown::draining_error};
use axum::{
    extract::{
        WebSocketUpgrade,
        ws::{Message, WebSocket},
    },
    http::HeaderMap,
    response::Response,
};
use checks::Snapshot;
use russh::{Channel, ChannelMsg, client};
use veilway_connect::SshConnection;

#[derive(Deserialize)]
#[serde(untagged, deny_unknown_fields)]
enum Destination {
    Asset { asset: Uuid },
    Menu {},
}

pub(super) async fn prepare(
    State(state): State<AppState>,
    browser: Browser,
    Extension(registry): Extension<Registry>,
    Path((slug, id)): Path<(String, ConnectorId)>,
    body: axum::body::Bytes,
) -> Result<Json<Value>, ApiError> {
    let mut snapshot = Snapshot::load(&state, browser.user, &slug, id, true)
        .await
        .map_err(|e| browser.error(e))?;
    if !body.is_empty() {
        let destination: Destination = serde_json::from_slice(&body)
            .map_err(|_| browser.error(DomainError::validation("Invalid terminal destination")))?;
        if let Destination::Asset { asset } = destination {
            if !SshProfile::parse(&snapshot.app.config)
                .map_err(|e| browser.error(e))?
                .is_inventory()
            {
                return Err(browser.error(missing()));
            }
            snapshot.asset = Some(
                state
                    .store
                    .jump_asset(&snapshot.app, browser.user, asset)
                    .await
                    .map_err(|e| browser.error(e))?,
            );
        }
    }
    let maximum = ConnectionLimits::for_application(&snapshot.app).maximum;
    let connection = Uuid::new_v4();
    let mut entry = Entry::new(
        connection,
        browser.user,
        &*snapshot.login_app().map_err(|e| browser.error(e))?,
        Purpose::Menu,
        Some(browser.session.clone()),
    );
    if let Some(asset) = &snapshot.asset {
        entry.summary["asset_name"] = json!(clean(&asset.name));
    }
    {
        let mut p = entry.lock();
        p.ticket = Some(snapshot);
        p.expires = Some(Instant::now() + Duration::from_secs(30));
    }
    registry
        .register(entry, maximum)
        .map_err(|e| browser.error(e))?;
    Ok(Json(json!({"connection_id":connection})))
}

pub(super) async fn open(
    State(state): State<AppState>,
    browser: Browser,
    Extension(registry): Extension<Registry>,
    Extension(shutdown): Extension<GatewayShutdown>,
    Path(id): Path<Uuid>,
    headers: HeaderMap,
    upgrade: WebSocketUpgrade,
) -> Result<Response, ApiError> {
    let AdminAuth::Local(auth) = &state.admin_auth else {
        return Err(browser.error(missing()));
    };
    auth.check_origin(&headers).map_err(|e| browser.error(e))?;
    let tracked = shutdown
        .track_tunnel()
        .ok_or_else(|| browser.error(draining_error()))?;
    let entry = registry.find(id, &browser)?;
    let snapshot = {
        let mut p = entry.lock();
        p.check(&browser).map_err(|e| browser.error(e))?;
        let snapshot = p.ticket.take().ok_or_else(|| browser.error(stale()))?;
        p.expires = None;
        snapshot
    };
    let login = Login(entry);
    Ok(upgrade
        .write_buffer_size(0)
        .max_write_buffer_size(256 * 1024)
        .max_frame_size(64 * 1024)
        .max_message_size(64 * 1024)
        .on_upgrade(move |socket| async move {
            let _tracked = tracked;
            run(socket, login, state, browser, snapshot, shutdown).await
        }))
}

async fn run(
    mut socket: WebSocket,
    login: Login,
    state: AppState,
    browser: Browser,
    snapshot: Snapshot,
    shutdown: GatewayShutdown,
) {
    let id = login.0.id;
    let limits = ConnectionLimits::for_application(&snapshot.app);
    let started = Instant::now();
    let activity = IdleActivity::new(started);
    let route = snapshot.asset.as_ref().map_or_else(
        || "/ssh-menu".to_owned(),
        |row| format!("/ssh-menu/{}", row.id),
    );
    let mut event = applications::management_event(
        &browser.context,
        snapshot.app.workspace_id,
        "ssh.menu.started",
        snapshot.app.id,
        &route,
    );
    event.request_id = id.to_string();
    let run = async {
        if !snapshot.valid(&state).await || !login.0.session_valid(&state).await {
            return Err(());
        }
        state
            .store
            .append_admin_auth_event(&event)
            .await
            .map_err(|_| ())?;
        terminal(
            &mut socket,
            &login,
            &state,
            &snapshot,
            &activity,
            event.clone(),
        )
        .await
    };
    let result = tokio::select! {
        biased;
        _ = shutdown.requested() => Err(()),
        _ = snapshot.invalidated(&state) => Err(()),
        _ = session_ended(&login, &state) => Err(()),
        _ = sleep(limits.lifetime.unwrap_or_default()), if limits.lifetime.is_some() => Err(()),
        _ = activity.expired(limits.idle.unwrap_or_default()), if limits.idle.is_some() => Err(()),
        result = run => result,
    };
    {
        let mut p = login.0.lock();
        p.finish(Status::Failed, None);
        p.expires = Some(Instant::now() + Duration::from_secs(60));
    }
    event.action = "ssh.menu.closed".into();
    event.id = Uuid::now_v7().to_string();
    event.occurred_at = time::OffsetDateTime::now_utc().unix_timestamp();
    if result.is_err() {
        event.outcome = "failure".into();
    }
    if state.store.append_admin_auth_event(&event).await.is_err() {
        tracing::error!(connection_id=%id, "SSH menu close audit unavailable");
    }
    let _ = timeout(Duration::from_secs(1), async {
        let _ = status(
            &mut socket,
            if result.is_ok() { "closed" } else { "failed" },
        )
        .await;
        let _ = socket.send(Message::Close(None)).await;
    })
    .await;
}

async fn session_ended(login: &Login, state: &AppState) {
    let mut cancelled = login.0.cancelled.subscribe();
    while !*cancelled.borrow() && login.0.session_valid(state).await {
        tokio::select! {
            _ = cancelled.changed() => return,
            _ = sleep(Duration::from_secs(1)) => {}
        }
    }
}

async fn status(socket: &mut WebSocket, value: &str) -> Result<(), ()> {
    write(socket.send(Message::Text(json!({"status":value}).to_string().into()))).await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Size {
    cols: u32,
    rows: u32,
}

fn resize(text: &str) -> Result<Size, ()> {
    let size: Size = serde_json::from_str(text).map_err(|_| ())?;
    if !(1..=1000).contains(&size.cols) || !(1..=500).contains(&size.rows) {
        return Err(());
    }
    Ok(size)
}

async fn start_shell(
    connection: &SshConnection,
    size: &Size,
) -> Result<(Channel<client::Msg>, Vec<u8>), ()> {
    // Some servers write a banner before acknowledging their shell request.
    // Keep it bounded and deliver only after both requests and the access check succeed.
    let mut banner = Vec::new();
    let mut frames = 0;
    let mut channel = connection.open_session().await.map_err(|_| ())?;
    channel
        .request_pty(true, "xterm-256color", size.cols, size.rows, 0, 0, &[])
        .await
        .map_err(|_| ())?;
    for request in 0..2 {
        if request == 1 {
            channel.request_shell(true).await.map_err(|_| ())?;
        }
        loop {
            match channel.wait().await {
                Some(ChannelMsg::Success) => break,
                Some(ChannelMsg::WindowAdjusted { .. }) => continue,
                Some(ChannelMsg::Data { data } | ChannelMsg::ExtendedData { data, .. })
                    if frames < 32 && banner.len() + data.len() <= 128 * 1024 =>
                {
                    frames += 1;
                    banner.extend_from_slice(&data);
                }
                _ => return Err(()),
            }
        }
    }
    Ok((channel, banner))
}

async fn terminal(
    socket: &mut WebSocket,
    login: &Login,
    state: &AppState,
    snapshot: &Snapshot,
    activity: &IdleActivity,
    mut event: veilway_persistence::AdminAuthEvent,
) -> Result<(), ()> {
    status(socket, "connecting").await?;
    let responder = Responder {
        login,
        state,
        authority: Authority::Browser(snapshot),
    };
    let mut size = Size {
        cols: 100,
        rows: 30,
    };
    let mut heartbeat = tokio::time::interval(Duration::from_secs(20));
    let mut last_seen = Instant::now();
    let login_app = snapshot.login_app().map_err(|_| ())?;
    let connecting = ssh::connect(state, &login_app, true, Some(&responder));
    tokio::pin!(connecting);
    let connection = loop {
        tokio::select! {
            biased;
            result = &mut connecting => break result.map_err(|_|())?,
            _ = heartbeat.tick() => ping(socket,last_seen).await?,
            msg = socket.recv() => {
                last_seen = Instant::now();
                match msg {
                    Some(Ok(Message::Text(text))) => size = resize(&text)?,
                    Some(Ok(Message::Pong(_) | Message::Ping(_))) => {},
                    // Never queue keystrokes across the authentication boundary.
                    _ => return Err(()),
                }
            }
        }
    };
    if !snapshot.valid(state).await || !login.commit(state).await {
        return Err(());
    }
    event.action = "ssh.menu.opened".into();
    event.id = Uuid::now_v7().to_string();
    event.occurred_at = time::OffsetDateTime::now_utc().unix_timestamp();
    state
        .store
        .append_admin_auth_event(&event)
        .await
        .map_err(|_| ())?;
    let (mut channel, banner) = timeout(
        ConnectionLimits::for_application(&snapshot.app).authentication,
        start_shell(&connection, &size),
    )
    .await
    .map_err(|_| ())??;
    if let Some(row) = &snapshot.asset {
        crate::jump_assets::record_use(state, &snapshot.app, login.0.user, row).await;
    }
    if !snapshot.valid(state).await || !login.0.session_valid(state).await {
        return Err(());
    }
    {
        let mut p = login.0.lock();
        p.status = Status::Succeeded;
        // Retain the active terminal's slot in the per-user and per-app quotas.
        p.expires = None;
    }
    status(socket, "ready").await?;
    let mut filter = connection.output_filter();
    output(socket, filter.filter(&banner)).await?;
    loop {
        tokio::select! {
            _ = heartbeat.tick() => ping(socket,last_seen).await?,
            msg = socket.recv() => {
                last_seen = Instant::now();
                match msg {
                    Some(Ok(Message::Binary(bytes))) => {
                        activity.touch();
                        write(channel.data(&bytes[..])).await?;
                    }
                    Some(Ok(Message::Text(text))) => {
                        let size = resize(&text)?;
                        write(channel.window_change(size.cols,size.rows,0,0)).await?;
                    }
                    Some(Ok(Message::Pong(_) | Message::Ping(_))) => {},
                    Some(Ok(Message::Close(_))) | None => break,
                    Some(Err(_)) => return Err(()),
                }
            }
            msg = channel.wait() => match msg {
                Some(ChannelMsg::Data {data} | ChannelMsg::ExtendedData {data,..}) => {
                    activity.touch();
                    output(socket,filter.filter(&data)).await?;
                }
                Some(ChannelMsg::Close | ChannelMsg::Eof | ChannelMsg::ExitStatus {..}) | None => {
                    output(socket,filter.finish()).await?;
                    break;
                }
                Some(ChannelMsg::Failure | ChannelMsg::ExitSignal { .. }) => return Err(()),
                _ => {},
            }
        }
    }
    Ok(())
}

async fn output(socket: &mut WebSocket, data: Vec<u8>) -> Result<(), ()> {
    if !data.is_empty() {
        write(socket.send(Message::Binary(data.into()))).await?;
    }
    Ok(())
}

async fn ping(socket: &mut WebSocket, last_seen: Instant) -> Result<(), ()> {
    if last_seen.elapsed() > Duration::from_secs(60) {
        return Err(());
    }
    write(socket.send(Message::Ping(Default::default()))).await
}

// A blocked SSH window or a stalled browser must not suppress heartbeats
// and disconnect handling indefinitely.
async fn write<E>(send: impl Future<Output = Result<(), E>>) -> Result<(), ()> {
    timeout(Duration::from_secs(10), send)
        .await
        .map_err(|_| ())?
        .map_err(|_| ())
}
