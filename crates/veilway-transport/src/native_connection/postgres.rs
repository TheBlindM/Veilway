use std::{io, sync::Arc};

use postgres_protocol::authentication::sasl::{ChannelBinding, SCRAM_SHA_256, ScramSha256};
use rustls::{
    ClientConfig, RootCertStore,
    pki_types::{CertificateDer, ServerName, pem::PemObject},
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use veilway_connect::{ConnectionDialer, ConnectionPlan, ConnectionStream};
use zeroize::Zeroizing;

use super::client_auth::ClientVerifier;
use super::upstream::{Identity, Target};

const SSL_REQUEST: u32 = 80_877_103;
const GSS_REQUEST: u32 = 80_877_104;
pub(super) const CANCEL_REQUEST: u32 = 80_877_102;
const PROTOCOL: u32 = 196_608;
const MAX_STARTUP: usize = 64 * 1024;

pub(super) enum Frontend {
    Startup(Option<Vec<u8>>),
    Cancel([u8; 8]),
}

pub(super) struct Connected {
    pub stream: Box<dyn ConnectionStream>,
    pub response: Vec<u8>,
    pub cancellation: Option<([u8; 8], usize)>,
    pub plan: ConnectionPlan,
}

fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid PostgreSQL handshake")
}

pub(super) async fn frontend(
    stream: &mut (impl AsyncRead + AsyncWrite + Unpin),
) -> io::Result<Frontend> {
    for _ in 0..3 {
        let length = stream.read_u32().await? as usize;
        if !(8..=MAX_STARTUP).contains(&length) {
            return Err(invalid());
        }
        let protocol = stream.read_u32().await?;
        let mut payload = Zeroizing::new(vec![0; length - 8]);
        stream.read_exact(&mut payload).await?;
        match protocol {
            SSL_REQUEST | GSS_REQUEST if length == 8 => {
                stream.write_all(b"N").await?;
                stream.flush().await?;
            }
            CANCEL_REQUEST if length == 16 => {
                return Ok(Frontend::Cancel(
                    payload.as_slice().try_into().map_err(|_| invalid())?,
                ));
            }
            PROTOCOL if payload.last() == Some(&0) => {
                let fields: Vec<_> = payload[..payload.len() - 1]
                    .split(|byte| *byte == 0)
                    .collect();
                if fields.last() != Some(&&[][..]) || fields.len() % 2 == 0 {
                    return Err(invalid());
                }
                let application_name = fields[..fields.len() - 1]
                    .chunks_exact(2)
                    .find(|pair| pair[0] == b"application_name")
                    .map(|pair| pair[1].to_vec());
                return Ok(Frontend::Startup(application_name));
            }
            _ => return Err(invalid()),
        }
    }
    Err(invalid())
}

pub(super) async fn upstream(
    target: &Target,
    app_name: Option<&[u8]>,
    identity: Identity,
    dialer: &ConnectionDialer,
) -> io::Result<Connected> {
    let plan = dialer
        .prepare(&target.endpoint, &target.route)
        .await
        .map_err(io::Error::other)?;
    let mut stream = open_stream(target, dialer, &plan).await?;
    let mut startup = PROTOCOL.to_be_bytes().to_vec();
    startup.extend_from_slice(b"user\0");
    startup.extend_from_slice(identity.username.as_bytes());
    startup.extend_from_slice(b"\0database\0");
    startup.extend_from_slice(
        target
            .database
            .as_deref()
            .unwrap_or(&identity.username)
            .as_bytes(),
    );
    startup.extend_from_slice(b"\0client_encoding\0UTF8\0");
    if let Some(name) =
        app_name.filter(|name| name.len() <= 64 && std::str::from_utf8(name).is_ok())
    {
        startup.extend_from_slice(b"application_name\0");
        startup.extend_from_slice(name);
        startup.push(0);
    }
    startup.push(0);
    stream.write_u32((startup.len() + 4) as u32).await?;
    stream.write_all(&startup).await?;
    stream.flush().await?;

    let mut scram = None;
    let mut accepted = false;
    let mut response = Vec::new();
    let mut cancellation = None;
    while response.len() < MAX_STARTUP {
        let tag = stream.read_u8().await?;
        let length = stream.read_u32().await? as usize;
        if !(4..=MAX_STARTUP).contains(&length) {
            return Err(invalid());
        }
        let mut payload = vec![0; length - 4];
        stream.read_exact(&mut payload).await?;
        if tag == b'R' && payload.len() >= 4 && !accepted {
            let method = u32::from_be_bytes(payload[..4].try_into().map_err(|_| invalid())?);
            match method {
                0 if payload.len() == 4 && scram.is_none() => {
                    accepted = true;
                }
                3 if payload.len() == 4 && scram.is_none() => {
                    let mut password = Zeroizing::new(identity.password.as_bytes().to_vec());
                    password.push(0);
                    password_message(&mut stream, &password).await?;
                }
                10 if scram.is_none()
                    && payload[4..]
                        .split(|byte| *byte == 0)
                        .any(|item| item == SCRAM_SHA_256.as_bytes()) =>
                {
                    let credential = ScramSha256::new(
                        identity.password.as_bytes(),
                        ChannelBinding::unsupported(),
                    );
                    let mut initial = Zeroizing::new(SCRAM_SHA_256.as_bytes().to_vec());
                    initial.push(0);
                    initial.extend_from_slice(&(credential.message().len() as u32).to_be_bytes());
                    initial.extend_from_slice(credential.message());
                    password_message(&mut stream, &initial).await?;
                    scram = Some(credential);
                }
                11 => {
                    let credential = scram.as_mut().ok_or_else(invalid)?;
                    credential.update(&payload[4..]).map_err(|_| invalid())?;
                    password_message(&mut stream, credential.message()).await?;
                }
                12 => {
                    let mut credential = scram.take().ok_or_else(invalid)?;
                    credential.finish(&payload[4..]).map_err(|_| invalid())?;
                }
                _ => return Err(invalid()),
            }
            if !accepted {
                continue;
            }
        }
        if !accepted
            || !matches!(tag, b'R' | b'S' | b'K' | b'Z')
            || response.len() + length + 1 > MAX_STARTUP
        {
            return Err(invalid());
        }
        response.push(tag);
        response.extend_from_slice(&(length as u32).to_be_bytes());
        if tag == b'K' {
            let key: [u8; 8] = payload.as_slice().try_into().map_err(|_| invalid())?;
            if cancellation.is_some() {
                return Err(invalid());
            }
            cancellation = Some((key, response.len()));
            response.extend_from_slice(&[0; 8]);
        } else {
            response.extend_from_slice(&payload);
        }
        if tag == b'Z' {
            return Ok(Connected {
                stream,
                response,
                cancellation,
                plan,
            });
        }
    }
    Err(invalid())
}

async fn verify_client(
    client: &mut (impl AsyncRead + AsyncWrite + Unpin),
    verifier: &ClientVerifier,
) -> io::Result<bool> {
    client.write_all(b"R\0\0\0\x08\0\0\0\x03").await?;
    client.flush().await?;
    if client.read_u8().await? != b'p' {
        return Ok(false);
    }
    let length = client.read_u32().await? as usize;
    if !(5..=256).contains(&length) {
        return Ok(false);
    }
    let mut password = Zeroizing::new(vec![0; length - 4]);
    client.read_exact(&mut password).await?;
    Ok(password
        .strip_suffix(&[0])
        .is_some_and(|secret| verifier.matches_password(secret)))
}

async fn open_stream(
    target: &Target,
    dialer: &ConnectionDialer,
    plan: &ConnectionPlan,
) -> io::Result<Box<dyn ConnectionStream>> {
    let mut stream = dialer.reconnect(plan).await.map_err(io::Error::other)?;
    if !target.tls {
        return Ok(Box::new(stream));
    }
    stream.write_u32(8).await?;
    stream.write_u32(SSL_REQUEST).await?;
    stream.flush().await?;
    if stream.read_u8().await? != b'S' {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "PostgreSQL rejected TLS",
        ));
    }
    let mut roots = RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    if let Some(pem) = &target.ca_pem {
        let mut count = 0;
        for certificate in CertificateDer::pem_slice_iter(pem.as_bytes()) {
            roots
                .add(certificate.map_err(|_| invalid())?)
                .map_err(|_| invalid())?;
            count += 1;
        }
        if count == 0 {
            return Err(invalid());
        }
    }
    let config =
        ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()
            .map_err(io::Error::other)?
            .with_root_certificates(roots)
            .with_no_client_auth();
    let name = ServerName::try_from(target.endpoint.host.clone()).map_err(io::Error::other)?;
    let stream = tokio_rustls::TlsConnector::from(Arc::new(config))
        .connect(name, stream)
        .await?;
    Ok(Box::new(stream))
}

pub(super) async fn cancel(
    target: &Target,
    dialer: &ConnectionDialer,
    plan: &ConnectionPlan,
    key: &[u8; 8],
) -> io::Result<()> {
    let mut stream = open_stream(target, dialer, plan).await?;
    stream.write_u32(16).await?;
    stream.write_u32(CANCEL_REQUEST).await?;
    stream.write_all(key).await?;
    stream.flush().await?;
    stream.shutdown().await
}

async fn password_message(stream: &mut (impl AsyncWrite + Unpin), data: &[u8]) -> io::Result<()> {
    stream.write_u8(b'p').await?;
    stream.write_u32((4 + data.len()) as u32).await?;
    stream.write_all(data).await?;
    stream.flush().await
}

pub(super) async fn error(
    stream: &mut (impl AsyncWrite + Unpin),
    exhausted: bool,
    message: &str,
) -> io::Result<()> {
    let code = if exhausted { "53300" } else { "08006" };
    let message = if exhausted {
        "connection budget reached"
    } else {
        message
    };
    let message = format!("SFATAL\0C{code}\0MVeilway {message}\0\0");
    stream.write_u8(b'E').await?;
    stream.write_u32((message.len() + 4) as u32).await?;
    stream.write_all(message.as_bytes()).await?;
    stream.flush().await
}

#[cfg(feature = "experimental-approval")]
pub(super) async fn connect_for_catalog(
    connection: super::tcp::Upstream<'_>,
) -> Result<super::tcp::Stream, veilway_domain::DomainError> {
    let identity = super::upstream::identity(connection.state, connection.application).await?;
    let connected = upstream(connection.target, None, identity, connection.dialer)
        .await
        .map_err(|error| super::protocol_failure(error, "PostgreSQL login or handshake failed"))?;
    Ok(connected.stream)
}

#[derive(Default)]
pub(super) struct Postgres {
    response: Vec<u8>,
    cancelling: bool,
    registration: Option<super::cancellation::CancelRegistration>,
}

#[async_trait::async_trait]
impl super::tcp::Protocol for Postgres {
    fn declaration(&self) -> veilway_domain::ApplicationType {
        declaration()
    }

    fn name(&self) -> &'static str {
        "postgres"
    }

    fn parameters(&self) -> serde_json::Value {
        serde_json::json!({"user": "veilway", "password_required": true, "sslmode": "disable", "gssencmode": "disable"})
    }

    fn separate_startup_budget(&self) -> bool {
        true
    }

    fn cancelling(&self) -> bool {
        self.cancelling
    }

    async fn check(
        &self,
        connection: super::tcp::Upstream<'_>,
    ) -> Result<(), veilway_domain::DomainError> {
        let identity = super::upstream::identity(connection.state, connection.application).await?;
        let mut connected = upstream(connection.target, None, identity, connection.dialer)
            .await
            .map_err(|error| {
                super::protocol_failure(error, "PostgreSQL login or handshake failed")
            })?;
        #[cfg(feature = "experimental-approval")]
        if crate::experimental_approval::is_guarded_application(connection.application)
            && let Some(cfg) = veilway_approval::parse_application_guard(
                &connection.application.type_id,
                &connection.application.config,
            )?
            && let Some(veilway_approval::GuardPolicy::PostgresQueryOnly(policy)) = cfg.policy
        {
            veilway_approval::verify_postgres_guarded_upstream(&mut connected.stream, &policy)
                .await
                .map_err(|reason| {
                    veilway_domain::DomainError::validation(format!(
                        "Guarded PostgreSQL verification failed ({reason}): requires PostgreSQL 13+, READ ONLY transaction support, and matching schema columns"
                    ))
                })?;
        }
        let _ = &mut connected;
        Ok(())
    }

    async fn authenticate(
        &mut self,
        client: &mut tokio::io::DuplexStream,
        mut startup: super::tcp::Startup<'_>,
    ) -> Result<Option<super::tcp::Stream>, veilway_domain::DomainError> {
        let name = match frontend(client).await.map_err(|_| super::unavailable())? {
            Frontend::Cancel(key) => {
                self.cancelling = true;
                let app = startup.upstream.application;
                let original = startup
                    .cancellations
                    .target(
                        key,
                        startup.principal.agent_id,
                        app.id,
                        app.config_version,
                        startup.share,
                        startup.verifier,
                    )
                    .ok_or_else(|| {
                        veilway_domain::DomainError::capability_denied(
                            "PostgreSQL cancel session is not active",
                        )
                    })?;
                let mut ended = original.ended.subscribe();
                if *ended.borrow() {
                    return Err(super::unavailable());
                }
                tokio::select! {
                    _ = ended.changed() => return Err(super::unavailable()),
                    cancelled = cancel(startup.upstream.target, startup.upstream.dialer, &original.plan, &original.backend_key) => {
                        cancelled.map_err(|_| super::unavailable())?;
                    }
                }
                return Ok(None);
            }
            Frontend::Startup(name) => {
                if !verify_client(client, startup.verifier)
                    .await
                    .unwrap_or(false)
                {
                    return Err(super::client_auth::rejected());
                }
                startup.acquire_relay()?;
                name
            }
        };
        let connection = startup.upstream;
        let app = connection.application;
        let identity = super::upstream::identity(connection.state, app)
            .await
            .map_err(|_| super::unavailable())?;
        let mut ready = upstream(
            connection.target,
            name.as_deref(),
            identity,
            connection.dialer,
        )
        .await
        .map_err(|error| {
            super::protocol_failure(error, "PostgreSQL connection or authentication failed")
        })?;
        self.registration = ready.cancellation.map(|(key, offset)| {
            let registration = startup
                .cancellations
                .register(super::cancellation::CancelTarget {
                    backend_key: Zeroizing::new(key),
                    plan: ready.plan,
                    device: startup.principal.agent_id,
                    application: app.id,
                    config_version: app.config_version,
                    share: startup.share,
                    verifier: startup.verifier.clone(),
                    ended: tokio::sync::watch::channel(false).0,
                });
            ready.response[offset..offset + 8].copy_from_slice(registration.key());
            registration
        });
        self.response = ready.response;
        Ok(Some(ready.stream))
    }

    async fn accept(
        &mut self,
        client: &mut tokio::io::DuplexStream,
        _: &mut super::tcp::Stream,
        _: tokio::time::Instant,
    ) -> Result<(), &'static str> {
        client
            .write_all(&self.response)
            .await
            .map_err(|_| "client_error")
    }

    async fn reject(
        &mut self,
        client: &mut tokio::io::DuplexStream,
        exhausted: bool,
        message: &str,
    ) {
        let _ = error(client, exhausted, message).await;
    }

    fn create_observer(
        &self,
        emitter: veilway_persistence::session_recording::ActivityEmitter,
    ) -> Box<dyn super::relay::WireObserver> {
        if !emitter.is_enabled() {
            return Box::new(super::relay::NoopObserver);
        }
        Box::new(super::observers::postgres::PostgresWireObserver::new(
            emitter,
        ))
    }
}

pub(super) const TYPE: &str = "postgres-tunnel";

fn declaration() -> veilway_domain::ApplicationType {
    let mut definition = super::definition(
        TYPE,
        "PostgreSQL (native connection)",
        "postgres.connect",
        "Connect to PostgreSQL",
        5432,
    );
    definition.description = Some("Connect a native PostgreSQL client through Veilway.".into());
    definition.credential_slots[0].display_name = Some("PostgreSQL username and password".into());
    super::add_database_tls(&mut definition);
    super::add_database_name(&mut definition);
    definition
}
