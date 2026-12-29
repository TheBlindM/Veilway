use std::io;

use rustls::{
    ClientConfig, RootCertStore,
    pki_types::{CertificateDer, ServerName, pem::PemObject},
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use veilway_connect::{ConnectionDialer, ConnectionStream};
use veilway_domain::CredentialData;
use zeroize::Zeroizing;

use super::upstream::Target;

const COMMAND_LINE_MAX: usize = 128;
const HANDSHAKE_ARG_MAX: usize = 4096;

fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "invalid Redis connection handshake",
    )
}

async fn line(stream: &mut (impl AsyncRead + Unpin), maximum: usize) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    while bytes.len() < maximum {
        bytes.push(stream.read_u8().await?);
        if bytes.ends_with(b"\r\n") {
            return Ok(bytes);
        }
    }
    Err(invalid())
}

fn number(header: &[u8], marker: u8, limit: usize) -> io::Result<usize> {
    if header.first() != Some(&marker) || !header.ends_with(b"\r\n") {
        return Err(invalid());
    }
    std::str::from_utf8(&header[1..header.len() - 2])
        .ok()
        .and_then(|raw| raw.parse().ok())
        .filter(|value| *value <= limit)
        .ok_or_else(invalid)
}

async fn bulk(stream: &mut (impl AsyncRead + Unpin), max: usize) -> io::Result<(Vec<u8>, Vec<u8>)> {
    let length = line(stream, 32).await?;
    let count = number(&length, b'$', max)?;
    let mut bytes = vec![0; count + 2];
    stream.read_exact(&mut bytes).await?;
    if !bytes.ends_with(b"\r\n") {
        return Err(invalid());
    }
    bytes.truncate(count);
    Ok((length, bytes))
}

fn command(args: &[&[u8]]) -> Zeroizing<Vec<u8>> {
    let mut buffer = Zeroizing::new(format!("*{}\r\n", args.len()).into_bytes());
    for arg in args {
        buffer.extend_from_slice(format!("\x24{}\r\n", arg.len()).as_bytes());
        buffer.extend_from_slice(arg);
        buffer.extend_from_slice(b"\r\n");
    }
    buffer
}

pub(super) async fn connect(
    target: &Target,
    material: Option<CredentialData>,
    dialer: &ConnectionDialer,
) -> io::Result<Box<dyn ConnectionStream>> {
    let stream = dialer
        .connect(&target.endpoint, &target.route)
        .await
        .map_err(io::Error::other)?;
    let mut stream: Box<dyn ConnectionStream> = if target.tls {
        let mut roots = RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        if let Some(pem) = &target.ca_pem {
            let certs = CertificateDer::pem_slice_iter(pem.as_bytes())
                .collect::<Result<Vec<_>, _>>()
                .map_err(|_| invalid())?;
            if certs.is_empty() {
                return Err(invalid());
            }
            for cert in certs {
                roots.add(cert).map_err(|_| invalid())?;
            }
        }
        let config = ClientConfig::builder_with_provider(std::sync::Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .map_err(io::Error::other)?
        .with_root_certificates(roots)
        .with_no_client_auth();
        let name = ServerName::try_from(target.endpoint.host.clone()).map_err(io::Error::other)?;
        Box::new(
            tokio_rustls::TlsConnector::from(std::sync::Arc::new(config))
                .connect(name, stream)
                .await?,
        )
    } else {
        Box::new(stream)
    };
    if let Some(material) = material {
        let CredentialData::Password { username, password } = material else {
            return Err(invalid());
        };
        let password = Zeroizing::new(password);
        let auth = match username.as_deref() {
            Some(username) if !username.is_empty() => {
                command(&[b"AUTH", username.as_bytes(), password.as_bytes()])
            }
            _ => command(&[b"AUTH", password.as_bytes()]),
        };
        stream.write_all(&auth).await?;
        stream.flush().await?;
        if line(&mut stream, HANDSHAKE_ARG_MAX).await? != b"+OK\r\n" {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "upstream Redis rejected authentication",
            ));
        }
    }
    Ok(stream)
}

async fn local_login(
    client: &mut (impl AsyncRead + Unpin),
    verifier: &super::client_auth::ClientVerifier,
) -> io::Result<Option<Zeroizing<Vec<u8>>>> {
    let header = line(client, COMMAND_LINE_MAX).await?;
    let count = number(&header, b'*', 8)?;
    if count < 2 {
        return Err(invalid());
    }
    let (_, name) = bulk(client, COMMAND_LINE_MAX).await?;
    let mut args = Vec::new();
    for _ in 1..count {
        args.push(Zeroizing::new(bulk(client, HANDSHAKE_ARG_MAX).await?.1));
    }
    if name.eq_ignore_ascii_case(b"AUTH")
        && matches!(args.len(), 1..=2)
        && args
            .last()
            .is_some_and(|password| verifier.matches_password(password))
    {
        return Ok(None);
    }
    if !name.eq_ignore_ascii_case(b"HELLO") || !matches!(args[0].as_slice(), b"2" | b"3") {
        return Err(invalid());
    }
    let mut outbound = vec![name.as_slice(), args[0].as_slice()];
    let mut authenticated = false;
    let mut index = 1;
    while index < args.len() {
        if args[index].eq_ignore_ascii_case(b"AUTH") && !authenticated && index + 2 < args.len() {
            authenticated = verifier.matches_password(&args[index + 2]);
            if !authenticated {
                return Err(invalid());
            }
            index += 3;
        } else if args[index].eq_ignore_ascii_case(b"SETNAME") && index + 1 < args.len() {
            outbound.extend([args[index].as_slice(), args[index + 1].as_slice()]);
            index += 2;
        } else {
            return Err(invalid());
        }
    }
    if !authenticated {
        return Err(invalid());
    }
    Ok(Some(command(&outbound)))
}

#[derive(Default)]
pub(super) struct Redis {
    hello: Option<Zeroizing<Vec<u8>>>,
    forwarded_hello: bool,
}

impl Redis {
    async fn upstream(
        upstream: super::tcp::Upstream<'_>,
    ) -> Result<super::tcp::Stream, veilway_domain::DomainError> {
        let material = upstream
            .state
            .resolved_application_secrets(upstream.application)
            .await?
            .remove("primary");
        connect(upstream.target, material, upstream.dialer)
            .await
            .map_err(|error| {
                super::protocol_failure(error, "Redis connection or authentication failed")
            })
    }
}

#[async_trait::async_trait]
impl super::tcp::Protocol for Redis {
    fn declaration(&self) -> veilway_domain::ApplicationType {
        declaration()
    }

    fn name(&self) -> &'static str {
        "redis"
    }

    #[cfg(feature = "experimental-approval")]
    fn redis_forwarded_hello(&self) -> bool {
        self.forwarded_hello
    }

    fn parameters(&self) -> serde_json::Value {
        serde_json::json!({"password_required": true, "tls": "disabled", "resp_versions": [2, 3]})
    }

    async fn check(
        &self,
        upstream: super::tcp::Upstream<'_>,
    ) -> Result<(), veilway_domain::DomainError> {
        Self::upstream(upstream).await?;
        Ok(())
    }

    async fn authenticate(
        &mut self,
        client: &mut tokio::io::DuplexStream,
        startup: super::tcp::Startup<'_>,
    ) -> Result<Option<super::tcp::Stream>, veilway_domain::DomainError> {
        self.hello = local_login(client, startup.verifier)
            .await
            .map_err(|_| super::client_auth::rejected())?;
        Self::upstream(startup.upstream).await.map(Some)
    }

    async fn accept(
        &mut self,
        client: &mut tokio::io::DuplexStream,
        upstream: &mut super::tcp::Stream,
        deadline: tokio::time::Instant,
    ) -> Result<(), &'static str> {
        if let Some(hello) = self.hello.take() {
            self.forwarded_hello = true;
            tokio::time::timeout_at(deadline, async {
                upstream.write_all(&hello).await?;
                upstream.flush().await
            })
            .await
            .map_err(|_| "upstream_timeout")?
            .map_err(|_| "upstream_transport_error")
        } else {
            client
                .write_all(b"+OK\r\n")
                .await
                .map_err(|_| "client_error")
        }
    }

    async fn reject(&mut self, client: &mut tokio::io::DuplexStream, _: bool, message: &str) {
        let _ = client
            .write_all(format!("-ERR Veilway: {message}\r\n").as_bytes())
            .await;
    }

    fn create_observer(
        &self,
        emitter: veilway_persistence::session_recording::ActivityEmitter,
    ) -> Box<dyn super::relay::WireObserver> {
        if !emitter.is_enabled() {
            return Box::new(super::relay::NoopObserver);
        }
        Box::new(super::observers::redis::RedisWireObserver::new(
            emitter,
            usize::from(self.forwarded_hello),
        ))
    }
}

pub(super) const TYPE: &str = "redis-tunnel";

fn declaration() -> veilway_domain::ApplicationType {
    let mut selected = super::definition(
        TYPE,
        "Redis (native connection)",
        "redis.connect",
        "Connect to Redis",
        6379,
    );
    selected.description = Some("Connect a native Redis client through Veilway.".into());
    super::add_database_tls(&mut selected);
    let primary = &mut selected.credential_slots[0];
    primary.required = false;
    primary.display_name = Some("Redis ACL credentials".into());
    selected
}
