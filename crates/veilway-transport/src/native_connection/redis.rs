use std::io;

use rustls::{
    ClientConfig, RootCertStore,
    pki_types::{CertificateDer, ServerName, pem::PemObject},
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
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

pub(super) async fn finish(
    client: &mut (impl AsyncRead + AsyncWrite + Unpin),
    upstream: &mut (impl AsyncWrite + Unpin),
) -> io::Result<()> {
    for _ in 0..8 {
        let header = line(client, COMMAND_LINE_MAX).await?;
        if header.first() != Some(&b'*') {
            let name = header
                .split(|value| value.is_ascii_whitespace())
                .next()
                .unwrap_or_default();
            if name.eq_ignore_ascii_case(b"AUTH") || name.eq_ignore_ascii_case(b"HELLO") {
                return Err(invalid());
            }
            upstream.write_all(&header).await?;
            return upstream.flush().await;
        }
        let count = number(&header, b'*', 1_048_576)?;
        if count == 0 {
            return Err(invalid());
        }
        let (size, name) = bulk(client, COMMAND_LINE_MAX).await?;
        if !name.eq_ignore_ascii_case(b"HELLO") && !name.eq_ignore_ascii_case(b"AUTH") {
            upstream.write_all(&header).await?;
            upstream.write_all(&size).await?;
            upstream.write_all(&name).await?;
            upstream.write_all(b"\r\n").await?;
            return upstream.flush().await;
        }
        if count > 8 {
            return Err(invalid());
        }
        let mut args = Vec::new();
        for _ in 1..count {
            args.push(Zeroizing::new(bulk(client, HANDSHAKE_ARG_MAX).await?.1));
        }
        if name.eq_ignore_ascii_case(b"AUTH") {
            if !matches!(args.len(), 1..=2)
                || !args.last().is_some_and(|password| password.is_empty())
            {
                return Err(invalid());
            }
            client.write_all(b"+OK\r\n").await?;
            client.flush().await?;
            continue;
        }
        let mut outbound = vec![name.as_slice()];
        if let Some(version) = args.first() {
            outbound.push(version.as_slice());
        }
        let mut index = 1;
        while index < args.len() {
            if args[index].eq_ignore_ascii_case(b"AUTH") {
                if index + 2 >= args.len() || !args[index + 2].is_empty() {
                    return Err(invalid());
                }
                index += 3;
            } else if args[index].eq_ignore_ascii_case(b"SETNAME") && index + 1 < args.len() {
                outbound.push(args[index].as_slice());
                outbound.push(args[index + 1].as_slice());
                index += 2;
            } else {
                return Err(invalid());
            }
        }
        upstream.write_all(&command(&outbound)).await?;
        return upstream.flush().await;
    }
    Err(invalid())
}

pub(super) struct Redis;

impl Redis {
    async fn upstream(
        upstream: super::tcp::Upstream<'_>,
    ) -> Result<super::tcp::Stream, veilway_domain::DomainError> {
        let material = upstream
            .state
            .store
            .application_secret_material(upstream.application)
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

    fn parameters(&self) -> serde_json::Value {
        serde_json::json!({"password_required": false, "tls": "disabled", "resp_versions": [2, 3]})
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
        _: &mut tokio::io::DuplexStream,
        startup: super::tcp::Startup<'_>,
    ) -> Result<Option<super::tcp::Stream>, veilway_domain::DomainError> {
        Self::upstream(startup.upstream).await.map(Some)
    }

    async fn accept(
        &mut self,
        client: &mut tokio::io::DuplexStream,
        upstream: &mut super::tcp::Stream,
        deadline: tokio::time::Instant,
    ) -> Result<(), &'static str> {
        match tokio::time::timeout_at(deadline, finish(client, upstream)).await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(_)) => {
                let _ = client
                    .write_all(b"-ERR Invalid Veilway Redis handshake; use no local password\r\n")
                    .await;
                Err("client_authentication_failed")
            }
            Err(_) => {
                let _ = client
                    .write_all(b"-ERR Veilway Redis handshake timed out\r\n")
                    .await;
                Err("client_authentication_timeout")
            }
        }
    }

    async fn reject(&mut self, client: &mut tokio::io::DuplexStream, _: bool, message: &str) {
        let _ = client
            .write_all(format!("-ERR Veilway: {message}\r\n").as_bytes())
            .await;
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
