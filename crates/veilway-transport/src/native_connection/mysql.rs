//! Separate MySQL connection-phase state machines. Command traffic is forwarded
//! unchanged after both sides have completed authentication.

use std::{io, sync::Arc};

use mysql_common::{
    constants::CapabilityFlags as Flags,
    io::ParseBuf,
    packets::{AuthPlugin, AuthSwitchRequest, HandshakePacket, HandshakeResponse, SslRequest},
    proto::MySerialize,
    scramble::{scramble_native, scramble_sha256},
};
use rsa::{Oaep, RsaPublicKey, pkcs1::DecodeRsaPublicKey, pkcs8::DecodePublicKey};
use rustls::{
    ClientConfig, RootCertStore,
    pki_types::{CertificateDer, ServerName, pem::PemObject},
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio_rustls::TlsConnector;
use veilway_connect::ConnectionDialer;
use veilway_domain::{DomainError, ErrorCode};
use zeroize::Zeroizing;

use super::{
    tcp::Stream,
    upstream::{Identity, Target},
};

const MAX_HANDSHAKE_PACKET: usize = 65536;
// The local greeting is sent before dialing. Use the common packet formats on
// both legs, including classic EOF packets and unextended OK packets.
const SUPPORTED: Flags = Flags::CLIENT_LONG_PASSWORD
    .union(Flags::CLIENT_FOUND_ROWS)
    .union(Flags::CLIENT_LONG_FLAG)
    .union(Flags::CLIENT_CONNECT_WITH_DB)
    .union(Flags::CLIENT_PROTOCOL_41)
    .union(Flags::CLIENT_TRANSACTIONS)
    .union(Flags::CLIENT_SECURE_CONNECTION)
    .union(Flags::CLIENT_MULTI_STATEMENTS)
    .union(Flags::CLIENT_MULTI_RESULTS)
    .union(Flags::CLIENT_PS_MULTI_RESULTS)
    .union(Flags::CLIENT_PLUGIN_AUTH)
    .union(Flags::CLIENT_PLUGIN_AUTH_LENENC_CLIENT_DATA);

fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "unsupported MySQL handshake")
}

async fn read_packet(stream: &mut (impl AsyncRead + Unpin), seq: &mut u8) -> io::Result<Vec<u8>> {
    let mut header = [0; 4];
    stream.read_exact(&mut header).await?;
    let len = u32::from_le_bytes([header[0], header[1], header[2], 0]) as usize;
    if header[3] != *seq || !(1..=MAX_HANDSHAKE_PACKET).contains(&len) {
        return Err(invalid());
    }
    *seq = seq.wrapping_add(1);
    let mut bytes = vec![0; len];
    stream.read_exact(&mut bytes).await?;
    Ok(bytes)
}

pub(super) async fn write_packet(
    stream: &mut (impl AsyncWrite + Unpin),
    seq: &mut u8,
    bytes: &[u8],
) -> io::Result<()> {
    if !(1..=MAX_HANDSHAKE_PACKET).contains(&bytes.len()) {
        return Err(invalid());
    }
    let mut header = (bytes.len() as u32).to_le_bytes();
    header[3] = *seq;
    *seq = seq.wrapping_add(1);
    stream.write_all(&header).await?;
    stream.write_all(bytes).await?;
    stream.flush().await
}

struct Authenticated {
    stream: Stream,
    response: Vec<u8>,
}

enum UpstreamSecurity {
    Tls(TlsConnector, ServerName<'static>),
    Plain(Option<RsaPublicKey>),
}

impl UpstreamSecurity {
    fn prepare(target: &Target, config: &serde_json::Value) -> io::Result<Self> {
        if !target.tls {
            let key = config["rsa_public_key_pem"]
                .as_str()
                // MySQL's generated public_key.pem can contain a trailing NUL.
                .map(|pem| {
                    pem.trim_end_matches(|c: char| c.is_ascii_whitespace() || c == '\0')
                        .trim_start()
                })
                .filter(|pem| !pem.is_empty())
                .map(|pem| {
                    RsaPublicKey::from_public_key_pem(pem)
                        .or_else(|_| RsaPublicKey::from_pkcs1_pem(pem))
                        .map_err(|_| {
                            io::Error::other(DomainError::validation(
                                "Invalid MySQL server RSA public key",
                            ))
                        })
                })
                .transpose()?;
            return Ok(Self::Plain(key));
        }
        let mut roots = RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        if let Some(pem) = &target.ca_pem {
            let mut count = 0;
            for cert in CertificateDer::pem_slice_iter(pem.as_bytes()) {
                roots
                    .add(cert.map_err(|_| invalid())?)
                    .map_err(|_| invalid())?;
                count += 1;
            }
            if count == 0 {
                return Err(invalid());
            }
        }
        let tls =
            ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
                .with_safe_default_protocol_versions()
                .map_err(io::Error::other)?
                .with_root_certificates(roots)
                .with_no_client_auth();
        let server_name =
            ServerName::try_from(target.endpoint.host.clone()).map_err(io::Error::other)?;
        Ok(Self::Tls(TlsConnector::from(Arc::new(tls)), server_name))
    }

    fn full_auth_response(&self, secret: &str, nonce: &[u8]) -> io::Result<Zeroizing<Vec<u8>>> {
        let mut password = Zeroizing::new(secret.as_bytes().to_vec());
        password.push(0);
        let key = match self {
            Self::Tls(..) => return Ok(password),
            Self::Plain(Some(key)) => key,
            Self::Plain(None) => {
                return Err(io::Error::other(DomainError::new(
                    ErrorCode::UpstreamUnavailable,
                    "MySQL full authentication with TLS disabled requires the server RSA public key",
                )));
            }
        };
        for (byte, challenge) in password.iter_mut().zip(nonce.iter().cycle()) {
            *byte ^= challenge;
        }
        let encrypted = key
            .encrypt(&mut rand::rngs::OsRng, Oaep::new::<sha1::Sha1>(), &password)
            .map_err(|_| {
                io::Error::other(DomainError::validation(
                    "MySQL server RSA public key cannot encrypt this password",
                ))
            })?;
        Ok(Zeroizing::new(encrypted))
    }
}

#[cfg(feature = "experimental-approval")]
pub(super) async fn connect_for_catalog(
    upstream: super::tcp::Upstream<'_>,
) -> Result<super::tcp::Stream, veilway_domain::DomainError> {
    let identity = super::upstream::identity(upstream.state, upstream.application).await?;
    let auth = authenticate(
        upstream.target,
        &upstream.application.config,
        identity,
        None,
        upstream.dialer,
    )
    .await
    .map_err(|error| super::protocol_failure(error, "MySQL login or handshake failed"))?;
    Ok(auth.stream)
}

struct LocalLogin {
    flags: Flags,
    collation: u8,
    max_packet: u32,
    database: Option<Vec<u8>>,
}

async fn local_login(
    client: &mut tokio::io::DuplexStream,
    sequence: &mut u8,
    verifier: &super::client_auth::ClientVerifier,
) -> io::Result<LocalLogin> {
    let mut nonce = [0; 20];
    getrandom::fill(&mut nonce).map_err(io::Error::other)?;
    for byte in &mut nonce {
        if *byte == 0 {
            *byte = 1;
        }
    }
    let capabilities = SUPPORTED.bits().to_le_bytes();
    let mut greeting = b"\x0a8.4.0-Veilway\0".to_vec();
    greeting.extend_from_slice(&0u32.to_le_bytes());
    greeting.extend_from_slice(&nonce[..8]);
    greeting.push(0);
    greeting.extend_from_slice(&capabilities[..2]);
    greeting.extend_from_slice(&[45, 2, 0]);
    greeting.extend_from_slice(&capabilities[2..]);
    greeting.extend_from_slice(&[21, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    greeting.extend_from_slice(&nonce[8..]);
    greeting.extend_from_slice(b"\0caching_sha2_password\0");
    write_packet(client, sequence, &greeting).await?;

    let mut packet = Zeroizing::new(read_packet(client, sequence).await?);
    let flags = Flags::from_bits_retain(u32::from_le_bytes(
        packet
            .get(..4)
            .ok_or_else(invalid)?
            .try_into()
            .map_err(|_| invalid())?,
    ));
    // Connect attributes are optional metadata and are never relayed.
    packet[..4].copy_from_slice(&(flags - Flags::CLIENT_CONNECT_ATTRS).bits().to_le_bytes());
    let login: HandshakeResponse = ParseBuf(&packet).parse(()).map_err(|_| invalid())?;
    if !login
        .capabilities()
        .contains(Flags::CLIENT_PROTOCOL_41 | Flags::CLIENT_PLUGIN_AUTH)
        || !verifier.matches_mysql(login.scramble_buf(), &nonce)
    {
        return Err(invalid());
    }
    Ok(LocalLogin {
        flags: login.capabilities() & SUPPORTED,
        collation: login.collation(),
        max_packet: u32::from_le_bytes(packet[4..8].try_into().map_err(|_| invalid())?),
        database: login.db_name().map(<[u8]>::to_vec),
    })
}

async fn authenticate(
    target: &Target,
    config: &serde_json::Value,
    identity: Identity,
    login: Option<LocalLogin>,
    dialer: &ConnectionDialer,
) -> io::Result<Authenticated> {
    let security = UpstreamSecurity::prepare(target, config)?;
    let use_tls = matches!(security, UpstreamSecurity::Tls(..));
    let mut upstream = dialer
        .connect(&target.endpoint, &target.route)
        .await
        .map_err(io::Error::other)?;
    let mut upstream_seq = 0;
    let greeting = read_packet(&mut upstream, &mut upstream_seq).await?;
    let handshake: HandshakePacket = ParseBuf(&greeting).parse(()).map_err(|_| invalid())?;
    let server_flags = handshake.capabilities();
    let required =
        Flags::CLIENT_PROTOCOL_41 | Flags::CLIENT_PLUGIN_AUTH | Flags::CLIENT_SECURE_CONNECTION;
    let required_upstream = if use_tls {
        required | Flags::CLIENT_SSL
    } else {
        required
    };
    if handshake.protocol_version() != 10 || !server_flags.contains(required_upstream) {
        return Err(invalid());
    }
    let mut plugin = handshake.auth_plugin().ok_or_else(invalid)?;
    let mut nonce = handshake.nonce();
    let scramble = scramble_for(&plugin, &nonce, &identity.password)?;
    let available = server_flags & SUPPORTED;
    let mut flags = available & (required | Flags::CLIENT_TRANSACTIONS);
    let mut collation = handshake.default_collation();
    let mut max_packet = 16 * 1024 * 1024;
    let mut database = target
        .database
        .as_ref()
        .map(|name| name.as_bytes().to_vec());
    if let Some(login) = login {
        flags = (login.flags & available) | required;
        collation = login.collation;
        max_packet = login.max_packet;
        if login.database.is_some() {
            database = login.database;
        }
    }
    flags.set(Flags::CLIENT_CONNECT_WITH_DB, database.is_some());
    let mut upstream: Stream = if let UpstreamSecurity::Tls(connector, server_name) = &security {
        flags.insert(Flags::CLIENT_SSL);
        let mut packet = Vec::new();
        SslRequest::new(flags, max_packet, collation).serialize(&mut packet);
        write_packet(&mut upstream, &mut upstream_seq, &packet).await?;
        Box::new(connector.connect(server_name.clone(), upstream).await?)
    } else {
        Box::new(upstream)
    };

    let mut response = Zeroizing::new(Vec::new());
    HandshakeResponse::new(
        Some(scramble.as_slice()),
        (8, 4, 0),
        Some(identity.username.as_bytes()),
        database.as_deref(),
        Some(plugin.clone()),
        flags,
        None,
        max_packet,
    )
    .serialize(&mut response);
    response[8] = collation;
    write_packet(&mut upstream, &mut upstream_seq, &response).await?;
    drop(response);

    for _ in 0..6 {
        let response = read_packet(&mut upstream, &mut upstream_seq).await?;
        match response.as_slice() {
            [0x00, ..] => {
                return Ok(Authenticated {
                    stream: upstream,
                    response,
                });
            }
            [0xfe, ..] => {
                let change: AuthSwitchRequest =
                    ParseBuf(&response).parse(()).map_err(|_| invalid())?;
                plugin = change.auth_plugin().into_owned();
                nonce = change.plugin_data().to_vec();
                let scramble = scramble_for(&plugin, &nonce, &identity.password)?;
                write_packet(&mut upstream, &mut upstream_seq, &scramble).await?;
            }
            [0x01, 0x03] if plugin == AuthPlugin::CachingSha2Password => {}
            [0x01, 0x04] if plugin == AuthPlugin::CachingSha2Password => {
                let response = security.full_auth_response(&identity.password, &nonce)?;
                write_packet(&mut upstream, &mut upstream_seq, &response).await?;
            }
            // ER_SECURE_TRANSPORT_REQUIRED. Return a known phase without
            // copying the upstream error message to the client or the logs.
            [0xff, 0x57, 0x0c, ..] if !use_tls => {
                return Err(io::Error::other(DomainError::new(
                    ErrorCode::UpstreamUnavailable,
                    "MySQL requires TLS for this connection",
                )));
            }
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "upstream MySQL rejected authentication",
                ));
            }
        }
    }
    Err(invalid())
}

fn scramble_for(
    plugin: &AuthPlugin<'_>,
    salt: &[u8],
    password: &str,
) -> io::Result<Zeroizing<Vec<u8>>> {
    if salt.len() != 20 {
        return Err(invalid());
    }
    match plugin {
        AuthPlugin::CachingSha2Password => Ok(Zeroizing::new(
            scramble_sha256(salt, password.as_bytes())
                .map(|x| x.to_vec())
                .unwrap_or_default(),
        )),
        AuthPlugin::MysqlNativePassword => Ok(Zeroizing::new(
            scramble_native(salt, password.as_bytes())
                .map(|x| x.to_vec())
                .unwrap_or_default(),
        )),
        _ => Err(invalid()),
    }
}

#[derive(Default)]
pub(super) struct MySql {
    sequence: u8,
    response: Vec<u8>,
    database: Option<String>,
}

#[async_trait::async_trait]
impl super::tcp::Protocol for MySql {
    fn declaration(&self) -> veilway_domain::ApplicationType {
        declaration()
    }

    fn name(&self) -> &'static str {
        "mysql"
    }

    fn parameters(&self) -> serde_json::Value {
        serde_json::json!({"user": "veilway", "password_required": true, "tls": "disabled", "compression": false})
    }

    async fn check(
        &self,
        upstream: super::tcp::Upstream<'_>,
    ) -> Result<(), veilway_domain::DomainError> {
        let identity = super::upstream::identity(upstream.state, upstream.application).await?;
        let mut auth = authenticate(
            upstream.target,
            &upstream.application.config,
            identity,
            None,
            upstream.dialer,
        )
        .await
        .map_err(|error| super::protocol_failure(error, "MySQL login or handshake failed"))?;
        #[cfg(feature = "experimental-approval")]
        if crate::experimental_approval::is_guarded_application(upstream.application)
            && let Some(cfg) = veilway_approval::parse_application_guard(
                &upstream.application.type_id,
                &upstream.application.config,
            )?
            && let Some(veilway_approval::GuardPolicy::MysqlQueryOnly(policy)) = cfg.policy
        {
            veilway_approval::verify_mysql_guarded_upstream(&mut auth.stream, &policy)
                .await
                .map_err(|reason| {
                    veilway_domain::DomainError::validation(format!(
                        "Guarded MySQL verification failed ({reason}): requires MySQL 8.0+, utf8mb4, READ ONLY transaction support, and matching schema columns"
                    ))
                })?;
        }
        let _ = &mut auth;
        Ok(())
    }

    async fn authenticate(
        &mut self,
        client: &mut tokio::io::DuplexStream,
        startup: super::tcp::Startup<'_>,
    ) -> Result<Option<super::tcp::Stream>, veilway_domain::DomainError> {
        let login = local_login(client, &mut self.sequence, startup.verifier)
            .await
            .map_err(|_| super::client_auth::rejected())?;
        let upstream = startup.upstream;
        self.database = login
            .database
            .as_ref()
            .map(|bytes| String::from_utf8_lossy(bytes).into_owned())
            .or_else(|| upstream.target.database.clone());
        let identity = super::upstream::identity(upstream.state, upstream.application)
            .await
            .map_err(|_| super::unavailable())?;
        let connection = authenticate(
            upstream.target,
            &upstream.application.config,
            identity,
            Some(login),
            upstream.dialer,
        )
        .await
        .map_err(|error| {
            tracing::debug!(
                kind = ?error.kind(),
                phase = match error.to_string().as_str() {
                    "upstream MySQL rejected authentication" => "upstream_authentication",
                    _ => "connection",
                },
                "MySQL protocol authentication failed"
            );
            super::protocol_failure(
                error,
                "upstream authentication or protocol handshake failed",
            )
        })?;
        self.response = connection.response;
        Ok(Some(connection.stream))
    }

    async fn accept(
        &mut self,
        client: &mut tokio::io::DuplexStream,
        _: &mut super::tcp::Stream,
        _: tokio::time::Instant,
    ) -> Result<(), &'static str> {
        write_packet(client, &mut self.sequence, &[0x01, 0x03])
            .await
            .map_err(|_| "client_error")?;
        write_packet(client, &mut self.sequence, &self.response)
            .await
            .map_err(|_| "client_error")
    }

    async fn reject(&mut self, client: &mut tokio::io::DuplexStream, _: bool, message: &str) {
        let packet = [
            b"\xff\x15\x04#28000Veilway MySQL connection failed: ".as_slice(),
            message.as_bytes(),
        ]
        .concat();
        let _ = write_packet(client, &mut self.sequence, &packet).await;
    }

    fn create_observer(
        &self,
        emitter: veilway_persistence::session_recording::ActivityEmitter,
    ) -> Box<dyn super::relay::WireObserver> {
        if !emitter.is_enabled() {
            return Box::new(super::relay::NoopObserver);
        }
        Box::new(super::observers::mysql::MysqlWireObserver::new(
            emitter,
            self.database.clone(),
        ))
    }
}

pub(super) const TYPE: &str = "mysql-tunnel";

fn declaration() -> veilway_domain::ApplicationType {
    let mut definition = super::definition(
        TYPE,
        "MySQL (native connection)",
        "mysql.connect",
        "Connect to MySQL",
        3306,
    );
    definition.description = Some("Connect a native MySQL client through Veilway.".into());
    definition.credential_slots[0].display_name = Some("MySQL username and password".into());
    super::add_database_tls(&mut definition);
    super::add_database_name(&mut definition);
    definition.config_schema["properties"]["rsa_public_key_pem"] = serde_json::json!({
        "type": "string",
        "maxLength": 8192,
        "title": "MySQL server RSA public key (PEM)",
        "description": "Used for full caching_sha2_password authentication with MySQL TLS disabled."
    });
    definition
        .ui
        .field_order
        .insert(4, "rsa_public_key_pem".into());
    definition
}
