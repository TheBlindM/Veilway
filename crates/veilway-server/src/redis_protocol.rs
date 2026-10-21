//! Privileged, bounded wire adapter for Redis application operations.
//! Commands and arguments come from the authorized application caller; the
//! gateway only enforces transport limits and never rewrites them.
use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
use serde_json::{Value, json};
use std::{collections::BTreeMap, sync::Arc, time::Duration};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use veilway_connect::{ConnectionDialer, ConnectionStream};
use veilway_credential::{CredentialProvider, CredentialRef, OutboundRequest};
use veilway_domain::{DomainError, ErrorCode, Principal};
use veilway_plugin::{
    PluginBrokerExecution, PluginBrokerResponse, PluginConnection, RedisConnection,
};

const MAX_VALUE_BYTES: usize = 16_384;
const MAX_TLS_MATERIAL_BYTES: usize = 65_536;
const MAX_ARRAY_ITEMS: usize = 1000;
type Stream = Box<dyn ConnectionStream>;

fn unavailable(message: &'static str) -> DomainError {
    DomainError::new(ErrorCode::UpstreamUnavailable, message)
}

pub async fn execute_get(
    request: PluginBrokerExecution,
    provider: Arc<dyn CredentialProvider>,
) -> Result<PluginBrokerResponse, DomainError> {
    if request.operation != "redis.get" || !request.params.is_empty() {
        return Err(DomainError::capability_denied(
            "Redis accepts only a fixed read with no runtime options",
        ));
    }
    let Some(PluginConnection::Redis(connection)) = request.connection else {
        return Err(DomainError::capability_denied(
            "Redis connection is not bound",
        ));
    };
    connection.validate()?;
    let key = connection.key(&request.target)?;
    let workspace_id = request.principal.workspace_id;
    let provider: Arc<dyn CredentialProvider> = Arc::new(
        veilway_credential::WorkspaceCredentialProvider::new(provider, workspace_id),
    );
    let value = tokio::time::timeout(Duration::from_secs(30), async {
        let (mut stream, secret, password) =
            open(&connection, &request.credential_ref, provider).await?;
        write_command(&mut stream, &[b"GET", key.as_bytes()]).await?;
        let reply = read_reply(&mut stream).await?;
        let value = match reply {
            Reply::Nil => None,
            Reply::Bulk(value) | Reply::Status(value) => Some(value),
            Reply::Integer(_) | Reply::Array(_) => {
                return Err(unavailable("Redis response type is not allowed"));
            }
        };
        if value
            .as_ref()
            .is_some_and(|v| v.contains(&secret) || v.contains(&password))
        {
            return Err(DomainError::capability_denied(
                "Redis response contains credential material",
            ));
        }
        Ok(value)
    })
    .await
    .map_err(|_| unavailable("Redis operation timed out"))??;
    Ok(PluginBrokerResponse {
        request_id: request.request_id,
        status: 200,
        body: json!({ "found": value.is_some(), "value": value }),
    })
}

/// Forwards one Redis command array through the application credential and
/// returns the parsed reply. No allowlist or key rewrite: the ACL user bound
/// to the application is the only command boundary.
#[allow(dead_code)] // Included by test modules that only exercise the broker.
pub async fn execute_command(
    principal: &Principal,
    credential_ref: &str,
    connection: &RedisConnection,
    args: &[String],
    provider: Arc<dyn CredentialProvider>,
) -> Result<Value, DomainError> {
    connection.validate()?;
    let command = validate_command(args)?;
    let value = tokio::time::timeout(Duration::from_secs(30), async {
        let provider: Arc<dyn CredentialProvider> = Arc::new(
            veilway_credential::WorkspaceCredentialProvider::new(provider, principal.workspace_id),
        );
        let (mut stream, secret, password) = open(connection, credential_ref, provider).await?;
        let refs: Vec<&[u8]> = args.iter().map(|arg| arg.as_bytes()).collect();
        write_command(&mut stream, &refs).await?;
        let reply = read_reply(&mut stream).await?;
        let value = reply_json(reply);
        if contains_credential(&value, &secret, &password) {
            return Err(DomainError::capability_denied(
                "Redis response contains credential material",
            ));
        }
        Ok(value)
    })
    .await
    .map_err(|_| unavailable("Redis operation timed out"))??;
    Ok(json!({ "command": command, "result": value }))
}

fn validate_command(args: &[String]) -> Result<String, DomainError> {
    if args.is_empty() || args.len() > 8 {
        return Err(DomainError::validation(
            "Redis command requires between 1 and 8 arguments",
        ));
    }
    for argument in args {
        if argument.is_empty() || argument.len() > MAX_VALUE_BYTES || argument.contains('\0') {
            return Err(DomainError::validation(
                "Redis argument is empty or exceeds the allowed size",
            ));
        }
    }
    let command = args[0].to_ascii_uppercase();
    if !command
        .chars()
        .all(|character| character.is_ascii_alphanumeric() || matches!(character, '_' | '-' | '.'))
    {
        return Err(DomainError::validation("Redis command name is invalid"));
    }
    Ok(command)
}

fn reply_json(reply: Reply) -> Value {
    match reply {
        Reply::Status(text) | Reply::Bulk(text) => Value::String(text),
        Reply::Integer(number) => Value::from(number),
        Reply::Nil => Value::Null,
        Reply::Array(items) => Value::Array(items.into_iter().map(reply_json).collect()),
    }
}

fn contains_credential(value: &Value, secret: &str, password: &str) -> bool {
    match value {
        Value::String(text) => text.contains(secret) || text.contains(password),
        Value::Array(items) => items
            .iter()
            .any(|item| contains_credential(item, secret, password)),
        Value::Object(fields) => fields
            .values()
            .any(|item| contains_credential(item, secret, password)),
        _ => false,
    }
}

enum Reply {
    Status(String),
    Integer(i64),
    Bulk(String),
    Nil,
    Array(Vec<Reply>),
}

async fn read_reply(stream: &mut Stream) -> Result<Reply, DomainError> {
    read_reply_at(stream, 0).await
}

async fn read_reply_at(stream: &mut Stream, depth: usize) -> Result<Reply, DomainError> {
    if depth > 8 {
        return Err(unavailable("Redis response nesting exceeds limit"));
    }
    let header = line(stream).await?;
    match header.first() {
        Some(b'+') => Ok(Reply::Status(
            String::from_utf8(header[1..].to_vec())
                .map_err(|_| unavailable("Redis response is not UTF-8"))?,
        )),
        Some(b'-') => {
            // Upstream error text never leaves this adapter.
            Err(unavailable("Redis command failed"))
        }
        Some(b':') => std::str::from_utf8(&header[1..])
            .ok()
            .and_then(|value| value.parse::<i64>().ok())
            .map(Reply::Integer)
            .ok_or_else(|| unavailable("Redis integer response is invalid")),
        Some(b'$') => {
            let length = std::str::from_utf8(&header[1..])
                .ok()
                .and_then(|value| value.parse::<i64>().ok())
                .ok_or_else(|| unavailable("Redis response length is invalid"))?;
            if length == -1 {
                return Ok(Reply::Nil);
            }
            let length = usize::try_from(length)
                .ok()
                .filter(|length| *length <= MAX_VALUE_BYTES)
                .ok_or_else(|| unavailable("Redis response exceeds limit"))?;
            let mut bytes = vec![0; length + 2];
            stream
                .read_exact(&mut bytes)
                .await
                .map_err(|_| unavailable("Redis response is incomplete"))?;
            if &bytes[length..] != b"\r\n" {
                return Err(unavailable("Redis response framing is invalid"));
            }
            bytes.truncate(length);
            String::from_utf8(bytes)
                .map(Reply::Bulk)
                .map_err(|_| unavailable("Redis value must be UTF-8"))
        }
        Some(b'*') => {
            let count = std::str::from_utf8(&header[1..])
                .ok()
                .and_then(|value| value.parse::<i64>().ok())
                .ok_or_else(|| unavailable("Redis array length is invalid"))?;
            if count == -1 {
                return Ok(Reply::Nil);
            }
            let count = usize::try_from(count)
                .ok()
                .filter(|count| *count <= MAX_ARRAY_ITEMS)
                .ok_or_else(|| unavailable("Redis array exceeds limit"))?;
            let mut items = Vec::with_capacity(count);
            for _ in 0..count {
                items.push(Box::pin(read_reply_at(stream, depth + 1)).await?);
            }
            Ok(Reply::Array(items))
        }
        _ => Err(unavailable("Redis response type is not allowed")),
    }
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ClientIdentity {
    certificate_chain_pem: String,
    private_key_pem: String,
}

async fn open(
    connection: &RedisConnection,
    credential_ref: &str,
    provider: Arc<dyn CredentialProvider>,
) -> Result<(Stream, String, String), DomainError> {
    let response = provider
        .execute_with_credential(
            &CredentialRef::new(credential_ref),
            OutboundRequest {
                workspace_id: None,
                operation: "resolve_secret".into(),
                target: String::new(),
                params: BTreeMap::from([("mode".into(), "raw".into())]),
            },
        )
        .await?;
    let secret = response.body["secret"]
        .as_str()
        .filter(|s| response.status == 200 && s.len() <= 4096)
        .ok_or_else(|| unavailable("Redis credential resolution failed"))?
        .to_string();
    let (username, password) = secret
        .split_once(':')
        .filter(|(u, p)| !u.is_empty() && !p.is_empty())
        .ok_or_else(|| {
            DomainError::validation("Redis credential must contain ACL username:password")
        })?;
    let password = password.to_string();
    // Fail on invalid configured trust/identity before connecting to any hop.
    // Material is resolved on each invocation; no stale identity cache survives rotation.
    let tls = if connection.tls {
        Some(tls_config(connection, provider.as_ref()).await?)
    } else {
        None
    };
    let stream = ConnectionDialer::with_provider(provider.clone())
        .connect(&connection.endpoint, &connection.route)
        .await?;
    let mut stream: Stream = if let Some(config) = tls {
        let name = rustls::pki_types::ServerName::try_from(connection.endpoint.host.clone())
            .map_err(|_| DomainError::validation("Redis TLS host is invalid"))?;
        Box::new(
            tokio_rustls::TlsConnector::from(Arc::new(config))
                .connect(name, stream)
                .await
                .map_err(|_| {
                    unavailable("Redis TLS handshake or certificate verification failed")
                })?,
        )
    } else {
        Box::new(stream)
    };
    write_command(
        &mut stream,
        &[b"AUTH", username.as_bytes(), password.as_bytes()],
    )
    .await?;
    expect_ok(&mut stream).await?;
    if connection.database != 0 {
        write_command(
            &mut stream,
            &[b"SELECT", connection.database.to_string().as_bytes()],
        )
        .await?;
        expect_ok(&mut stream).await?;
    }
    Ok((stream, secret, password))
}

fn certificate_chain(material: &str) -> Result<Vec<CertificateDer<'static>>, DomainError> {
    if material.len() > MAX_TLS_MATERIAL_BYTES {
        return Err(DomainError::validation(
            "Redis TLS certificate bundle exceeds limit",
        ));
    }
    let certs = CertificateDer::pem_slice_iter(material.as_bytes())
        .take(17)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| DomainError::validation("Redis TLS certificate bundle is invalid"))?;
    if certs.is_empty() || certs.len() > 16 {
        return Err(DomainError::validation(
            "Redis TLS bundle requires one to sixteen certificates",
        ));
    }
    Ok(certs)
}

async fn tls_config(
    connection: &RedisConnection,
    provider: &dyn CredentialProvider,
) -> Result<rustls::ClientConfig, DomainError> {
    let roots = if let Some(reference) = &connection.tls_ca_ref {
        let material = resolve_tls_material(provider, reference, "tls_ca").await?;
        let mut roots = rustls::RootCertStore::empty();
        for cert in certificate_chain(&material)? {
            roots
                .add(cert)
                .map_err(|_| DomainError::validation("Redis TLS CA bundle is invalid"))?;
        }
        roots
    } else {
        rustls::RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned())
    };
    let builder = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(|_| DomainError::internal())?
    .with_root_certificates(roots);
    if let Some(reference) = &connection.tls_client_identity_ref {
        let material = resolve_tls_material(provider, reference, "tls_identity").await?;
        let identity: ClientIdentity = serde_json::from_str(&material)
            .map_err(|_| DomainError::validation("Redis TLS client identity is invalid"))?;
        let chain = certificate_chain(&identity.certificate_chain_pem)?;
        if identity.private_key_pem.len() > 16_384 {
            return Err(DomainError::validation(
                "Redis TLS private key exceeds limit",
            ));
        }
        let mut keys = PrivateKeyDer::pem_slice_iter(identity.private_key_pem.as_bytes());
        let key = keys
            .next()
            .transpose()
            .map_err(|_| DomainError::validation("Redis TLS private key is invalid"))?
            .ok_or_else(|| DomainError::validation("Redis TLS private key is missing"))?;
        if keys.next().is_some() {
            return Err(DomainError::validation(
                "Redis TLS identity requires exactly one private key",
            ));
        }
        builder.with_client_auth_cert(chain, key).map_err(|_| {
            DomainError::validation("Redis TLS certificate and private key do not match")
        })
    } else {
        Ok(builder.with_no_client_auth())
    }
}

async fn resolve_tls_material(
    provider: &dyn CredentialProvider,
    reference: &str,
    format: &str,
) -> Result<String, DomainError> {
    let response = provider
        .execute_with_credential(
            &CredentialRef::new(reference),
            OutboundRequest {
                workspace_id: None,
                operation: "resolve_secret".into(),
                target: String::new(),
                params: BTreeMap::from([
                    ("mode".into(), "raw".into()),
                    ("credential_format".into(), format.into()),
                ]),
            },
        )
        .await
        .map_err(|_| unavailable("Redis TLS credential resolution failed"))?;
    response.body["secret"]
        .as_str()
        .filter(|value| {
            response.status == 200 && !value.is_empty() && value.len() <= MAX_TLS_MATERIAL_BYTES
        })
        .map(str::to_owned)
        .ok_or_else(|| unavailable("Redis TLS credential material is missing or exceeds limit"))
}

async fn write_command(stream: &mut Stream, args: &[&[u8]]) -> Result<(), DomainError> {
    let mut frame = format!("*{}\r\n", args.len()).into_bytes();
    for arg in args {
        frame.extend_from_slice(format!("${}\r\n", arg.len()).as_bytes());
        frame.extend_from_slice(arg);
        frame.extend_from_slice(b"\r\n");
    }
    stream
        .write_all(&frame)
        .await
        .map_err(|_| unavailable("Redis request failed"))?;
    stream
        .flush()
        .await
        .map_err(|_| unavailable("Redis request failed"))
}

async fn line(stream: &mut Stream) -> Result<Vec<u8>, DomainError> {
    let mut header = Vec::new();
    while !header.ends_with(b"\r\n") {
        if header.len() >= 128 {
            return Err(unavailable("Redis response header exceeds limit"));
        }
        header.push(
            stream
                .read_u8()
                .await
                .map_err(|_| unavailable("Redis response failed"))?,
        );
    }
    header.truncate(header.len() - 2);
    Ok(header)
}
async fn expect_ok(stream: &mut Stream) -> Result<(), DomainError> {
    if line(stream).await? != b"+OK" {
        return Err(unavailable(
            "Redis authentication or database selection failed",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{Reply, reply_json, validate_command};

    fn args(values: &[&str]) -> Vec<String> {
        values.iter().map(|value| (*value).to_string()).collect()
    }

    #[test]
    fn accepts_any_bounded_command_array() {
        assert_eq!(validate_command(&args(&["SET", "k", "v"])).unwrap(), "SET");
        assert_eq!(validate_command(&args(&["get", "k"])).unwrap(), "GET");
        assert_eq!(validate_command(&args(&["FLUSHALL"])).unwrap(), "FLUSHALL");
        assert_eq!(
            validate_command(&args(&["EVAL", "return 1", "0"])).unwrap(),
            "EVAL"
        );
    }

    #[test]
    fn rejects_empty_oversized_or_invalid_commands() {
        assert!(validate_command(&[]).is_err());
        assert!(validate_command(&args(&["SET", ""])).is_err());
        assert!(validate_command(&args(&["SET", "k", &"v".repeat(20_000)])).is_err());
        assert!(validate_command(&args(&["BAD COMMAND"])).is_err());
        assert!(validate_command(&args(&["A"; 9])).is_err());
    }

    #[test]
    fn arrays_keep_their_shape() {
        let reply = Reply::Array(vec![Reply::Bulk("a".into()), Reply::Integer(2), Reply::Nil]);
        assert_eq!(reply_json(reply), serde_json::json!(["a", 2, null]));
    }
}
