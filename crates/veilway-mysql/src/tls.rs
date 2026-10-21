use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
use sqlx::mysql::MySqlConnectOptions;
use std::{collections::BTreeMap, sync::Arc};
use veilway_credential::{CredentialProvider, CredentialRef, OutboundRequest};
use veilway_domain::DomainError;
use veilway_plugin::MysqlConnection;

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Identity {
    certificate_chain_pem: String,
    private_key_pem: String,
}

pub(super) async fn configure(
    mut options: MySqlConnectOptions,
    connection: &MysqlConnection,
    provider: &dyn CredentialProvider,
) -> Result<MySqlConnectOptions, DomainError> {
    if let Some(reference) = &connection.tls_ca_ref {
        let material = resolve(provider, reference, "tls_ca").await?;
        let mut roots = rustls::RootCertStore::empty();
        for certificate in certificates(&material)? {
            roots
                .add(certificate)
                .map_err(|_| DomainError::validation("MySQL CA certificate is invalid"))?;
        }
        // SQLx augments its public root set with this approved CA. This is not
        // an exclusive pin; hostname verification remains mandatory.
        options = options.ssl_ca_from_pem(material.into_bytes());
    }
    if let Some(reference) = &connection.tls_client_identity_ref {
        let material = resolve(provider, reference, "tls_identity").await?;
        let identity: Identity = serde_json::from_str(&material)
            .map_err(|_| DomainError::validation("MySQL TLS client identity is invalid"))?;
        let chain = certificates(&identity.certificate_chain_pem)?;
        if identity.private_key_pem.len() > 16_384 {
            return Err(DomainError::validation(
                "MySQL TLS private key exceeds limit",
            ));
        }
        let mut keys = PrivateKeyDer::pem_slice_iter(identity.private_key_pem.as_bytes());
        let key = keys
            .next()
            .transpose()
            .map_err(|_| DomainError::validation("MySQL TLS private key is invalid"))?
            .ok_or_else(|| DomainError::validation("MySQL TLS private key is missing"))?;
        if keys.next().is_some() {
            return Err(DomainError::validation(
                "MySQL TLS identity requires exactly one private key",
            ));
        }
        rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .map_err(|_| DomainError::internal())?
        .with_root_certificates(rustls::RootCertStore::empty())
        .with_client_auth_cert(chain, key)
        .map_err(|_| DomainError::validation("MySQL TLS certificate and key do not match"))?;
        options = options
            .ssl_client_cert_from_pem(identity.certificate_chain_pem)
            .ssl_client_key_from_pem(identity.private_key_pem);
    }
    Ok(options)
}
fn certificates(material: &str) -> Result<Vec<CertificateDer<'static>>, DomainError> {
    if material.len() > 65_536 {
        return Err(DomainError::validation(
            "MySQL TLS certificate bundle exceeds limit",
        ));
    }
    let chain = CertificateDer::pem_slice_iter(material.as_bytes())
        .take(17)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| DomainError::validation("MySQL TLS certificate bundle is invalid"))?;
    if chain.is_empty() || chain.len() > 16 {
        return Err(DomainError::validation(
            "MySQL TLS bundle requires one to sixteen certificates",
        ));
    }
    Ok(chain)
}
async fn resolve(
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
        .map_err(|_| super::unavailable("MySQL TLS credential resolution failed"))?;
    response.body["secret"]
        .as_str()
        .filter(|value| response.status == 200 && !value.is_empty() && value.len() <= 65_536)
        .map(str::to_owned)
        .ok_or_else(|| {
            super::unavailable("MySQL TLS credential material is missing or exceeds limit")
        })
}
