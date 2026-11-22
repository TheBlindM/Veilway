use veilway_domain::{Application, ConnectionRoute, CredentialData, DomainError, NetworkEndpoint};
use zeroize::Zeroizing;

use crate::{AppState, native_routing};

pub(super) struct Target {
    pub endpoint: NetworkEndpoint,
    pub database: Option<String>,
    pub tls: bool,
    pub ca_pem: Option<String>,
    pub route: ConnectionRoute,
}

pub(super) struct Identity {
    pub username: String,
    pub password: Zeroizing<String>,
}

pub(super) fn target(app: &Application) -> Result<Target, DomainError> {
    let binding = app
        .network_bindings
        .get("database")
        .ok_or_else(|| DomainError::validation("Connection target is missing"))?;
    let database = app.config["database"].as_str().filter(|s| !s.is_empty());
    if database.is_some_and(|name| name.contains('\0')) {
        return Err(DomainError::validation("Database name contains a NUL byte"));
    }
    Ok(Target {
        endpoint: NetworkEndpoint {
            host: binding.host.clone(),
            port: binding.port,
        },
        database: database.map(str::to_owned),
        route: native_routing::route(app)?,
        tls: app.config["tls"].as_bool().unwrap_or(true),
        ca_pem: app.config["tls_ca_pem"]
            .as_str()
            .filter(|s| !s.trim().is_empty())
            .map(str::to_owned),
    })
}

pub(super) async fn identity(state: &AppState, app: &Application) -> Result<Identity, DomainError> {
    let mut secrets = state.store.application_secret_material(app).await?;
    let Some(CredentialData::Password { username, password }) = secrets.remove("primary") else {
        return Err(DomainError::validation(
            "A database password credential is required",
        ));
    };
    let password = Zeroizing::new(password);
    let username = username
        .filter(|name| !name.is_empty() && !name.contains('\0'))
        .ok_or_else(|| DomainError::validation("A database credential username is required"))?;
    if password.contains('\0') {
        return Err(DomainError::validation(
            "Database password contains a NUL byte",
        ));
    }
    Ok(Identity { username, password })
}
