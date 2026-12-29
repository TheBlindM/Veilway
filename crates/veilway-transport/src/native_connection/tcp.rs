use async_trait::async_trait;
use tokio::{io::DuplexStream, time::Instant};
use veilway_connect::{ConnectionDialer, ConnectionStream};
use veilway_domain::{
    Application, ApplicationShareId, ApplicationType, DomainError, ErrorCode, Principal, UserId,
};

use crate::{
    AppState,
    connection_budget::{ConnectionBudget, Permit},
};

use super::{
    CancelRegistry,
    client_auth::ClientVerifier,
    mysql, postgres, redis,
    relay::{NoopObserver, WireObserver},
    upstream::Target,
};
use veilway_persistence::session_recording::ActivityEmitter;

pub(super) type Stream = Box<dyn ConnectionStream>;

pub(super) struct Upstream<'a> {
    pub state: &'a AppState,
    pub application: &'a Application,
    pub target: &'a Target,
    pub dialer: &'a ConnectionDialer,
}

pub(super) struct Startup<'a> {
    pub upstream: Upstream<'a>,
    pub principal: &'a Principal,
    pub verifier: &'a ClientVerifier,
    pub share: Option<ApplicationShareId>,
    pub cancellations: &'a CancelRegistry,
    pub budget: &'a ConnectionBudget,
    pub user_id: UserId,
    pub maximum: usize,
    pub relay_permit: &'a mut Option<Permit>,
    pub rejected_scope: &'a mut Option<&'static str>,
}

impl Startup<'_> {
    pub fn acquire_relay(&mut self) -> Result<(), DomainError> {
        *self.relay_permit = Some(
            self.budget
                .acquire(
                    self.user_id,
                    self.principal.agent_id,
                    self.upstream.application.id,
                    self.maximum,
                )
                .map_err(|scope| {
                    *self.rejected_scope = Some(scope);
                    DomainError::new(ErrorCode::RateLimited, "Connection budget reached")
                })?,
        );
        Ok(())
    }
}

/// Owns the protocol handshake until the tunnel closes. Per-session state
/// includes the MySQL packet sequence and the PostgreSQL cancellation handle.
#[async_trait]
pub(super) trait Protocol: Send + Sync {
    fn declaration(&self) -> ApplicationType;

    fn name(&self) -> &'static str;

    fn parameters(&self) -> serde_json::Value;

    fn separate_startup_budget(&self) -> bool {
        false
    }

    fn cancelling(&self) -> bool {
        false
    }

    #[cfg(feature = "experimental-approval")]
    fn redis_forwarded_hello(&self) -> bool {
        false
    }

    async fn check(&self, upstream: Upstream<'_>) -> Result<(), DomainError>;

    /// A successful out-of-band request completes without a relay stream.
    async fn authenticate(
        &mut self,
        client: &mut DuplexStream,
        startup: Startup<'_>,
    ) -> Result<Option<Stream>, DomainError>;

    async fn accept(
        &mut self,
        client: &mut DuplexStream,
        upstream: &mut Stream,
        deadline: Instant,
    ) -> Result<(), &'static str>;

    async fn reject(&mut self, client: &mut DuplexStream, exhausted: bool, message: &str);

    fn create_observer(&self, emitter: ActivityEmitter) -> Box<dyn WireObserver> {
        let _ = emitter;
        Box::new(NoopObserver)
    }
}

pub(super) fn for_type(type_id: &str) -> Option<Box<dyn Protocol>> {
    match type_id {
        mysql::TYPE => Some(Box::new(mysql::MySql::default())),
        postgres::TYPE => Some(Box::new(postgres::Postgres::default())),
        redis::TYPE => Some(Box::new(redis::Redis::default())),
        _ => None,
    }
}
