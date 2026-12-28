use std::{
    collections::HashMap,
    hash::Hash,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use tokio::time::Instant;
use veilway_domain::{AgentId, Application, ConnectorId, UserId};

const GATEWAY_LIMIT: usize = 256;
const USER_LIMIT: usize = 32;
const DEVICE_LIMIT: usize = 16;

pub(crate) struct ConnectionLimits {
    pub authentication: Duration,
    pub idle: Option<Duration>,
    pub lifetime: Option<Duration>,
    pub maximum: usize,
}

impl ConnectionLimits {
    pub(crate) fn for_application(app: &Application) -> Self {
        let value = |name: &str, default: u64, max: u64| {
            app.config[name].as_u64().unwrap_or(default).clamp(1, max)
        };
        let use_default_timeouts = app.type_id != crate::native_connection::ssh::TYPE;
        let timeout = |name: &str, default: u64, max: u64| {
            app.config[name]
                .as_u64()
                .or(use_default_timeouts.then_some(default))
                .map(|seconds| Duration::from_secs(seconds.clamp(1, max)))
        };
        Self {
            authentication: Duration::from_secs(value("connect_timeout_seconds", 10, 60)),
            idle: timeout("idle_timeout_seconds", 120, 3600),
            lifetime: timeout("session_timeout_seconds", 900, 28800),
            maximum: value("max_connections", 8, 64) as usize,
        }
    }
}

#[derive(Default)]
struct Usage {
    gateway: usize,
    users: HashMap<UserId, usize>,
    devices: HashMap<AgentId, usize>,
    applications: HashMap<ConnectorId, usize>,
}

#[derive(Clone, Default)]
pub(crate) struct ConnectionBudget {
    data: Arc<Mutex<Usage>>,
    postgres_startup: Arc<Mutex<Usage>>,
    commands: Arc<Mutex<CommandWindow>>,
}

#[derive(Default)]
struct CommandWindow {
    started: Option<Instant>,
    devices: HashMap<AgentId, u32>,
    applications: HashMap<ConnectorId, u32>,
    total: u32,
}

pub(crate) struct Permit {
    usage: Arc<Mutex<Usage>>,
    user: UserId,
    device: AgentId,
    application: ConnectorId,
}

impl ConnectionBudget {
    /// A one-second fixed window bounds both audit and protocol work.
    /// Count rejected commands too. Stop the offending connection at the cap.
    pub(crate) fn admit_command(&self, device: AgentId, app: ConnectorId) -> bool {
        let mut usage = self
            .commands
            .lock()
            .unwrap_or_else(|guard| guard.into_inner());
        if usage
            .started
            .is_none_or(|at| at.elapsed() >= Duration::from_secs(1))
        {
            *usage = CommandWindow {
                started: Some(Instant::now()),
                ..Default::default()
            };
        }
        if usage.total >= 2048
            || usage.devices.get(&device).copied().unwrap_or_default() >= 256
            || usage.applications.get(&app).copied().unwrap_or_default() >= 512
        {
            return false;
        }
        usage.total += 1;
        *usage.devices.entry(device).or_default() += 1;
        *usage.applications.entry(app).or_default() += 1;
        true
    }

    pub(crate) fn acquire(
        &self,
        user: UserId,
        device: AgentId,
        app: ConnectorId,
        limit: usize,
    ) -> Result<Permit, &'static str> {
        Self::reserve(
            &self.data,
            user,
            device,
            app,
            [GATEWAY_LIMIT, USER_LIMIT, DEVICE_LIMIT, limit],
        )
    }

    /// A bounded admission reserve keeps PostgreSQL CancelRequest available
    /// when the original session occupies the last relay slot.
    pub(crate) fn acquire_postgres_startup(
        &self,
        user: UserId,
        device: AgentId,
        app: ConnectorId,
    ) -> Result<Permit, &'static str> {
        Self::reserve(&self.postgres_startup, user, device, app, [32, 4, 2, 8])
    }

    fn reserve(
        pool: &Arc<Mutex<Usage>>,
        user: UserId,
        device: AgentId,
        app: ConnectorId,
        [gateway_limit, user_limit, device_limit, app_limit]: [usize; 4],
    ) -> Result<Permit, &'static str> {
        let mut usage = pool.lock().unwrap_or_else(|guard| guard.into_inner());
        if usage.gateway >= gateway_limit {
            return Err("gateway");
        }
        if usage.users.get(&user).copied().unwrap_or_default() >= user_limit {
            return Err("user");
        }
        if usage.devices.get(&device).copied().unwrap_or_default() >= device_limit {
            return Err("device");
        }
        if usage.applications.get(&app).copied().unwrap_or_default() >= app_limit {
            return Err("application");
        }
        usage.gateway += 1;
        *usage.users.entry(user).or_default() += 1;
        *usage.devices.entry(device).or_default() += 1;
        *usage.applications.entry(app).or_default() += 1;
        Ok(Permit {
            usage: pool.clone(),
            user,
            device,
            application: app,
        })
    }
}

fn release<K: Copy + Eq + Hash>(map: &mut HashMap<K, usize>, id: K) {
    if let Some(count) = map.get_mut(&id) {
        *count -= 1;
        if *count == 0 {
            map.remove(&id);
        }
    }
}

impl Drop for Permit {
    fn drop(&mut self) {
        let mut usage = self.usage.lock().unwrap_or_else(|guard| guard.into_inner());
        usage.gateway -= 1;
        release(&mut usage.users, self.user);
        release(&mut usage.devices, self.device);
        release(&mut usage.applications, self.application);
    }
}

pub(crate) struct IdleActivity {
    started: Instant,
    millis: AtomicU64,
}

impl IdleActivity {
    pub(crate) fn new(started: Instant) -> Self {
        Self {
            started,
            millis: 0.into(),
        }
    }

    pub(crate) fn touch(&self) {
        self.millis
            .store(self.started.elapsed().as_millis() as u64, Ordering::Relaxed);
    }

    pub(crate) async fn expired(&self, interval: Duration) {
        loop {
            let last = Duration::from_millis(self.millis.load(Ordering::Relaxed));
            let deadline = self.started + last + interval;
            if Instant::now() >= deadline {
                return;
            }
            tokio::time::sleep_until(deadline).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Barrier;

    #[test]
    fn concurrent_application_admission_never_exceeds_the_limit() {
        let budget = ConnectionBudget::default();
        let application = ConnectorId::new();
        let ready = Barrier::new(16);
        let entered = Barrier::new(16);
        std::thread::scope(|threads| {
            let attempts: Vec<_> = (0..16)
                .map(|_| {
                    threads.spawn(|| {
                        ready.wait();
                        let permit = budget.acquire(UserId::new(), AgentId::new(), application, 3);
                        entered.wait();
                        permit.is_ok()
                    })
                })
                .collect();
            let admitted = attempts
                .into_iter()
                .map(|task| task.join().unwrap())
                .filter(|admitted| *admitted)
                .count();
            assert_eq!(admitted, 3);
        });
        assert!(
            budget
                .acquire(UserId::new(), AgentId::new(), application, 1)
                .is_ok()
        );
    }

    #[test]
    fn each_budget_applies_across_applications_and_releases_on_drop() {
        let budget = ConnectionBudget::default();
        let user = UserId::new();
        let device = AgentId::new();
        let acquire = |user, device| budget.acquire(user, device, ConnectorId::new(), 1);
        let mut first_device: Vec<_> = (0..DEVICE_LIMIT)
            .map(|_| acquire(user, device).unwrap())
            .collect();
        assert_eq!(acquire(user, device).err(), Some("device"));
        first_device.pop();
        first_device.push(acquire(user, device).unwrap());

        let remaining_user_slots: Vec<_> = (DEVICE_LIMIT..USER_LIMIT)
            .map(|_| acquire(user, AgentId::new()).unwrap())
            .collect();
        assert_eq!(acquire(user, AgentId::new()).err(), Some("user"));

        let mut remaining_gateway_slots: Vec<_> = (USER_LIMIT..GATEWAY_LIMIT)
            .map(|_| acquire(UserId::new(), AgentId::new()).unwrap())
            .collect();
        assert_eq!(
            acquire(UserId::new(), AgentId::new()).err(),
            Some("gateway")
        );
        remaining_gateway_slots.pop();
        assert!(acquire(UserId::new(), AgentId::new()).is_ok());
        drop(remaining_user_slots);
        assert!(acquire(user, AgentId::new()).is_ok());
    }
}
