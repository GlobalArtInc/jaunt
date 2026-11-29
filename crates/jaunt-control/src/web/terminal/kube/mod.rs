mod audit;
pub(crate) mod dial;
mod key;
pub(crate) mod listing;
mod open;
mod run;
mod serials;
mod target;
mod upgrade;

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use jaunt_proto::BoxFuture;
use jaunt_ssh::TunnelStream;
use tokio_util::sync::CancellationToken;

use crate::web::terminal::audit::DenialLog;

#[cfg(feature = "test-support")]
pub use self::dial::{KUBE_ALPN, KUBE_DIAL_TIMEOUT, KubeDial, KubeDialRefusal};
#[cfg(feature = "test-support")]
pub use self::key::SEED_LEN;
pub(crate) use self::key::{Seed, SeedSource};
pub(crate) use self::open::{terminal, ticket};
pub(crate) use self::serials::WebKubeSerials;

pub struct KubeGateRequest {
    pub cluster: String,
    pub client_addr: SocketAddr,
    pub shutdown: CancellationToken,
}

pub struct KubeGateLink {
    pub stream: Box<dyn TunnelStream>,
    pub session_id: String,
    pub serve: BoxFuture<'static, ()>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum KubeGateRefusal {
    #[error("no approved cluster has this name")]
    UnknownCluster,
    #[error("the client address is over its kubernetes stream limit")]
    AddressLimit,
    #[error("the cluster is over its stream limit")]
    ClusterLimit,
    #[error("the agent of the cluster is not connected")]
    NodeNotConnected,
    #[error("the agent of the cluster did not take the stream")]
    AgentUnavailable,
    #[error("control could not say where the cluster is")]
    ControlUnavailable,
}

pub trait KubeTerminalGate: Send + Sync + 'static {
    fn services_domain(&self) -> String;

    fn connect(
        &self,
        request: KubeGateRequest,
    ) -> BoxFuture<'_, Result<KubeGateLink, KubeGateRefusal>>;
}

pub(crate) struct KubeTerminals {
    gate: Mutex<Option<Arc<dyn KubeTerminalGate>>>,
    seeds: Mutex<SeedSource>,
    dial_timeout: Mutex<Duration>,
    upgrade_timeout: Mutex<Duration>,
    enabled: AtomicBool,
    pub(crate) listings: listing::Listings,
    pub(crate) denials: DenialLog,
}

impl Default for KubeTerminals {
    fn default() -> Self {
        KubeTerminals {
            gate: Mutex::new(None),
            seeds: Mutex::new(key::os_seeds()),
            dial_timeout: Mutex::new(dial::KUBE_DIAL_TIMEOUT),
            upgrade_timeout: Mutex::new(run::UPGRADE_TIMEOUT),
            enabled: AtomicBool::new(true),
            listings: listing::Listings::default(),
            denials: DenialLog::default(),
        }
    }
}

fn locked<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl KubeTerminals {
    pub(crate) fn install(&self, gate: Arc<dyn KubeTerminalGate>) {
        *locked(&self.gate) = Some(gate);
    }

    pub(crate) fn gate(&self) -> Option<Arc<dyn KubeTerminalGate>> {
        locked(&self.gate).clone()
    }

    pub(crate) fn new_seed(&self) -> Option<Seed> {
        let source = Arc::clone(&*locked(&self.seeds));
        source()
    }

    pub(crate) fn dial_timeout(&self) -> Duration {
        *locked(&self.dial_timeout)
    }

    pub(crate) fn upgrade_timeout(&self) -> Duration {
        *locked(&self.upgrade_timeout)
    }

    pub(crate) fn switched_on(&self) -> bool {
        self.enabled.load(Ordering::Relaxed)
    }

    pub(crate) fn switch(&self, on: bool) {
        self.enabled.store(on, Ordering::Relaxed);
    }

    #[cfg(feature = "test-support")]
    pub(crate) fn use_seeds(&self, source: SeedSource) {
        *locked(&self.seeds) = source;
    }

    #[cfg(feature = "test-support")]
    pub(crate) fn set_dial_timeout(&self, bound: Duration) {
        *locked(&self.dial_timeout) = bound;
    }

    #[cfg(feature = "test-support")]
    pub(crate) fn set_upgrade_timeout(&self, bound: Duration) {
        *locked(&self.upgrade_timeout) = bound;
    }
}
