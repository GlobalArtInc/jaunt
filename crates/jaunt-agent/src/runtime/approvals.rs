use std::sync::Arc;
use std::time::Duration;

use jaunt_proto::{MAX_SERVICES_PER_AGENT, NodeServices, NodeServicesV2, ServiceKind};
use jaunt_tunnel::{BoxFuture, ClientEvent, ServiceName};
use tokio::sync::{Notify, broadcast, watch};
use tokio_util::sync::CancellationToken;

use super::directory::{ApprovedRevision, ApprovedService, ApprovedSettings, stream_kind};
use crate::run::api::{AgentApi, ApiError};
use crate::trust::{Sampler, spread};

pub const MAX_SERVICE_ID_LEN: usize = 128;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ApprovalTiming {
    pub every_min: Duration,
    pub every_max: Duration,
}

pub const APPROVAL_TIMING: ApprovalTiming = ApprovalTiming {
    every_min: Duration::from_secs(54),
    every_max: Duration::from_secs(66),
};

pub const SECOND_LIST_PROBE_EVERY: u32 = 10;

pub trait ApprovalSource: Send + Sync {
    fn read(&self) -> BoxFuture<'_, Result<NodeServicesV2, ApiError>>;
    fn read_v1(&self) -> BoxFuture<'_, Result<NodeServices, ApiError>>;
}

impl ApprovalSource for AgentApi {
    fn read(&self) -> BoxFuture<'_, Result<NodeServicesV2, ApiError>> {
        Box::pin(self.node_services_v2())
    }

    fn read_v1(&self) -> BoxFuture<'_, Result<NodeServices, ApiError>> {
        Box::pin(self.node_services())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Listed {
    V1(NodeServices),
    V2(NodeServicesV2),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ApprovalProblem {
    #[error("the control plane listed more than {MAX_SERVICES_PER_AGENT} approved services")]
    TooMany,
    #[error("the control plane listed a service id that is not an identifier")]
    Id,
    #[error("the control plane listed a service name that is not a DNS label")]
    Name,
}

fn is_service_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= MAX_SERVICE_ID_LEN
        && id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
}

fn approved_service(
    id: String,
    kind: ServiceKind,
    name: String,
    revision: Option<ApprovedRevision>,
) -> Result<ApprovedService, ApprovalProblem> {
    if !is_service_id(&id) {
        return Err(ApprovalProblem::Id);
    }
    Ok(ApprovedService {
        id,
        kind: stream_kind(kind),
        name: ServiceName::new(name).map_err(|_| ApprovalProblem::Name)?,
        revision,
    })
}

pub fn approved_of(listed: Listed) -> Result<Vec<ApprovedService>, ApprovalProblem> {
    match listed {
        Listed::V1(listed) => {
            if listed.services.len() > MAX_SERVICES_PER_AGENT {
                return Err(ApprovalProblem::TooMany);
            }
            listed
                .services
                .into_iter()
                .map(|service| approved_service(service.id, service.kind, service.name, None))
                .collect()
        }
        Listed::V2(listed) => {
            if listed.services.len() > MAX_SERVICES_PER_AGENT {
                return Err(ApprovalProblem::TooMany);
            }
            listed
                .services
                .into_iter()
                .map(|service| {
                    let revision = ApprovedRevision {
                        settings: ApprovedSettings::of(service.kind, &service.settings),
                        address: service.address,
                    };
                    approved_service(service.id, service.kind, service.name, Some(revision))
                })
                .collect()
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Wake {
    Connected,
    Announced,
    Periodic,
}

pub struct ApprovalPoller {
    pub source: Arc<dyn ApprovalSource>,
    pub approved: watch::Sender<Vec<ApprovedService>>,
    pub events: broadcast::Receiver<ClientEvent>,
    pub announced: Arc<Notify>,
    pub sample: Sampler,
    pub timing: ApprovalTiming,
}

impl ApprovalPoller {
    pub async fn run(mut self, stop: CancellationToken) {
        let mut served_by_control = true;
        let mut events_open = true;
        let mut versions = Versions::default();
        loop {
            let every = spread(
                self.timing.every_min,
                self.timing.every_max,
                (self.sample)(),
            );
            let periodic = async {
                if served_by_control {
                    tokio::time::sleep(every).await;
                } else {
                    std::future::pending::<()>().await;
                }
            };
            let wake = tokio::select! {
                () = stop.cancelled() => return,
                () = self.announced.notified() => Wake::Announced,
                () = periodic => Wake::Periodic,
                event = self.events.recv(), if events_open => match event {
                    Ok(ClientEvent::Connected) | Err(broadcast::error::RecvError::Lagged(_)) => {
                        Wake::Connected
                    }
                    Ok(ClientEvent::Disconnected { .. } | ClientEvent::ConnectFailed(_)) => continue,
                    Err(broadcast::error::RecvError::Closed) => {
                        events_open = false;
                        continue;
                    }
                },
            };
            if wake == Wake::Connected {
                served_by_control = true;
            }
            let read = tokio::select! {
                () = stop.cancelled() => return,
                read = versions.read(self.source.as_ref(), wake) => read,
            };
            match read {
                Ok(listed) => {
                    served_by_control = true;
                    match approved_of(listed) {
                        Ok(services) => self.publish(services),
                        Err(problem) => tracing::error!(
                            target: "jaunt::agent",
                            error = %problem,
                            "the control plane listed approved services that cannot be used; the previous set stays in use"
                        ),
                    }
                }
                Err(ApiError::Status {
                    status: 404 | 405, ..
                }) => {
                    if served_by_control {
                        tracing::info!(
                            target: "jaunt::agent",
                            "the control plane does not list the approved services of nodes; only SSH is served until the agent reconnects to a newer server"
                        );
                    }
                    served_by_control = false;
                    self.publish(Vec::new());
                }
                Err(ApiError::NodeRemoved) => {
                    tracing::error!(
                        target: "jaunt::agent",
                        "the server no longer knows this node (node_removed); no service is served"
                    );
                    self.publish(Vec::new());
                }
                Err(ApiError::Shutdown) => return,
                Err(error) => tracing::warn!(
                    target: "jaunt::agent",
                    error = %error,
                    "reading the approved services of this node failed; the previous set stays in use"
                ),
            }
        }
    }

    fn publish(&self, services: Vec<ApprovedService>) {
        self.approved.send_if_modified(|current| {
            if *current == services {
                return false;
            }
            *current = services;
            true
        });
    }
}

#[derive(Debug, Default)]
struct Versions {
    first_only: bool,
    periodic_reads: u32,
}

impl Versions {
    fn probes(&mut self, wake: Wake) -> bool {
        if !self.first_only {
            return true;
        }
        match wake {
            Wake::Connected => true,
            Wake::Announced => false,
            Wake::Periodic => {
                self.periodic_reads = self.periodic_reads.saturating_add(1);
                self.periodic_reads.is_multiple_of(SECOND_LIST_PROBE_EVERY)
            }
        }
    }

    async fn read(&mut self, source: &dyn ApprovalSource, wake: Wake) -> Result<Listed, ApiError> {
        if self.probes(wake) {
            match source.read().await {
                Err(ApiError::Status {
                    status: 404 | 405, ..
                }) => {
                    if !self.first_only {
                        self.first_only = true;
                        self.periodic_reads = 0;
                        tracing::warn!(
                            target: "jaunt::agent",
                            "the control plane serves no v2 list of approved services; enforcement of approved settings is OFF while the control plane serves no v2 list: the agent reads the older list and serves each approved service as its configuration declares it, and asks for the v2 list again at each connection and every tenth read"
                        );
                    }
                }
                read => {
                    if read.is_ok() && self.first_only {
                        self.first_only = false;
                        self.periodic_reads = 0;
                        tracing::info!(
                            target: "jaunt::agent",
                            "the control plane serves the v2 list of approved services again; enforcement of approved settings is on"
                        );
                    }
                    return read.map(Listed::V2);
                }
            }
        }
        source.read_v1().await.map(Listed::V1)
    }
}
