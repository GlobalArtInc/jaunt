use std::sync::Arc;

use jaunt_proto::{
    AnnouncedService, KubernetesSettings, PostgresSettings, ServiceAnnouncement, ServiceKind,
    ServiceSettings, TcpSettings,
};
use jaunt_tunnel::{ServedKinds, ServiceName, StreamKind};
use serde::Deserialize;
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;

use super::certs::ServiceCertificates;
use super::handler::HandlerRegistry;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApprovedSettings {
    Readable(ServiceSettings),
    Unreadable,
}

impl ApprovedSettings {
    pub fn of(kind: ServiceKind, value: &serde_json::Value) -> Self {
        let parsed = match kind {
            ServiceKind::Kubernetes => {
                KubernetesSettings::deserialize(value).map(ServiceSettings::Kubernetes)
            }
            ServiceKind::Postgres => {
                PostgresSettings::deserialize(value).map(ServiceSettings::Postgres)
            }
            ServiceKind::Tcp => TcpSettings::deserialize(value).map(ServiceSettings::Tcp),
        };
        parsed.map_or(Self::Unreadable, Self::Readable)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovedRevision {
    pub address: Option<String>,
    pub settings: ApprovedSettings,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovedService {
    pub id: String,
    pub kind: StreamKind,
    pub name: ServiceName,
    pub revision: Option<ApprovedRevision>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceEntry {
    pub service: ApprovedService,
    pub declared: Arc<AnnouncedService>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Withheld {
    pub service: ApprovedService,
    pub differs: Vec<&'static str>,
    pub config_address: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Decided {
    pub directory: ServiceDirectory,
    pub withheld: Vec<Withheld>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ServiceDirectory(Vec<ServiceEntry>);

pub const fn stream_kind(kind: ServiceKind) -> StreamKind {
    match kind {
        ServiceKind::Kubernetes => StreamKind::Kube,
        ServiceKind::Postgres => StreamKind::Db,
        ServiceKind::Tcp => StreamKind::Tcp,
    }
}

pub const fn service_kind(kind: StreamKind) -> Option<ServiceKind> {
    match kind {
        StreamKind::Kube => Some(ServiceKind::Kubernetes),
        StreamKind::Db => Some(ServiceKind::Postgres),
        StreamKind::Tcp => Some(ServiceKind::Tcp),
        StreamKind::Ssh => None,
    }
}

pub fn differences(declared: &AnnouncedService, approved: &ApprovedRevision) -> Vec<&'static str> {
    let mut differs = Vec::new();
    if declared.kind != ServiceKind::Kubernetes && declared.address != approved.address {
        differs.push("address");
    }
    match (declared.settings(), &approved.settings) {
        (Ok(config), ApprovedSettings::Readable(approved)) if config == *approved => {}
        (Ok(config), ApprovedSettings::Readable(approved)) => {
            let fields = setting_differences(&config, approved);
            if fields.is_empty() {
                differs.push("settings");
            } else {
                differs.extend(fields);
            }
        }
        (Err(_), _) | (_, ApprovedSettings::Unreadable) => differs.push("settings"),
    }
    differs
}

fn setting_differences(config: &ServiceSettings, approved: &ServiceSettings) -> Vec<&'static str> {
    let fields: Vec<(&'static str, bool)> = match (config, approved) {
        (ServiceSettings::Kubernetes(config), ServiceSettings::Kubernetes(approved)) => vec![
            ("api", config.api != approved.api),
            ("audit", config.audit != approved.audit),
        ],
        (ServiceSettings::Postgres(config), ServiceSettings::Postgres(approved)) => vec![
            ("tls.ca_file", config.tls.ca_file != approved.tls.ca_file),
            (
                "tls.server_name",
                config.tls.server_name != approved.tls.server_name,
            ),
            (
                "audit.queries",
                config.audit.queries != approved.audit.queries,
            ),
            (
                "audit.max_query_bytes",
                config.audit.max_query_bytes != approved.audit.max_query_bytes,
            ),
        ],
        (ServiceSettings::Tcp(config), ServiceSettings::Tcp(approved)) => vec![(
            "idle_timeout_secs",
            config.idle_timeout_secs != approved.idle_timeout_secs,
        )],
        _ => Vec::new(),
    };
    fields
        .into_iter()
        .filter_map(|(field, differs)| differs.then_some(field))
        .collect()
}

impl ServiceDirectory {
    pub fn decide(
        desired: &ServiceAnnouncement,
        approved: &[ApprovedService],
        served: &ServiceDirectory,
    ) -> Decided {
        let mut entries: Vec<ServiceEntry> = Vec::new();
        let mut withheld: Vec<Withheld> = Vec::new();
        let mut considered: Vec<&ApprovedService> = Vec::new();
        for service in approved {
            let declared = desired.services.iter().find(|declared| {
                stream_kind(declared.kind) == service.kind && declared.name == service.name.as_str()
            });
            let Some(declared) = declared else {
                tracing::debug!(
                    target: "jaunt::agent",
                    kind = service.kind.as_str(),
                    service = %service.name,
                    "an approved service is not in the configuration of this agent; it is not served"
                );
                continue;
            };
            let taken = considered.iter().any(|other| {
                other.id == service.id || (other.kind == service.kind && other.name == service.name)
            });
            if taken {
                tracing::warn!(
                    target: "jaunt::agent",
                    kind = service.kind.as_str(),
                    service = %service.name,
                    "the control plane approved the same service twice; only the first approval is served"
                );
                continue;
            }
            considered.push(service);
            let Some(revision) = &service.revision else {
                entries.push(ServiceEntry {
                    service: service.clone(),
                    declared: Arc::new(declared.clone()),
                });
                continue;
            };
            let differs = differences(declared, revision);
            if differs.is_empty() {
                entries.push(ServiceEntry {
                    service: service.clone(),
                    declared: Arc::new(declared.clone()),
                });
                continue;
            }
            let kept = served
                .find(service.kind, &service.name)
                .filter(|previous| differences(&previous.declared, revision).is_empty());
            match kept {
                Some(previous) => entries.push(ServiceEntry {
                    service: service.clone(),
                    declared: Arc::clone(&previous.declared),
                }),
                None => withheld.push(Withheld {
                    service: service.clone(),
                    differs,
                    config_address: declared.address.clone(),
                }),
            }
        }
        Decided {
            directory: Self(entries),
            withheld,
        }
    }

    pub fn find(&self, kind: StreamKind, name: &ServiceName) -> Option<&ServiceEntry> {
        self.0
            .iter()
            .find(|entry| entry.service.kind == kind && &entry.service.name == name)
    }

    pub fn contains_id(&self, id: &str) -> bool {
        self.0.iter().any(|entry| entry.service.id == id)
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn served_kinds(
        &self,
        ssh_enabled: bool,
        handlers: &HandlerRegistry,
    ) -> Option<ServedKinds> {
        let ssh = ssh_enabled.then_some(StreamKind::Ssh);
        let services = self
            .0
            .iter()
            .map(|entry| entry.service.kind)
            .filter(|kind| handlers.get(*kind).is_some());
        ServedKinds::new(ssh.into_iter().chain(services)).ok()
    }
}

pub struct Approvals {
    desired: watch::Receiver<Arc<ServiceAnnouncement>>,
    handlers: Arc<HandlerRegistry>,
    directory: watch::Sender<Arc<ServiceDirectory>>,
    served: watch::Sender<Option<ServedKinds>>,
    certificates: Arc<ServiceCertificates>,
    withheld: Vec<Withheld>,
}

impl Approvals {
    pub fn new(
        desired: watch::Receiver<Arc<ServiceAnnouncement>>,
        handlers: Arc<HandlerRegistry>,
        directory: watch::Sender<Arc<ServiceDirectory>>,
        served: watch::Sender<Option<ServedKinds>>,
        certificates: Arc<ServiceCertificates>,
    ) -> Self {
        Self {
            desired,
            handlers,
            directory,
            served,
            certificates,
            withheld: Vec::new(),
        }
    }

    pub fn publish(&mut self, approved: &[ApprovedService]) {
        let local = Arc::clone(&self.desired.borrow_and_update());
        let previous = Arc::clone(&self.directory.borrow());
        let decided = ServiceDirectory::decide(&local, approved, &previous);
        drop(previous);
        let withheld = decided.withheld.len();
        self.report(decided.withheld);
        let directory = Arc::new(decided.directory);
        let served = directory.served_kinds(local.ssh_enabled, &self.handlers);
        tracing::info!(
            target: "jaunt::agent",
            approved = directory.len(),
            withheld,
            served = ?served.as_ref().map(ServedKinds::as_slice),
            "the approved services of this node changed"
        );
        self.directory.send_if_modified(|current| {
            if **current == *directory {
                return false;
            }
            *current = Arc::clone(&directory);
            true
        });
        self.served.send_if_modified(|current| {
            if *current == served {
                return false;
            }
            *current = served;
            true
        });
        self.certificates
            .retain(|service| directory.contains_id(&service.id));
    }

    fn report(&mut self, withheld: Vec<Withheld>) {
        for held in withheld.iter().filter(|held| !self.withheld.contains(held)) {
            tracing::warn!(
                target: "jaunt::agent",
                event = "agent.service.unapproved_settings",
                kind = held.service.kind.as_str(),
                service = %held.service.name,
                service_id = held.service.id.as_str(),
                differs = held.differs.join(","),
                "the configuration of a service differs from its approved revision; the service is not served until an administrator approves the change or the configuration is set back to the approved one"
            );
            if held.differs.contains(&"address") {
                tracing::debug!(
                    target: "jaunt::agent",
                    kind = held.service.kind.as_str(),
                    service = %held.service.name,
                    approved_address = ?held.service.revision.as_ref().and_then(|revision| revision.address.as_deref()),
                    config_address = ?held.config_address.as_deref(),
                    "the address of a service differs from its approved revision"
                );
            }
        }
        self.withheld = withheld;
    }

    pub async fn follow(
        mut self,
        mut approvals: watch::Receiver<Vec<ApprovedService>>,
        stop: CancellationToken,
    ) {
        let mut desired_open = true;
        loop {
            tokio::select! {
                () = stop.cancelled() => return,
                changed = approvals.changed() => {
                    if changed.is_err() {
                        return;
                    }
                }
                changed = self.desired.changed(), if desired_open => {
                    if changed.is_err() {
                        desired_open = false;
                        continue;
                    }
                }
            }
            let current = approvals.borrow_and_update().clone();
            self.publish(&current);
        }
    }
}
