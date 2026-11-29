use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use jaunt_proto::{AnnouncedService, ServiceAnnouncement};
use tokio::sync::{mpsc, watch};
use tokio_util::sync::CancellationToken;

use crate::run::config::{self, AgentConfig, ConfigError, Reread};
use crate::runtime::directory::stream_kind;
use crate::runtime::handler::HandlerRegistry;

pub type ConfigReader = Arc<dyn Fn(&Path) -> Result<Reread, ConfigError> + Send + Sync>;

pub struct ReloadSource {
    pub path: PathBuf,
    pub started: AgentConfig,
    pub requests: mpsc::Receiver<()>,
}

pub struct ConfigReloader {
    pub path: PathBuf,
    pub started: AgentConfig,
    pub requests: mpsc::Receiver<()>,
    pub read: ConfigReader,
    pub handlers: Arc<HandlerRegistry>,
    pub desired: watch::Sender<Arc<ServiceAnnouncement>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Refusal {
    Missing,
    Empty,
    Unreadable,
    Parse,
    Invalid,
    Services,
    NeedsRestart,
    Task,
}

impl Refusal {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Missing => "missing",
            Self::Empty => "empty",
            Self::Unreadable => "unreadable",
            Self::Parse => "parse",
            Self::Invalid => "invalid",
            Self::Services => "services",
            Self::NeedsRestart => "needs_restart",
            Self::Task => "task",
        }
    }

    fn of(error: &ConfigError) -> Self {
        match error {
            ConfigError::Read { source, .. } if source.kind() == io::ErrorKind::NotFound => {
                Self::Missing
            }
            ConfigError::Read { .. } => Self::Unreadable,
            ConfigError::Parse { .. } => Self::Parse,
            ConfigError::Services { .. } => Self::Services,
            ConfigError::StateDir { .. }
            | ConfigError::SshdAddr { .. }
            | ConfigError::SshdHostKey { .. }
            | ConfigError::Recording { .. } => Self::Invalid,
        }
    }
}

pub fn restart_fields(started: &AgentConfig, next: &AgentConfig) -> Vec<&'static str> {
    [
        ("state_dir", started.state_dir != next.state_dir),
        ("log_level", started.log_level != next.log_level),
        ("inner", started.inner != next.inner),
        ("recording", started.recording != next.recording),
        ("host_users", started.host_users != next.host_users),
        ("ssh.enabled", started.ssh.enabled != next.ssh.enabled),
        ("state", started.state != next.state),
    ]
    .into_iter()
    .filter_map(|(field, differs)| differs.then_some(field))
    .collect()
}

fn named(service: &AnnouncedService) -> String {
    format!("{}/{}", service.kind.as_str(), service.name)
}

fn same_service(one: &AnnouncedService, other: &AnnouncedService) -> bool {
    one.kind == other.kind && one.name == other.name
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Changes {
    pub added: Vec<String>,
    pub removed: Vec<String>,
    pub changed: Vec<String>,
}

impl Changes {
    pub fn is_empty(&self) -> bool {
        self.added.is_empty() && self.removed.is_empty() && self.changed.is_empty()
    }

    pub fn between(before: &ServiceAnnouncement, after: &ServiceAnnouncement) -> Self {
        let mut changes = Self::default();
        for service in &after.services {
            match before
                .services
                .iter()
                .find(|old| same_service(old, service))
            {
                None => changes.added.push(named(service)),
                Some(old) if old != service => changes.changed.push(named(service)),
                Some(_) => {}
            }
        }
        changes.removed = before
            .services
            .iter()
            .filter(|old| !after.services.iter().any(|new| same_service(old, new)))
            .map(named)
            .collect();
        changes
    }
}

impl ConfigReloader {
    pub async fn run(mut self, stop: CancellationToken) {
        loop {
            let requested = tokio::select! {
                biased;
                () = stop.cancelled() => return,
                requested = self.requests.recv() => requested,
            };
            if requested.is_none() {
                return;
            }
            while self.requests.try_recv().is_ok() {}
            let read = Arc::clone(&self.read);
            let path = self.path.clone();
            let reading = tokio::task::spawn_blocking(move || read(&path));
            let read = tokio::select! {
                biased;
                () = stop.cancelled() => return,
                read = reading => read,
            };
            match read {
                Ok(read) => self.apply(read),
                Err(error) => tracing::error!(
                    target: "jaunt::agent",
                    event = "agent.config.reload_failed",
                    reason = Refusal::Task.as_str(),
                    error = %error,
                    "the configuration was not reloaded; the services stay as they were"
                ),
            }
        }
    }

    pub fn apply(&self, read: Result<Reread, ConfigError>) {
        let current = Arc::clone(&self.desired.borrow());
        let next = match read {
            Ok(Reread::Config(next)) => *next,
            Ok(Reread::Blank) if current.services.is_empty() => AgentConfig::default(),
            Ok(Reread::Blank) => {
                tracing::error!(
                    target: "jaunt::agent",
                    event = "agent.config.reload_failed",
                    reason = Refusal::Empty.as_str(),
                    config = %self.path.display(),
                    "the configuration file holds nothing while services are in use; the services stay as they were: write services: [] to remove them all"
                );
                return;
            }
            Err(error) => {
                self.refused(&error);
                return;
            }
        };
        let mut unserved: Vec<&'static str> = Vec::new();
        for service in &next.services {
            let kind = service.kind.as_str();
            let running = current
                .services
                .iter()
                .any(|declared| declared.kind == service.kind);
            if !running
                && self.handlers.get(stream_kind(service.kind)).is_none()
                && !unserved.contains(&kind)
            {
                unserved.push(kind);
            }
        }
        if !unserved.is_empty() {
            tracing::error!(
                target: "jaunt::agent",
                event = "agent.config.reload_failed",
                reason = Refusal::NeedsRestart.as_str(),
                kinds = unserved.join(","),
                "the configuration declares a new service kind that this agent did not start a handler for; nothing was reloaded: restart the agent to apply it"
            );
            return;
        }
        let announcement = ServiceAnnouncement {
            ssh_enabled: current.ssh_enabled,
            services: next.services.clone(),
        };
        let changes = Changes::between(&current, &announcement);
        if !changes.is_empty() {
            self.desired.send_replace(Arc::new(announcement));
        }
        tracing::info!(
            target: "jaunt::agent",
            event = "agent.config.reloaded",
            added = changes.added.join(","),
            removed = changes.removed.join(","),
            changed = changes.changed.join(","),
            "reloaded the services of the configuration; new or changed services wait for an administrator, and a removed service takes no new connection while its open sessions run to their end"
        );
        let fields = restart_fields(&self.started, &next);
        if !fields.is_empty() {
            tracing::warn!(
                target: "jaunt::agent",
                event = "agent.config.restart_needed",
                fields = fields.join(","),
                "the configuration changed settings that apply only at a restart; they are not in use until the agent restarts"
            );
        }
    }

    fn refused(&self, error: &ConfigError) {
        let reason = Refusal::of(error);
        match error {
            ConfigError::Read { source, .. } => tracing::error!(
                target: "jaunt::agent",
                event = "agent.config.reload_failed",
                reason = reason.as_str(),
                config = %self.path.display(),
                error_kind = %source.kind(),
                "the configuration was not reloaded; the services stay as they were"
            ),
            ConfigError::Parse { location, .. } => tracing::error!(
                target: "jaunt::agent",
                event = "agent.config.reload_failed",
                reason = reason.as_str(),
                config = %self.path.display(),
                line = location.map(|(line, _)| line),
                column = location.map(|(_, column)| column),
                "the configuration was not reloaded; the services stay as they were"
            ),
            ConfigError::Services { .. }
            | ConfigError::StateDir { .. }
            | ConfigError::SshdAddr { .. }
            | ConfigError::SshdHostKey { .. }
            | ConfigError::Recording { .. } => tracing::error!(
                target: "jaunt::agent",
                event = "agent.config.reload_failed",
                reason = reason.as_str(),
                error = %error,
                "the configuration was not reloaded; the services stay as they were"
            ),
        }
    }
}

pub fn reader() -> ConfigReader {
    Arc::new(config::reread)
}

#[cfg(test)]
mod tests;
