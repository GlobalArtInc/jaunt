pub(crate) mod api;
pub(crate) mod config;
pub mod logging;
pub(crate) mod reload;
mod renew;
pub(crate) mod services;
mod signals;
#[cfg(test)]
mod tests;

use std::env::{self, VarError};
use std::io;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use clap::Args;
use jaunt_host_users::HostUsersSection;
use jaunt_proto::ServiceAnnouncement;
use jaunt_ssh::{AgentLimits, InnerCa, InnerTarget, ObserverFactory, SshError};
use jaunt_tunnel::{
    BackoffPolicy, ClientError, ClientEvent, Keepalive, StreamKind, SwappableClientCert,
    TlsConfigError, TunnelClient, TunnelClientConfig, agent_client_config_swappable,
};
use rustls::pki_types::CertificateDer;
use tokio::sync::{Notify, broadcast, mpsc, watch};
use tokio_util::sync::CancellationToken;

use crate::AGENT_VERSION;
use crate::accounts::{
    ACCOUNT_TIMINGS, AccountParts, AccountService, AccountTimings, Availability,
    ControlCapabilities, Getent, HostUsersPaths, PasswdLookup, announce_capabilities,
};
use crate::clock::{Clock, SystemClock, format_utc, unix_secs};
use crate::db::DbHandler;
use crate::endpoint::{AgentEndpoint, EndpointError};
use crate::fsio::running_as_root;
use crate::kube::{
    ChildSessions, KUBE_LIMITS, KubeHandler, KubeParts, KubernetesUpstream, declares_kubernetes,
};
use crate::kube_state::args::ClusterArgs;
use crate::kube_state::{self, ClusterError};
use crate::recording::{RecordingParts, Recordings};
use crate::runtime::approvals::{APPROVAL_TIMING, ApprovalPoller, ApprovalTiming};
use crate::runtime::certs::{SERVICE_CERTIFICATE_BACKOFF, ServiceCertificates};
use crate::runtime::directory::{Approvals, ServiceDirectory};
use crate::runtime::events::{EventSink, SINK_LIMITS, follow_connections};
use crate::runtime::handler::{HandlerRegistry, NotAServiceKind, ServiceHandler};
use crate::runtime::limits::{SERVICE_LIMITS, ServiceLimits};
use crate::runtime::tcp::{TCP_LIMITS, TcpHandler};
use crate::runtime::x509::UserX509Trust;
use crate::runtime::{KindRouter, RuntimeParts, ServiceRuntime};
use crate::ssh::{self, ControlAuthority, InnerTargetError, SshService};
use crate::state::{DEFAULT_STATE_DIR, StateChanges, StateDir, StateError};
use crate::trust::{TRUST_TIMING, TrustLoader, TrustTiming, random_sampler};
use crate::verify::{self, VerifyError};
use api::{API_KEEPALIVE, AgentApi, ApiError};
use config::{ConfigError, InnerConfig, RecordingConfig};
use logging::LoggingError;
use reload::{ConfigReloader, ReloadSource};
use renew::{HOST_CA_RENEWAL_SPREAD, RENEWAL_BACKOFF, Renewer};
use services::{
    ANNOUNCE_TIMING, AnnounceTiming, AnnouncedSink, ControlServices, announce_services,
};
use signals::AgentSignals;

const DEFAULT_CONFIG: &str = "/etc/jaunt/agent.yaml";
const FILTER_VAR: &str = "RUST_LOG";
pub const SSH_STREAM_WINDOW: u32 = 1024 * 1024;
pub const SSH_CONNECTION_WINDOW: u32 = 16 * 1024 * 1024;

#[derive(Debug, Args)]
pub struct RunArgs {
    #[arg(long, value_name = "PATH", default_value = DEFAULT_CONFIG)]
    pub config: PathBuf,
    #[arg(long, value_name = "DIR")]
    pub state_dir: Option<PathBuf>,
    #[command(flatten)]
    pub cluster: ClusterArgs,
}

#[derive(Debug, thiserror::Error)]
pub enum RunError {
    #[error(transparent)]
    Config(#[from] ConfigError),
    #[error("the state directory must be an absolute path")]
    StateDirRelative,
    #[error("{FILTER_VAR} is not valid unicode")]
    FilterNotUnicode,
    #[error("cannot set up logging: {0}")]
    Logging(#[from] LoggingError),
    #[error("cannot start the async runtime: {0}")]
    Runtime(#[source] io::Error),
    #[error("cannot install the signal handlers: {0}")]
    Signals(#[source] io::Error),
    #[error(transparent)]
    State(#[from] StateError),
    #[error(
        "the stored node certificate does not belong to this enrollment ({0}); re-enroll with `jaunt-agent enroll --replace`"
    )]
    Identity(#[source] VerifyError),
    #[error("the stored agent endpoint is not usable: {0}")]
    Endpoint(#[source] EndpointError),
    #[error("the stored internal CA root is not usable: {0}")]
    Root(#[source] VerifyError),
    #[error("cannot build the TLS client configuration: {0}")]
    Tls(#[source] TlsConfigError),
    #[error("cannot set up the agent API client: {0}")]
    Api(#[source] ApiError),
    #[error("the local sshd cannot be used for SSH sessions: {0}")]
    InnerTarget(#[source] InnerTargetError),
    #[error("cannot create the inner CA: {0}")]
    InnerCa(#[source] SshError),
    #[error("cannot publish the inner CA for sshd: {0}")]
    InnerCaFile(#[source] StateError),
    #[error("the tunnel client stopped: {0}")]
    Tunnel(#[source] ClientError),
    #[error("the tunnel client task failed")]
    TunnelTask,
    #[error("cannot register a service handler: {0}")]
    Handlers(#[source] NotAServiceKind),
    #[error(transparent)]
    Cluster(#[from] ClusterError),
}

pub struct RunSettings {
    pub state_dir: PathBuf,
    pub inner: InnerConfig,
    pub ssh_limits: AgentLimits,
    pub recording: RecordingConfig,
    pub tunnel_backoff: BackoffPolicy,
    pub renewal_backoff: BackoffPolicy,
    pub host_ca_spread: Duration,
    pub trust: TrustTiming,
    pub api_keepalive: Keepalive,
    pub privileged: bool,
    pub host_users: HostUsersSection,
    pub host_users_paths: HostUsersPaths,
    pub accounts: AccountTimings,
    pub services: ServiceAnnouncement,
    pub announce_timing: AnnounceTiming,
    pub service_limits: ServiceLimits,
    pub service_certificate_backoff: BackoffPolicy,
    pub approval_timing: ApprovalTiming,
    pub kube_upstream: KubernetesUpstream,
    pub state_changes: Option<StateChanges>,
    pub reload: Option<ReloadSource>,
}

impl RunSettings {
    pub fn new(state_dir: PathBuf) -> Self {
        Self {
            state_dir,
            inner: InnerConfig::default(),
            ssh_limits: AgentLimits::default(),
            recording: RecordingConfig::default(),
            tunnel_backoff: BackoffPolicy::default(),
            renewal_backoff: RENEWAL_BACKOFF,
            host_ca_spread: HOST_CA_RENEWAL_SPREAD,
            trust: TRUST_TIMING,
            api_keepalive: API_KEEPALIVE,
            privileged: running_as_root(),
            host_users: HostUsersSection::default(),
            host_users_paths: HostUsersPaths::default(),
            accounts: ACCOUNT_TIMINGS,
            services: ServiceAnnouncement {
                ssh_enabled: true,
                services: Vec::new(),
            },
            announce_timing: ANNOUNCE_TIMING,
            service_limits: SERVICE_LIMITS,
            service_certificate_backoff: SERVICE_CERTIFICATE_BACKOFF,
            approval_timing: APPROVAL_TIMING,
            kube_upstream: KubernetesUpstream::default(),
            state_changes: None,
            reload: None,
        }
    }
}

pub struct RunEnv {
    pub clock: Arc<dyn Clock>,
    pub jitter: Box<dyn FnMut() -> f64 + Send + Sync>,
    pub passwd: Option<Arc<dyn PasswdLookup>>,
}

pub fn command(args: &RunArgs) -> ExitCode {
    crate::finish_on_stderr(run_command(args))
}

fn run_command(args: &RunArgs) -> Result<(), RunError> {
    let loaded = config::load_reporting(&args.config)?;
    let config = loaded.config;
    let started = config.clone();
    let backend = kube_state::args::select(&args.cluster, &config).map_err(ClusterError::from)?;
    let announcement = config.announcement();
    let state_dir = args
        .state_dir
        .clone()
        .or(config.state_dir)
        .unwrap_or_else(|| PathBuf::from(DEFAULT_STATE_DIR));
    if !state_dir.is_absolute() {
        return Err(RunError::StateDirRelative);
    }
    let env_filter = match env::var(FILTER_VAR) {
        Ok(spec) => Some(spec),
        Err(VarError::NotPresent) => None,
        Err(VarError::NotUnicode(_)) => return Err(RunError::FilterNotUnicode),
    };
    logging::init(logging::choose_filter(
        env_filter.as_deref(),
        config.log_level.as_deref(),
    ))?;
    if !loaded.file_found {
        tracing::warn!(
            target: "jaunt::agent",
            config = %args.config.display(),
            "the configuration file does not exist; running with the defaults: SSH enabled and no services"
        );
    }
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(RunError::Runtime)?;
    runtime.block_on(async {
        let signals = AgentSignals::install().map_err(RunError::Signals)?;
        let shutdown = CancellationToken::new();
        let (reload_requests, requests) = mpsc::channel(1);
        tokio::spawn(signals.follow(shutdown.clone(), reload_requests));
        let env = RunEnv {
            clock: Arc::new(SystemClock),
            jitter: Box::new(|| rand::random_range(0.0..=1.0)),
            passwd: None,
        };
        let settings = RunSettings {
            inner: config.inner,
            recording: config.recording,
            host_users: config.host_users,
            services: announcement,
            reload: Some(ReloadSource {
                path: args.config.clone(),
                started,
                requests,
            }),
            ..RunSettings::new(state_dir)
        };
        kube_state::serve(settings, env, shutdown, backend).await
    })
}

fn ssh_service(
    inner_ca: InnerCa,
    target: InnerTarget,
    api: Arc<AgentApi>,
    limits: AgentLimits,
    observers: Arc<dyn ObserverFactory>,
    accounts: AccountParts,
) -> SshService {
    SshService::new(
        Arc::new(inner_ca),
        target,
        Arc::new(ControlAuthority::new(api)),
        limits,
        observers,
    )
    .with_account_keeper(Arc::new(AccountService::new(accounts)))
}

pub(crate) fn service_handlers(
    clock: Arc<dyn Clock>,
    directory: watch::Receiver<Arc<ServiceDirectory>>,
) -> Result<HandlerRegistry, RunError> {
    let mut handlers = HandlerRegistry::default();
    handlers
        .register(
            StreamKind::Tcp,
            Arc::new(TcpHandler::new(clock.clone(), TCP_LIMITS, directory)),
        )
        .map_err(RunError::Handlers)?;
    handlers
        .register(StreamKind::Db, Arc::new(DbHandler::new(clock)))
        .map_err(RunError::Handlers)?;
    Ok(handlers)
}

pub async fn run(
    settings: RunSettings,
    env: RunEnv,
    shutdown: CancellationToken,
) -> Result<(), RunError> {
    let state = StateDir::open(&settings.state_dir, settings.privileged)?
        .with_changes(settings.state_changes.clone());
    let loaded = state.load()?;
    let record = loaded.record;
    if !verify::is_node_id(&record.node_id) {
        return Err(RunError::Identity(VerifyError::NodeId));
    }
    let validity =
        verify::node_identity(&loaded.x509_der, &record.node_id, loaded.tls_key.spki_der())
            .map_err(RunError::Identity)?;
    let endpoint = AgentEndpoint::parse(&record.agent_endpoint).map_err(RunError::Endpoint)?;
    let roots = verify::root_store(&loaded.ca_root_der).map_err(RunError::Root)?;
    let tls_spki = loaded.tls_key.spki_der().to_vec();
    let identity = Arc::new(
        SwappableClientCert::new(
            vec![CertificateDer::from(loaded.x509_der)],
            loaded.tls_key.rustls_key(),
        )
        .map_err(RunError::Tls)?,
    );
    drop(loaded.tls_key);
    let ssh_key = loaded.host_key.key_data().clone();
    drop(loaded.host_key);
    let target = InnerTarget {
        sshd_addr: settings.inner.sshd_addr,
        sshd_host_key: settings.inner.sshd_host_key.clone(),
    };
    if settings.services.ssh_enabled {
        ssh::check_inner_target(&target).map_err(RunError::InnerTarget)?;
    }
    let inner_ca = InnerCa::generate().map_err(RunError::InnerCa)?;
    let inner_ca_line = inner_ca.public_openssh().map_err(RunError::InnerCa)?;
    state
        .store_inner_ca(&inner_ca_line)
        .map_err(RunError::InnerCaFile)?;
    let tls =
        Arc::new(agent_client_config_swappable(roots, identity.clone()).map_err(RunError::Tls)?);
    let stop = shutdown.child_token();
    let api_stop = CancellationToken::new();
    let _api_stop_on_drop = api_stop.clone().drop_guard();
    let api = Arc::new(
        AgentApi::new(&tls, &endpoint, settings.api_keepalive, api_stop.clone())
            .map_err(RunError::Api)?,
    );
    let mut tunnel_config = tunnel_config(tls, &endpoint, settings.tunnel_backoff);
    let max_uploads =
        usize::try_from(tunnel_config.options.max_concurrent_streams).unwrap_or(usize::MAX);
    let recordings = Recordings::new(RecordingParts {
        node_id: record.node_id.clone(),
        limits: settings.recording.limits(max_uploads),
        transport: api.clone(),
        clock: env.clock.clone(),
        jitter: Arc::new(|| rand::random_range(0.0..=1.0)),
        cast_clocks: RecordingParts::system_cast_clocks(),
    });
    let passwd = env
        .passwd
        .unwrap_or_else(|| Arc::new(Getent::system(settings.accounts.lookup)));
    let availability = Arc::new(Availability::new(
        &settings.host_users,
        settings.host_users_paths.clone(),
    ));
    let service = Arc::new(ssh_service(
        inner_ca,
        target,
        api.clone(),
        settings.ssh_limits,
        Arc::new(recordings.clone()),
        AccountParts {
            availability: availability.clone(),
            lookup: passwd,
            api: api.clone(),
            clock: env.clock.clone(),
            timings: settings.accounts,
        },
    ));
    match ssh::load_host_identity(&state, now_unix(env.clock.as_ref())) {
        Ok(host) => service.install_host_identity(host),
        Err(error) => tracing::error!(
            target: "jaunt::agent",
            error = %error,
            "cannot load the SSH host certificate; SSH sessions are refused until a renewal succeeds"
        ),
    }
    let events = tunnel_config.subscribe();
    let trust_events = tunnel_config.subscribe();
    let capability_events = tunnel_config.subscribe();
    let service_events = tunnel_config.subscribe();
    let approval_events = tunnel_config.subscribe();
    let audit_connections = tunnel_config.subscribe();
    let announced = Arc::new(Notify::new());
    let service_sink = Arc::new(AnnouncedSink {
        inner: Arc::new(ControlServices::new(
            api.clone(),
            settings.announce_timing.call_timeout,
        )),
        announced: announced.clone(),
    });
    let capabilities = Arc::new(ControlCapabilities::new(api.clone()));
    tracing::info!(
        target: "jaunt::agent",
        node_id = %record.node_id,
        name = %record.name,
        endpoint = %endpoint.as_str(),
        x509_not_after = %format_utc(validity.not_after),
        "starting the agent"
    );
    let reload = {
        let service = service.clone();
        let clock = env.clock.clone();
        Box::new(move |state: &StateDir| {
            service.reload_host_identity(state, now_unix(clock.as_ref()));
        })
    };
    let user_x509 = Arc::new(UserX509Trust::default());
    let certificates = Arc::new(ServiceCertificates::new(
        api.clone(),
        env.clock.clone(),
        random_sampler(),
        settings.service_certificate_backoff,
    ));
    let (desired, desired_changes) = watch::channel(Arc::new(settings.services.clone()));
    let audit_events = EventSink::new(
        api.clone(),
        env.clock.clone(),
        random_sampler(),
        SINK_LIMITS,
    );
    let (directory, directory_changes) = watch::channel(Arc::new(ServiceDirectory::default()));
    let mut handlers = service_handlers(env.clock.clone(), directory_changes.clone())?;
    let kube_wiring = KubeWiring {
        clock: env.clock.clone(),
        children: api.clone(),
        recordings: recordings.clone(),
        events: audit_events.clone(),
    };
    if let Some(kube) = kube_handler(&settings, kube_wiring)
        && let Err(error) = handlers.register(StreamKind::Kube, kube)
    {
        tracing::error!(target: "jaunt::agent", error = %error, "cannot register the Kubernetes handler");
    }
    let handlers = Arc::new(handlers);
    let (served, served_changes) = watch::channel(None);
    tunnel_config.follow_served_kinds(served_changes);
    let mut approvals = Approvals::new(
        desired_changes.clone(),
        handlers.clone(),
        directory,
        served,
        certificates.clone(),
    );
    let reloader = settings.reload.map(|source| ConfigReloader {
        path: source.path,
        started: source.started,
        requests: source.requests,
        read: reload::reader(),
        handlers: handlers.clone(),
        desired,
    });
    let (approved, mut approved_changes) = watch::channel(Vec::new());
    approvals.publish(&approved_changes.borrow_and_update());
    let poller = ApprovalPoller {
        source: api.clone(),
        approved,
        events: approval_events,
        announced,
        sample: random_sampler(),
        timing: settings.approval_timing,
    };
    let router = Arc::new(KindRouter {
        ssh: service.clone(),
        services: Arc::new(ServiceRuntime::new(RuntimeParts {
            control: api.clone(),
            clock: env.clock.clone(),
            user_x509: user_x509.clone(),
            certificates: certificates.clone(),
            handlers,
            directory: directory_changes,
            limits: settings.service_limits,
            events: audit_events.clone(),
        })),
    });
    let (host_ca, host_ca_changes) = watch::channel(None);
    let loader = TrustLoader {
        api: api.clone(),
        ssh: service.clone(),
        clock: env.clock.clone(),
        timing: settings.trust,
        events: Some(trust_events),
        sample: random_sampler(),
        host_ca,
        user_x509,
    };
    let renewer = Renewer {
        api,
        state,
        identity,
        record,
        ssh_key,
        tls_spki,
        root_der: loaded.ca_root_der,
        validity,
        clock: env.clock,
        jitter: env.jitter,
        backoff: settings.renewal_backoff,
        after_renewal: reload,
        host_ca: host_ca_changes,
        host_ca_spread: settings.host_ca_spread,
    };
    let following = tokio::spawn(approvals.follow(approved_changes, stop.child_token()));
    let polling = tokio::spawn(poller.run(stop.child_token()));
    let renewing = tokio::spawn(certificates.run(stop.child_token()));
    let following_connections = tokio::spawn(follow_connections(
        audit_connections,
        audit_events.clone(),
        api_stop.clone(),
    ));
    let sending_events = tokio::spawn(audit_events.run(api_stop.clone()));
    let trust = tokio::spawn(loader.run(stop.child_token()));
    let mut tunnel = tokio::spawn(TunnelClient::run(tunnel_config, router, stop.child_token()));
    let event_log = tokio::spawn(log_tunnel_events(events, stop.child_token()));
    let renewal = tokio::spawn(renewer.run(stop.child_token()));
    let announcer = tokio::spawn(announce_capabilities(
        availability,
        capabilities,
        capability_events,
        settings.accounts.announce_every,
        stop.child_token(),
    ));
    let service_announcer = tokio::spawn(announce_services(
        desired_changes,
        service_sink,
        service_events,
        settings.announce_timing,
        stop.child_token(),
    ));
    let reloading = reloader.map(|reloader| tokio::spawn(reloader.run(stop.child_token())));

    let outcome = tokio::select! {
        () = shutdown.cancelled() => None,
        joined = &mut tunnel => Some(joined),
    };
    recordings.begin_shutdown();
    stop.cancel();
    let tunnel_result = match outcome {
        Some(joined) => joined,
        None => tunnel.await,
    };
    recordings.drain().await;
    api_stop.cancel();
    match renewal.await {
        Ok(end) => {
            tracing::info!(target: "jaunt::agent", end = ?end, "certificate renewal stopped")
        }
        Err(error) => {
            tracing::error!(target: "jaunt::agent", error = %error, "the renewal task failed");
        }
    }
    match trust.await {
        Ok(end) => {
            tracing::info!(target: "jaunt::agent", end = ?end, "user CA trust loading stopped")
        }
        Err(error) => {
            tracing::error!(target: "jaunt::agent", error = %error, "the trust loading task failed");
        }
    }
    if let Err(error) = announcer.await {
        tracing::error!(target: "jaunt::agent", error = %error, "the capability announcement task failed");
    }
    if let Err(error) = service_announcer.await {
        tracing::error!(target: "jaunt::agent", error = %error, "the service announcement task failed");
    }
    if let Some(reloading) = reloading
        && let Err(error) = reloading.await
    {
        tracing::error!(target: "jaunt::agent", error = %error, "the configuration reload task failed");
    }
    if let Err(error) = event_log.await {
        tracing::error!(target: "jaunt::agent", error = %error, "the tunnel event task failed");
    }
    if let Err(error) = polling.await {
        tracing::error!(target: "jaunt::agent", error = %error, "the service approval reader failed");
    }
    if let Err(error) = following.await {
        tracing::error!(target: "jaunt::agent", error = %error, "the service approval task failed");
    }
    if let Err(error) = renewing.await {
        tracing::error!(target: "jaunt::agent", error = %error, "the service certificate task failed");
    }
    if let Err(error) = sending_events.await {
        tracing::error!(target: "jaunt::agent", error = %error, "the audit event task failed");
    }
    if let Err(error) = following_connections.await {
        tracing::error!(target: "jaunt::agent", error = %error, "the audit event connection task failed");
    }
    match tunnel_result {
        Ok(Ok(())) if shutdown.is_cancelled() => Ok(()),
        Ok(Ok(())) => Err(RunError::TunnelTask),
        Ok(Err(error)) => Err(RunError::Tunnel(error)),
        Err(_) => Err(RunError::TunnelTask),
    }
}

struct KubeWiring {
    clock: Arc<dyn Clock>,
    children: Arc<dyn ChildSessions>,
    recordings: Recordings,
    events: EventSink,
}

fn kube_handler(settings: &RunSettings, wiring: KubeWiring) -> Option<Arc<dyn ServiceHandler>> {
    if !declares_kubernetes(&settings.services) {
        return None;
    }
    let parts = KubeParts {
        upstream: &settings.kube_upstream,
        clock: wiring.clock,
        limits: KUBE_LIMITS,
        children: wiring.children,
        recordings: wiring.recordings,
        events: wiring.events,
    };
    match KubeHandler::new(parts) {
        Ok(handler) => Some(Arc::new(handler)),
        Err(error) => {
            tracing::error!(
                target: "jaunt::agent",
                error = %error,
                "the Kubernetes API server settings are not usable; Kubernetes connections are refused"
            );
            None
        }
    }
}

fn tunnel_config(
    tls: Arc<rustls::ClientConfig>,
    endpoint: &AgentEndpoint,
    backoff: BackoffPolicy,
) -> TunnelClientConfig {
    let mut config = TunnelClientConfig::new(
        tls,
        endpoint.as_str(),
        endpoint.server_name(),
        AGENT_VERSION,
    );
    config.backoff = backoff;
    config.options.stream_window = SSH_STREAM_WINDOW;
    config.options.connection_window = SSH_CONNECTION_WINDOW;
    config
}

fn now_unix(clock: &dyn Clock) -> u64 {
    u64::try_from(unix_secs(clock.now())).unwrap_or(0)
}

async fn log_tunnel_events(mut events: broadcast::Receiver<ClientEvent>, stop: CancellationToken) {
    loop {
        let event = tokio::select! {
            () = stop.cancelled() => return,
            event = events.recv() => event,
        };
        match event {
            Ok(ClientEvent::Connected) => {
                tracing::info!(target: "jaunt::agent", "the tunnel is connected");
            }
            Ok(ClientEvent::Disconnected { lasted }) => tracing::warn!(
                target: "jaunt::agent",
                lasted_secs = lasted.as_secs(),
                "the tunnel disconnected; reconnecting"
            ),
            Ok(ClientEvent::ConnectFailed(failure)) => tracing::warn!(
                target: "jaunt::agent",
                failure = ?failure,
                "connecting the tunnel failed; retrying"
            ),
            Err(broadcast::error::RecvError::Lagged(skipped)) => {
                tracing::debug!(target: "jaunt::agent", skipped, "tunnel events were skipped");
            }
            Err(broadcast::error::RecvError::Closed) => return,
        }
    }
}
