use std::fmt;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use jaunt_ca::ClientSlot;
use jaunt_limits::Decision;
use jaunt_ssh::TunnelStream;
use jaunt_store::User;
use jaunt_tunnel::ServiceName;
use rustls::client::Resumption;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, RootCertStore};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::task::JoinHandle;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;
use tokio_util::sync::CancellationToken;

use super::key::WebKey;
use super::{KubeGateRefusal, KubeGateRequest, KubeTerminalGate};
use crate::cert_audit::{self, X509Issued};
use crate::control::Control;
use crate::principal::{self, Channel, Refusal};
use crate::user_cert::{self, CertOrigin};
use crate::web::terminal::WEB_CERTIFICATE_VALIDITY;
use crate::x509_cert;

pub const KUBE_DIAL_TIMEOUT: Duration = Duration::from_secs(10);
pub const KUBE_ALPN: &str = "http/1.1";
const WEB_ORIGIN: &str = "web";
const GATE_GRACE: Duration = Duration::from_secs(3);
const CLOSE_GRACE: Duration = Duration::from_secs(2);

pub(crate) struct DialRequest<'a> {
    pub(crate) user: &'a User,
    pub(crate) cluster: &'a str,
    pub(crate) client_addr: SocketAddr,
    pub(crate) shutdown: CancellationToken,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum KubeDialRefusal {
    #[error("the cluster name is not a service name")]
    InvalidCluster,
    #[error("the server cannot reach clusters for the browser")]
    NotConfigured,
    #[error("the user is revoked")]
    Revoked,
    #[error("the user asked for too many x509 certificates")]
    Limit { retry_after: Duration },
    #[error("the certificates for the cluster could not be issued")]
    Unavailable,
    #[error("the gate refused the stream: {0}")]
    Gate(KubeGateRefusal),
    #[error("the tls handshake with the cluster agent failed")]
    Tls,
    #[error("reaching the cluster agent took too long")]
    Timeout,
}

struct GateTask {
    task: Option<JoinHandle<()>>,
    token: CancellationToken,
}

impl GateTask {
    async fn finish(mut self) {
        let Some(mut task) = self.task.take() else {
            return;
        };
        if timeout(GATE_GRACE, &mut task).await.is_ok() {
            return;
        }
        self.token.cancel();
        if timeout(GATE_GRACE, &mut task).await.is_err() {
            tracing::warn!(target: "jaunt::web", "the gate side of a web kube connection did not end in time");
            task.abort();
        }
    }
}

impl Drop for GateTask {
    fn drop(&mut self) {
        self.token.cancel();
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

pub struct KubeDial {
    stream: TlsStream<Box<dyn TunnelStream>>,
    host: String,
    session_id: String,
    serial: i64,
    parent_serial: i64,
    valid_before: i64,
    gate: GateTask,
}

impl KubeDial {
    pub fn host(&self) -> &str {
        &self.host
    }

    pub fn session_id(&self) -> &str {
        &self.session_id
    }

    pub fn serial(&self) -> i64 {
        self.serial
    }

    pub fn parent_serial(&self) -> i64 {
        self.parent_serial
    }

    #[cfg_attr(not(feature = "test-support"), expect(dead_code))]
    pub fn valid_before(&self) -> i64 {
        self.valid_before
    }

    pub async fn close(self) {
        let KubeDial {
            mut stream, gate, ..
        } = self;
        let shutdown = std::future::poll_fn(|cx| Pin::new(&mut stream).poll_shutdown(cx));
        match timeout(CLOSE_GRACE, shutdown).await {
            Ok(Ok(())) => {}
            Ok(Err(error)) => {
                tracing::debug!(target: "jaunt::web", error = %error, "closing a web kube connection failed");
            }
            Err(_) => {
                tracing::debug!(target: "jaunt::web", "closing a web kube connection timed out");
            }
        }
        drop(stream);
        gate.finish().await;
    }
}

impl fmt::Debug for KubeDial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KubeDial")
            .field("host", &self.host)
            .field("session_id", &self.session_id)
            .field("serial", &self.serial)
            .field("parent_serial", &self.parent_serial)
            .field("valid_before", &self.valid_before)
            .finish_non_exhaustive()
    }
}

impl AsyncRead for KubeDial {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for KubeDial {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().stream).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_shutdown(cx)
    }
}

struct Identity {
    certificate_der: Vec<u8>,
    serial: i64,
    parent_serial: i64,
    valid_before: i64,
}

pub(crate) async fn dial(
    control: &Control,
    request: DialRequest<'_>,
) -> Result<KubeDial, KubeDialRefusal> {
    let DialRequest {
        user,
        cluster,
        client_addr,
        shutdown,
    } = request;
    if ServiceName::new(cluster).is_err() {
        return Err(KubeDialRefusal::InvalidCluster);
    }
    let gate = control
        .web
        .terminals
        .kube
        .gate()
        .ok_or(KubeDialRefusal::NotConfigured)?;
    let slot = control.user_x509().ok_or(KubeDialRefusal::NotConfigured)?;
    let host = format!("{cluster}.kube.{}", gate.services_domain());
    let name = ServerName::try_from(host.clone()).map_err(|_| {
        tracing::error!(target: "jaunt::web", "the services domain of the gate does not make a tls name");
        KubeDialRefusal::NotConfigured
    })?;
    match principal::refuse_revoked(control, &user.id, None, Channel::Certificate).await {
        Ok(()) => {}
        Err(Refusal::Revoked) => return Err(KubeDialRefusal::Revoked),
        Err(Refusal::Unavailable) => return Err(KubeDialRefusal::Unavailable),
    }
    if let Decision::Limited { retry_after } = control.x509_issuance.check(&user.id, control.tick())
    {
        return Err(KubeDialRefusal::Limit { retry_after });
    }
    let key = control
        .web
        .terminals
        .kube
        .new_seed()
        .and_then(|seed| WebKey::from_seed(&seed))
        .ok_or_else(|| {
            tracing::error!(target: "jaunt::web", "a key for a web kube connection could not be made");
            KubeDialRefusal::Unavailable
        })?;
    let identity = issue(control, user, &slot, &key, client_addr).await?;
    let config = client_config(control.internal_root_der(), identity.certificate_der, &key)?;
    drop(key);
    let token = shutdown.child_token();
    let cancel_unless_reached = token.clone().drop_guard();
    let gate_request = KubeGateRequest {
        cluster: cluster.to_owned(),
        client_addr,
        shutdown: token.clone(),
    };
    let bound = control.web.terminals.kube.dial_timeout();
    let reached = timeout(
        bound,
        connect(gate.as_ref(), gate_request, token, config, name),
    )
    .await
    .map_err(|_| {
        tracing::warn!(target: "jaunt::web", cluster = %cluster, "reaching a cluster agent for the browser timed out");
        KubeDialRefusal::Timeout
    })??;
    cancel_unless_reached.disarm();
    let (stream, session_id, task) = reached;
    Ok(KubeDial {
        stream,
        host,
        session_id,
        serial: identity.serial,
        parent_serial: identity.parent_serial,
        valid_before: identity.valid_before,
        gate: task,
    })
}

async fn issue(
    control: &Control,
    user: &User,
    slot: &ClientSlot,
    key: &WebKey,
    client_addr: SocketAddr,
) -> Result<Identity, KubeDialRefusal> {
    let now = control.now().ok_or_else(|| {
        tracing::error!(target: "jaunt::web", "the clock is before the unix epoch");
        KubeDialRefusal::Unavailable
    })?;
    let parent = user_cert::issue(
        control,
        user,
        key.ssh_public(),
        WEB_CERTIFICATE_VALIDITY,
        CertOrigin::Web,
        now,
    )
    .await
    .map_err(|_| KubeDialRefusal::Unavailable)?;
    control.web.terminals.note_issued(&parent.line);
    let parent = control
        .store
        .certificates()
        .get(parent.serial)
        .await
        .map_err(|err| {
            tracing::error!(target: "jaunt::web", error = %err, "loading the web certificate failed");
            KubeDialRefusal::Unavailable
        })?
        .ok_or_else(|| {
            tracing::error!(target: "jaunt::web", "the web certificate just issued is missing");
            KubeDialRefusal::Unavailable
        })?;
    let child = x509_cert::issue_for_parent(control, user, &parent, slot, key.subject(), now)
        .await
        .map_err(|refused| {
            tracing::error!(target: "jaunt::web", refused = ?refused, "the x509 certificate for a web kube connection was not issued");
            KubeDialRefusal::Unavailable
        })?;
    let client_ip = client_addr.ip().to_string();
    cert_audit::x509_issued(&X509Issued {
        user_id: &user.id,
        serial: child.serial,
        parent_serial: child.parent_serial,
        valid_before: child.valid_before,
        client_addr: Some(&client_ip),
        origin: Some(WEB_ORIGIN),
    });
    control
        .web
        .kube_serials
        .register(&user.id, child.serial, control.tick());
    Ok(Identity {
        certificate_der: child.certificate_der,
        serial: child.serial,
        parent_serial: child.parent_serial,
        valid_before: child.valid_before,
    })
}

fn client_config(
    root_der: &[u8],
    certificate_der: Vec<u8>,
    key: &WebKey,
) -> Result<Arc<ClientConfig>, KubeDialRefusal> {
    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from(root_der.to_vec()))
        .map_err(|err| {
            tracing::error!(target: "jaunt::web", error = %err, "the internal root cannot verify a cluster agent");
            KubeDialRefusal::Unavailable
        })?;
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut config = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|err| {
            tracing::error!(target: "jaunt::web", error = %err, "the tls client for a cluster agent cannot be built");
            KubeDialRefusal::Unavailable
        })?
        .with_root_certificates(roots)
        .with_client_auth_cert(
            vec![CertificateDer::from(certificate_der)],
            key.private_der(),
        )
        .map_err(|err| {
            tracing::error!(target: "jaunt::web", error = %err, "the x509 certificate cannot be used as a tls client");
            KubeDialRefusal::Unavailable
        })?;
    config.alpn_protocols = vec![KUBE_ALPN.as_bytes().to_vec()];
    config.resumption = Resumption::disabled();
    Ok(Arc::new(config))
}

async fn connect(
    gate: &dyn KubeTerminalGate,
    request: KubeGateRequest,
    token: CancellationToken,
    config: Arc<ClientConfig>,
    name: ServerName<'static>,
) -> Result<(TlsStream<Box<dyn TunnelStream>>, String, GateTask), KubeDialRefusal> {
    let cluster = request.cluster.clone();
    let link = gate.connect(request).await.map_err(KubeDialRefusal::Gate)?;
    let task = GateTask {
        task: Some(tokio::spawn(link.serve)),
        token,
    };
    let stream = TlsConnector::from(config)
        .connect(name, link.stream)
        .await
        .map_err(|error| {
            tracing::warn!(target: "jaunt::web", cluster = %cluster, error = %error, "the tls handshake with a cluster agent failed");
            KubeDialRefusal::Tls
        })?;
    if stream.get_ref().1.alpn_protocol() != Some(KUBE_ALPN.as_bytes()) {
        tracing::warn!(target: "jaunt::web", cluster = %cluster, "a cluster agent did not choose http/1.1");
        return Err(KubeDialRefusal::Tls);
    }
    Ok((stream, link.session_id, task))
}
