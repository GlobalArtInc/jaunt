use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, Instant};

use jaunt_limits::{ClientKey, ConcurrencyGuard, ConcurrencyLimiter, DEFAULT_CAPACITY};
use jaunt_proto::{ControlPlane, KUBE_SESSION_ID_PREFIX, LocateServiceRequest, ServiceKind};
use jaunt_tunnel::{
    AgentRegistry, BoxFuture, H2Io, NodeId, OpenError, ServiceName, SessionId, StreamKind,
    StreamMeta,
};
use tokio::io::DuplexStream;
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;

use super::locate::{Located, LocationCache, MAX_CACHED_CLUSTERS};
use super::refusals::{StreamRefusal, StreamRefusals};
use super::splice::{Ledger, splice};
use super::{Gauge, GaugeGuard, Held, close_quietly};
use crate::audit::{self, KubeStream};
use crate::entry::{ClassConnection, ClassHandler, EntryClass, EntryIo};
use crate::route::{CONTROL_TIMEOUT, OPEN_TIMEOUT};

const MAX_TRACKED_CLUSTERS: usize = 4096;
const SESSION_ID_BYTES: usize = 16;
const IN_PROCESS_BUFFER: usize = 64 * 1024;

pub type InProcessKubeServe = Pin<Box<dyn Future<Output = ()> + Send>>;

pub struct InProcessKube {
    pub cluster: String,
    pub client_addr: SocketAddr,
    pub shutdown: CancellationToken,
}

pub struct InProcessKubeConnection {
    pub stream: DuplexStream,
    pub session_id: String,
    pub serve: InProcessKubeServe,
}

enum Halt {
    Shutdown,
    Refused(StreamRefusal),
}

struct Reached {
    io: H2Io,
    node: NodeId,
    session: String,
    address: Option<ConcurrencyGuard<ClientKey>>,
    cluster: ConcurrencyGuard<String>,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct KubeLimits {
    pub(crate) per_address: usize,
    pub(crate) per_cluster: usize,
    pub(crate) half_close_grace: Duration,
}

pub(crate) struct KubeGate {
    control: Arc<dyn ControlPlane>,
    registry: AgentRegistry,
    cache: LocationCache,
    per_address: ConcurrencyLimiter<ClientKey>,
    per_cluster: ConcurrencyLimiter<String>,
    refusals: StreamRefusals,
    streams: Gauge,
    half_close_grace: Duration,
}

impl KubeGate {
    pub(crate) fn new(
        control: Arc<dyn ControlPlane>,
        registry: AgentRegistry,
        limits: KubeLimits,
    ) -> Self {
        Self {
            control,
            registry,
            cache: LocationCache::new(MAX_CACHED_CLUSTERS, Arc::new(Instant::now)),
            per_address: ConcurrencyLimiter::new(limits.per_address, DEFAULT_CAPACITY),
            per_cluster: ConcurrencyLimiter::new(limits.per_cluster, MAX_TRACKED_CLUSTERS),
            refusals: StreamRefusals::new(),
            streams: Gauge::default(),
            half_close_grace: limits.half_close_grace,
        }
    }

    pub(crate) fn refused(&self, reason: StreamRefusal) -> u64 {
        self.refusals.refused(reason)
    }

    pub(super) fn stats(&self) -> Held {
        Held {
            streams: self.streams.current(),
            keys: self.per_address.tracked(),
            groups: self.per_cluster.tracked(),
        }
    }

    async fn serve(
        &self,
        connection: ClassConnection<Box<dyn EntryIo>>,
        shutdown: CancellationToken,
    ) {
        let ClassConnection {
            route,
            stream,
            stream_slot,
            ..
        } = connection;
        let _stream_slot = stream_slot;
        let EntryClass::Kube(cluster) = &route.class else {
            close_quietly(stream).await;
            return;
        };
        let reached = match self
            .reach(cluster, route.client_addr, route.local, &shutdown)
            .await
        {
            Ok(reached) => reached,
            Err(Halt::Shutdown) => return,
            Err(Halt::Refused(_)) => return close_quietly(stream).await,
        };
        let Reached {
            io,
            node,
            session,
            address: _address,
            cluster: _cluster,
        } = reached;
        let _open = self.streams.enter();
        let mut ledger = closing_ledger(route.client_addr, cluster.clone(), &node, session);
        splice(stream, io, &shutdown, self.half_close_grace, &mut ledger).await;
    }

    pub(crate) async fn connect_in_process(
        &self,
        request: InProcessKube,
    ) -> Result<InProcessKubeConnection, StreamRefusal> {
        let InProcessKube {
            cluster,
            client_addr,
            shutdown,
        } = request;
        let reached = match self.reach(&cluster, client_addr, false, &shutdown).await {
            Ok(reached) => reached,
            Err(Halt::Refused(reason)) => return Err(reason),
            Err(Halt::Shutdown) => return Err(StreamRefusal::AgentUnavailable),
        };
        let Reached {
            io,
            node,
            session,
            address,
            cluster: cluster_slot,
        } = reached;
        audit::kube_connected_in_process(&KubeStream {
            client_addr,
            cluster: &cluster,
            node_id: Some(node.as_str()),
            session_id: Some(&session),
        });
        let session_id = session.clone();
        let open = self.streams.enter();
        let ledger = closing_ledger(client_addr, cluster, &node, session);
        let (near, far) = tokio::io::duplex(IN_PROCESS_BUFFER);
        let grace = self.half_close_grace;
        let serve = carry_in_process(
            far,
            io,
            shutdown,
            grace,
            Slots {
                address,
                cluster: cluster_slot,
                open,
                ledger,
            },
        );
        Ok(InProcessKubeConnection {
            stream: near,
            session_id,
            serve: Box::pin(serve),
        })
    }

    async fn reach(
        &self,
        cluster: &str,
        client_addr: SocketAddr,
        local: bool,
        shutdown: &CancellationToken,
    ) -> Result<Reached, Halt> {
        let mut record = KubeStream {
            client_addr,
            cluster,
            node_id: None,
            session_id: None,
        };
        let address = if local {
            None
        } else {
            let Ok(address) = self
                .per_address
                .try_acquire(ClientKey::of(client_addr.ip()))
            else {
                return Err(self.refuse(&record, StreamRefusal::AddressLimit));
            };
            Some(address)
        };
        let located = tokio::select! {
            biased;
            () = shutdown.cancelled() => return Err(Halt::Shutdown),
            located = self.cache.locate(cluster, || self.fetch(cluster)) => located,
        };
        let node = match located {
            Located::Node(node) => node,
            Located::Unknown => return Err(self.refuse(&record, StreamRefusal::UnknownCluster)),
            Located::Unavailable => {
                return Err(self.refuse(&record, StreamRefusal::ControlUnavailable));
            }
        };
        record.node_id = Some(node.as_str());
        let Ok(cluster_slot) = self.per_cluster.try_acquire(cluster.to_owned()) else {
            return Err(self.refuse(&record, StreamRefusal::ClusterLimit));
        };
        let session = kube_session_id();
        record.session_id = Some(session.as_str());
        let opened = tokio::select! {
            biased;
            () = shutdown.cancelled() => return Err(Halt::Shutdown),
            opened = self.open(&node, cluster, &session, client_addr) => opened,
        };
        match opened {
            Ok(io) => Ok(Reached {
                io,
                node,
                session,
                address,
                cluster: cluster_slot,
            }),
            Err(reason) => {
                if reason == StreamRefusal::NodeNotConnected {
                    self.cache.forget(cluster, &node);
                }
                Err(self.refuse(&record, reason))
            }
        }
    }

    async fn fetch(&self, cluster: &str) -> Located {
        let request = LocateServiceRequest {
            kind: ServiceKind::Kubernetes,
            name: cluster.to_owned(),
        };
        match timeout(CONTROL_TIMEOUT, self.control.locate_service(request)).await {
            Ok(Ok(Some(location))) => match NodeId::new(location.node_id) {
                Ok(node) if location.kind == ServiceKind::Kubernetes => Located::Node(node),
                Ok(_) | Err(_) => Located::Unavailable,
            },
            Ok(Ok(None)) => Located::Unknown,
            Ok(Err(_)) | Err(_) => Located::Unavailable,
        }
    }

    async fn open(
        &self,
        node: &NodeId,
        cluster: &str,
        session: &str,
        client: SocketAddr,
    ) -> Result<H2Io, StreamRefusal> {
        let meta = SessionId::new(session)
            .and_then(|session| {
                ServiceName::new(cluster).and_then(|service| {
                    StreamMeta::with_service(session, StreamKind::Kube, service, client.to_string())
                })
            })
            .map_err(|_| StreamRefusal::AgentUnavailable)?;
        match timeout(OPEN_TIMEOUT, self.registry.open_stream(node, &meta)).await {
            Ok(Ok(io)) => Ok(io),
            Ok(Err(error)) => Err(open_refusal(&error)),
            Err(_) => Err(StreamRefusal::AgentUnavailable),
        }
    }

    fn refuse(&self, record: &KubeStream<'_>, reason: StreamRefusal) -> Halt {
        if let Some(suppressed) = self.refusals.throttled(reason) {
            audit::kube_stream_refused(record, reason.as_str(), suppressed);
        }
        Halt::Refused(reason)
    }

    pub(crate) fn refuse_unnamed(&self) -> StreamRefusal {
        self.refusals.count(StreamRefusal::UnknownCluster);
        StreamRefusal::UnknownCluster
    }
}

struct Slots {
    address: Option<ConcurrencyGuard<ClientKey>>,
    cluster: ConcurrencyGuard<String>,
    open: GaugeGuard,
    ledger: Ledger,
}

async fn carry_in_process(
    client: DuplexStream,
    agent: H2Io,
    shutdown: CancellationToken,
    grace: Duration,
    slots: Slots,
) {
    let Slots {
        address,
        cluster,
        open,
        mut ledger,
    } = slots;
    splice(client, agent, &shutdown, grace, &mut ledger).await;
    drop(ledger);
    drop(open);
    drop(cluster);
    drop(address);
}

fn closing_ledger(
    client_addr: SocketAddr,
    cluster: String,
    node: &NodeId,
    session: String,
) -> Ledger {
    let node_id = node.as_str().to_owned();
    Ledger::new(move |carried| {
        let stream = KubeStream {
            client_addr,
            cluster: &cluster,
            node_id: Some(&node_id),
            session_id: Some(&session),
        };
        audit::kube_stream_closed(&stream, carried);
    })
}

pub(crate) fn open_refusal(error: &OpenError) -> StreamRefusal {
    match error {
        OpenError::NotConnected => StreamRefusal::NodeNotConnected,
        OpenError::Refused(400) => StreamRefusal::KindNotServed,
        OpenError::Refused(_)
        | OpenError::InvalidMetadata(_)
        | OpenError::AtCapacity
        | OpenError::Closed
        | OpenError::Timeout => StreamRefusal::AgentUnavailable,
    }
}

fn kube_session_id() -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let random: [u8; SESSION_ID_BYTES] = rand::random();
    let mut id = String::with_capacity(KUBE_SESSION_ID_PREFIX.len() + 2 * SESSION_ID_BYTES);
    id.push_str(KUBE_SESSION_ID_PREFIX);
    for byte in random {
        id.push(char::from(DIGITS[usize::from(byte >> 4)]));
        id.push(char::from(DIGITS[usize::from(byte & 0x0f)]));
    }
    id
}

pub(crate) struct KubeHandler {
    gate: Arc<KubeGate>,
}

impl KubeHandler {
    pub(crate) fn new(gate: Arc<KubeGate>) -> Self {
        Self { gate }
    }
}

impl ClassHandler for KubeHandler {
    fn serve(
        &self,
        connection: ClassConnection<Box<dyn EntryIo>>,
        shutdown: CancellationToken,
    ) -> BoxFuture<'static, ()> {
        let gate = Arc::clone(&self.gate);
        Box::pin(async move { gate.serve(connection, shutdown).await })
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use jaunt_proto::is_kube_session_id;
    use jaunt_tunnel::{OpenError, SessionId};

    use super::{StreamRefusal, kube_session_id, open_refusal};

    #[test]
    fn session_ids_have_the_shape_control_expects_and_do_not_repeat() {
        let ids: HashSet<String> = (0..256).map(|_| kube_session_id()).collect();
        assert_eq!(ids.len(), 256);
        for id in &ids {
            assert!(is_kube_session_id(id), "{id}");
            assert!(SessionId::new(id.clone()).is_ok(), "{id}");
        }
    }

    #[test]
    fn an_agent_that_does_not_serve_the_kind_is_told_apart_from_other_failures() {
        assert_eq!(
            open_refusal(&OpenError::NotConnected),
            StreamRefusal::NodeNotConnected
        );
        assert_eq!(
            open_refusal(&OpenError::Refused(400)),
            StreamRefusal::KindNotServed
        );
        for other in [
            OpenError::Refused(503),
            OpenError::AtCapacity,
            OpenError::Closed,
            OpenError::Timeout,
        ] {
            assert_eq!(
                open_refusal(&other),
                StreamRefusal::AgentUnavailable,
                "{other:?}"
            );
        }
    }
}
