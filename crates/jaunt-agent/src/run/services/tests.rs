use std::collections::VecDeque;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use jaunt_proto::{AnnouncedService, ServiceAnnouncement, ServiceKind};
use jaunt_tunnel::{BoxFuture, ClientEvent, ConnectFailure};
use tokio::sync::{Notify, broadcast, mpsc, watch};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use super::{AnnounceTiming, AnnouncedSink, Delivery, ServiceSink, announce_services, delivery_of};
use crate::run::api::ApiError;
use crate::testkit::soon;

const TIMING: AnnounceTiming = AnnounceTiming {
    first_retry: Duration::from_secs(5),
    max_retry: Duration::from_secs(20),
    call_timeout: Duration::from_secs(10),
};

const NEXT_LIMIT: Duration = Duration::from_secs(3600);

struct Seen {
    at: Instant,
    names: Vec<String>,
}

fn seen(announcement: &ServiceAnnouncement) -> Seen {
    assert!(!announcement.ssh_enabled);
    Seen {
        at: Instant::now(),
        names: announcement
            .services
            .iter()
            .map(|service| service.name.clone())
            .collect(),
    }
}

fn declared(names: &[&str]) -> Arc<ServiceAnnouncement> {
    Arc::new(ServiceAnnouncement {
        ssh_enabled: false,
        services: names
            .iter()
            .map(|name| AnnouncedService {
                kind: ServiceKind::Tcp,
                name: (*name).to_owned(),
                labels: Default::default(),
                address: Some("10.0.0.5:3000".to_owned()),
                kubernetes: None,
                postgres: None,
                tcp: None,
            })
            .collect(),
    })
}

struct Scripted {
    replies: Mutex<VecDeque<Delivery>>,
    seen: mpsc::UnboundedSender<Seen>,
}

impl ServiceSink for Scripted {
    fn announce<'a>(&'a self, announcement: &'a ServiceAnnouncement) -> BoxFuture<'a, Delivery> {
        self.seen.send(seen(announcement)).unwrap();
        let reply = self
            .replies
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or(Delivery::Accepted);
        Box::pin(async move { reply })
    }
}

struct HeldFirst {
    release: Arc<Notify>,
    calls: AtomicUsize,
    seen: mpsc::UnboundedSender<Seen>,
}

impl ServiceSink for HeldFirst {
    fn announce<'a>(&'a self, announcement: &'a ServiceAnnouncement) -> BoxFuture<'a, Delivery> {
        self.seen.send(seen(announcement)).unwrap();
        let first = self.calls.fetch_add(1, Ordering::SeqCst) == 0;
        let release = self.release.clone();
        Box::pin(async move {
            if first {
                release.notified().await;
            }
            Delivery::Accepted
        })
    }
}

struct Running {
    desired: watch::Sender<Arc<ServiceAnnouncement>>,
    events: broadcast::Sender<ClientEvent>,
    seen: mpsc::UnboundedReceiver<Seen>,
    stop: CancellationToken,
    task: tokio::task::JoinHandle<()>,
}

fn start(replies: Vec<Delivery>) -> Running {
    let (sender, seen) = mpsc::unbounded_channel();
    let sink = Arc::new(Scripted {
        replies: Mutex::new(replies.into()),
        seen: sender,
    });
    start_with(sink, seen)
}

fn start_with(sink: Arc<dyn ServiceSink>, seen: mpsc::UnboundedReceiver<Seen>) -> Running {
    let (events, receiver) = broadcast::channel(16);
    let (desired, desired_changes) = watch::channel(declared(&[]));
    let stop = CancellationToken::new();
    let task = tokio::spawn(announce_services(
        desired_changes,
        sink,
        receiver,
        TIMING,
        stop.clone(),
    ));
    Running {
        desired,
        events,
        seen,
        stop,
        task,
    }
}

impl Running {
    async fn next(&mut self) -> Instant {
        self.next_seen().await.at
    }

    async fn next_seen(&mut self) -> Seen {
        tokio::time::timeout(NEXT_LIMIT, self.seen.recv())
            .await
            .expect("an announcement within the limit")
            .unwrap()
    }

    fn declare(&self, names: &[&str]) {
        self.desired.send_replace(declared(names));
    }

    async fn quiet_for(&mut self, wait: Duration) {
        tokio::time::sleep(wait).await;
        assert!(self.seen.try_recv().is_err(), "an unexpected announcement");
    }

    async fn finish(self) {
        self.stop.cancel();
        soon("the announcer to stop", self.task).await.unwrap();
    }
}

#[tokio::test(start_paused = true)]
async fn the_set_is_announced_once_per_connection() {
    let mut running = start(Vec::new());
    running
        .events
        .send(ClientEvent::ConnectFailed(ConnectFailure::Timeout))
        .unwrap();
    running.quiet_for(Duration::from_secs(60)).await;
    running.events.send(ClientEvent::Connected).unwrap();
    running.next().await;
    running.quiet_for(Duration::from_secs(3600)).await;
    running
        .events
        .send(ClientEvent::Disconnected {
            lasted: Duration::from_secs(1),
        })
        .unwrap();
    running.events.send(ClientEvent::Connected).unwrap();
    running.next().await;
    running.finish().await;
}

#[tokio::test(start_paused = true)]
async fn failures_are_retried_with_backoff_until_accepted_or_disconnected() {
    let mut running = start(vec![
        Delivery::Retry(None),
        Delivery::Retry(None),
        Delivery::Retry(Some(Duration::from_secs(12))),
        Delivery::Retry(None),
        Delivery::Retry(None),
        Delivery::Accepted,
        Delivery::Retry(None),
    ]);
    running.events.send(ClientEvent::Connected).unwrap();
    let mut at = running.next().await;
    for expected in [5, 10, 20, 20, 20] {
        let next = running.next().await;
        assert_eq!(next - at, Duration::from_secs(expected));
        at = next;
    }
    running.quiet_for(Duration::from_secs(600)).await;

    running.events.send(ClientEvent::Connected).unwrap();
    running.next().await;
    running
        .events
        .send(ClientEvent::Disconnected {
            lasted: Duration::from_secs(1),
        })
        .unwrap();
    running.quiet_for(Duration::from_secs(600)).await;
    running.finish().await;
}

#[tokio::test(start_paused = true)]
async fn a_refusal_or_an_old_control_plane_waits_for_the_next_connection() {
    let mut running = start(vec![
        Delivery::Refused("HTTP 422 (invalid_labels)".to_owned()),
        Delivery::Unsupported,
    ]);
    for _ in 0..2 {
        running.events.send(ClientEvent::Connected).unwrap();
        running.next().await;
        running.quiet_for(Duration::from_secs(600)).await;
    }
    running.finish().await;
}

#[test]
fn answers_are_sorted_into_retry_refusal_and_success() {
    let status = |status: u16, retry_after: Option<Duration>| ApiError::Status {
        status,
        code: "code".to_owned(),
        retry_after,
    };
    assert_eq!(delivery_of(Ok(())), Delivery::Accepted);
    assert_eq!(delivery_of(Err(status(404, None))), Delivery::Unsupported);
    assert_eq!(
        delivery_of(Err(status(429, Some(Duration::from_secs(9))))),
        Delivery::Retry(Some(Duration::from_secs(9)))
    );
    assert!(matches!(
        delivery_of(Err(status(422, None))),
        Delivery::Refused(reason) if reason.contains("422")
    ));
    assert!(matches!(
        delivery_of(Err(ApiError::NodeRemoved)),
        Delivery::Refused(_)
    ));
    for retried in [
        status(500, None),
        status(503, None),
        ApiError::CallTimeout,
        ApiError::ConnectTimeout,
        ApiError::Shutdown,
    ] {
        assert_eq!(delivery_of(Err(retried)), Delivery::Retry(None));
    }
}

#[tokio::test(start_paused = true)]
async fn a_new_set_goes_out_on_the_live_connection_and_waits_for_the_next_one_while_disconnected() {
    let mut running = start(Vec::new());
    running.declare(&["grafana"]);
    running.quiet_for(Duration::from_secs(60)).await;
    running.events.send(ClientEvent::Connected).unwrap();
    assert_eq!(running.next_seen().await.names, ["grafana"]);
    running.declare(&["grafana", "loki"]);
    assert_eq!(running.next_seen().await.names, ["grafana", "loki"]);
    running
        .events
        .send(ClientEvent::Disconnected {
            lasted: Duration::from_secs(1),
        })
        .unwrap();
    running.quiet_for(Duration::from_secs(1)).await;
    running.declare(&["loki"]);
    running.quiet_for(Duration::from_secs(600)).await;
    running.events.send(ClientEvent::Connected).unwrap();
    assert_eq!(running.next_seen().await.names, ["loki"]);
    running.finish().await;
}

#[tokio::test(start_paused = true)]
async fn a_429_is_retried_after_its_retry_after_with_the_set_declared_meanwhile() {
    let mut running = start(vec![Delivery::Retry(Some(Duration::from_secs(12)))]);
    running.events.send(ClientEvent::Connected).unwrap();
    let first = running.next_seen().await;
    assert!(first.names.is_empty());
    tokio::time::sleep(Duration::from_secs(3)).await;
    running.declare(&["grafana"]);
    running.declare(&["grafana", "loki"]);
    running.quiet_for(Duration::from_secs(8)).await;
    let retried = running.next_seen().await;
    assert_eq!(retried.at - first.at, Duration::from_secs(12));
    assert_eq!(retried.names, ["grafana", "loki"]);
    running.quiet_for(Duration::from_secs(600)).await;
    running.finish().await;
}

#[tokio::test(start_paused = true)]
async fn a_slow_announcement_is_followed_by_the_latest_set_only() {
    let (sender, seen) = mpsc::unbounded_channel();
    let release = Arc::new(Notify::new());
    let mut running = start_with(
        Arc::new(HeldFirst {
            release: release.clone(),
            calls: AtomicUsize::new(0),
            seen: sender,
        }),
        seen,
    );
    running.events.send(ClientEvent::Connected).unwrap();
    assert!(running.next_seen().await.names.is_empty());
    running.declare(&["grafana"]);
    running.declare(&["grafana", "loki"]);
    running.quiet_for(Duration::from_secs(60)).await;
    release.notify_one();
    assert_eq!(running.next_seen().await.names, ["grafana", "loki"]);
    running.quiet_for(Duration::from_secs(600)).await;
    running.finish().await;
}

#[tokio::test]
async fn only_an_accepted_announcement_asks_for_the_approved_services_again() {
    let (seen, _seen_rx) = mpsc::unbounded_channel();
    let announced = Arc::new(tokio::sync::Notify::new());
    let sink = AnnouncedSink {
        inner: Arc::new(Scripted {
            replies: Mutex::new(VecDeque::from([
                Delivery::Refused("HTTP 422 (too_many_services)".to_owned()),
                Delivery::Retry(None),
                Delivery::Unsupported,
                Delivery::Accepted,
            ])),
            seen,
        }),
        announced: announced.clone(),
    };
    let announcement = ServiceAnnouncement {
        ssh_enabled: false,
        services: Vec::new(),
    };
    for expected in [false, false, false, true] {
        let delivery = sink.announce(&announcement).await;
        let woke = tokio::time::timeout(Duration::ZERO, announced.notified())
            .await
            .is_ok();
        assert_eq!(woke, expected, "{delivery:?}");
    }
}
