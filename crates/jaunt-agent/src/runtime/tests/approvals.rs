use std::collections::VecDeque;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use jaunt_proto::{
    AnnouncedService, NodeService, NodeServiceV2, NodeServices, NodeServicesV2,
    ServiceAnnouncement, ServiceKind, ServiceSettings, TcpSettings,
};
use jaunt_tunnel::{BoxFuture, ClientEvent, StreamKind};
use serde_json::{Value, json};
use tokio::sync::{Notify, broadcast, watch};
use tokio_util::sync::CancellationToken;

use super::directory::approvals;
use super::support::{approved, fixed};
use crate::run::api::ApiError;
use crate::runtime::approvals::{
    APPROVAL_TIMING, ApprovalPoller, ApprovalProblem, ApprovalSource, ApprovalTiming, Listed,
    SECOND_LIST_PROBE_EVERY, approved_of,
};
use crate::runtime::directory::{ApprovedRevision, ApprovedService, ApprovedSettings};
use crate::testkit::LogCapture;

const ENFORCEMENT_OFF: &str =
    "enforcement of approved settings is OFF while the control plane serves no v2 list";
const ENFORCEMENT_ON: &str = "enforcement of approved settings is on";

async fn settled(what: &str, mut condition: impl FnMut() -> bool) {
    for _ in 0..1000 {
        if condition() {
            return;
        }
        tokio::task::yield_now().await;
    }
    panic!("{what} did not happen");
}

fn listed(entries: &[(&str, ServiceKind, &str)]) -> NodeServices {
    NodeServices {
        services: entries
            .iter()
            .map(|(id, kind, name)| NodeService {
                id: (*id).to_owned(),
                kind: *kind,
                name: (*name).to_owned(),
            })
            .collect(),
    }
}

fn revision(id: &str, name: &str, address: &str, settings: Value) -> NodeServiceV2 {
    NodeServiceV2 {
        id: id.to_owned(),
        kind: ServiceKind::Tcp,
        name: name.to_owned(),
        address: Some(address.to_owned()),
        settings,
    }
}

fn revisions(services: Vec<NodeServiceV2>) -> NodeServicesV2 {
    NodeServicesV2 { services }
}

fn grafana_v2() -> NodeServicesV2 {
    revisions(vec![revision(
        "id-grafana",
        "grafana",
        "10.0.0.5:3000",
        json!({"idle_timeout_secs": 60}),
    )])
}

fn grafana_v1() -> NodeServices {
    listed(&[("id-grafana", ServiceKind::Tcp, "grafana")])
}

fn approved_grafana() -> ApprovedService {
    ApprovedService {
        revision: Some(ApprovedRevision {
            address: Some("10.0.0.5:3000".to_owned()),
            settings: ApprovedSettings::Readable(ServiceSettings::Tcp(TcpSettings {
                idle_timeout_secs: 60,
            })),
        }),
        ..approved(StreamKind::Tcp, "grafana")
    }
}

fn status(status: u16) -> ApiError {
    ApiError::Status {
        status,
        code: "test".to_owned(),
        retry_after: None,
    }
}

#[derive(Default)]
struct Scripted {
    v2: Mutex<VecDeque<Result<NodeServicesV2, ApiError>>>,
    v1: Mutex<VecDeque<Result<NodeServices, ApiError>>>,
    v2_reads: AtomicUsize,
    v1_reads: AtomicUsize,
}

impl Scripted {
    fn reply(&self, reply: Result<NodeServicesV2, ApiError>) {
        self.v2.lock().unwrap().push_back(reply);
    }

    fn reply_v1(&self, reply: Result<NodeServices, ApiError>) {
        self.v1.lock().unwrap().push_back(reply);
    }

    fn reads(&self) -> usize {
        self.v2_reads() + self.v1_reads()
    }

    fn v2_reads(&self) -> usize {
        self.v2_reads.load(Ordering::SeqCst)
    }

    fn v1_reads(&self) -> usize {
        self.v1_reads.load(Ordering::SeqCst)
    }
}

impl ApprovalSource for Scripted {
    fn read(&self) -> BoxFuture<'_, Result<NodeServicesV2, ApiError>> {
        self.v2_reads.fetch_add(1, Ordering::SeqCst);
        let reply = self
            .v2
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or_else(|| Err(status(500)));
        Box::pin(async move { reply })
    }

    fn read_v1(&self) -> BoxFuture<'_, Result<NodeServices, ApiError>> {
        self.v1_reads.fetch_add(1, Ordering::SeqCst);
        let reply = self
            .v1
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or_else(|| Err(status(500)));
        Box::pin(async move { reply })
    }
}

struct Polling {
    source: Arc<Scripted>,
    approved: watch::Receiver<Vec<ApprovedService>>,
    events: broadcast::Sender<ClientEvent>,
    announced: Arc<Notify>,
    stop: CancellationToken,
}

fn polling(timing: ApprovalTiming) -> Polling {
    let source = Arc::new(Scripted::default());
    let (approved, receiver) = watch::channel(Vec::new());
    let (events, subscribed) = broadcast::channel(8);
    let announced = Arc::new(Notify::new());
    let stop = CancellationToken::new();
    let poller = ApprovalPoller {
        source: source.clone(),
        approved,
        events: subscribed,
        announced: announced.clone(),
        sample: fixed(1.0),
        timing,
    };
    tokio::spawn(poller.run(stop.clone()));
    Polling {
        source,
        approved: receiver,
        events,
        announced,
        stop,
    }
}

async fn reads_reach(polling: &Polling, count: usize) {
    for _ in 0..1000 {
        if polling.source.reads() >= count {
            tokio::task::yield_now().await;
            return;
        }
        tokio::task::yield_now().await;
    }
    panic!(
        "the poller read {} times, not {count}",
        polling.source.reads()
    );
}

const DAY: ApprovalTiming = ApprovalTiming {
    every_min: Duration::from_secs(86_400),
    every_max: Duration::from_secs(86_400),
};

#[tokio::test(start_paused = true)]
async fn the_set_is_read_on_connect_after_an_announcement_and_about_every_minute() {
    let polling = polling(APPROVAL_TIMING);
    polling.source.reply(Ok(grafana_v2()));
    polling.events.send(ClientEvent::Connected).unwrap();
    reads_reach(&polling, 1).await;
    assert_eq!(*polling.approved.borrow(), [approved_grafana()]);
    polling.source.reply(Ok(revisions(Vec::new())));
    polling.announced.notify_one();
    reads_reach(&polling, 2).await;
    assert!(polling.approved.borrow().is_empty());

    tokio::time::sleep(APPROVAL_TIMING.every_max - Duration::from_secs(1)).await;
    assert_eq!(polling.source.reads(), 2);
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(polling.source.reads(), 3);
    assert!(polling.approved.borrow().is_empty());
    assert_eq!(polling.source.v1_reads(), 0);
    polling.stop.cancel();
}

#[tokio::test(start_paused = true)]
async fn without_the_second_list_the_first_is_read_and_enforcement_is_reported_off_once() {
    for old in [404, 405] {
        let logs = LogCapture::default();
        let _guard = logs.install();
        let polling = polling(APPROVAL_TIMING);
        polling.source.reply(Err(status(old)));
        polling.source.reply_v1(Ok(grafana_v1()));
        polling.events.send(ClientEvent::Connected).unwrap();
        reads_reach(&polling, 2).await;
        assert_eq!(
            *polling.approved.borrow(),
            [approved(StreamKind::Tcp, "grafana")],
            "{old}"
        );
        polling.source.reply_v1(Ok(listed(&[])));
        polling.announced.notify_one();
        reads_reach(&polling, 3).await;
        assert!(polling.approved.borrow().is_empty(), "{old}");
        assert_eq!(
            (polling.source.v2_reads(), polling.source.v1_reads()),
            (1, 2),
            "{old}"
        );
        let text = logs.text();
        let off: Vec<&str> = text
            .lines()
            .filter(|line| line.contains(ENFORCEMENT_OFF))
            .collect();
        assert_eq!(off.len(), 1, "{old}");
        assert!(off[0].contains("\"level\":\"WARN\""), "{}", off[0]);
        polling.stop.cancel();
    }
}

#[tokio::test(start_paused = true)]
async fn the_second_list_is_asked_again_at_each_connection() {
    let logs = LogCapture::default();
    let _guard = logs.install();
    let polling = polling(APPROVAL_TIMING);
    polling.source.reply(Err(status(404)));
    polling.source.reply_v1(Ok(grafana_v1()));
    polling.events.send(ClientEvent::Connected).unwrap();
    reads_reach(&polling, 2).await;
    polling.source.reply(Err(status(404)));
    polling.source.reply_v1(Ok(grafana_v1()));
    polling.events.send(ClientEvent::Connected).unwrap();
    reads_reach(&polling, 4).await;
    assert_eq!(
        (polling.source.v2_reads(), polling.source.v1_reads()),
        (2, 2)
    );
    assert_eq!(logs.text().matches(ENFORCEMENT_OFF).count(), 1);
    polling.stop.cancel();
}

#[tokio::test(start_paused = true)]
async fn the_second_list_is_asked_again_at_every_tenth_periodic_read() {
    assert_eq!(SECOND_LIST_PROBE_EVERY, 10);
    let polling = polling(APPROVAL_TIMING);
    polling.source.reply(Err(status(404)));
    polling.source.reply_v1(Ok(grafana_v1()));
    polling.events.send(ClientEvent::Connected).unwrap();
    reads_reach(&polling, 2).await;
    for periodic in 1..=9 {
        polling.source.reply_v1(Ok(grafana_v1()));
        tokio::time::sleep(APPROVAL_TIMING.every_max + Duration::from_secs(1)).await;
        reads_reach(&polling, 2 + periodic).await;
        assert_eq!(polling.source.v2_reads(), 1, "periodic read {periodic}");
    }
    polling.source.reply(Err(status(404)));
    polling.source.reply_v1(Ok(grafana_v1()));
    tokio::time::sleep(APPROVAL_TIMING.every_max + Duration::from_secs(1)).await;
    reads_reach(&polling, 13).await;
    assert_eq!(
        (polling.source.v2_reads(), polling.source.v1_reads()),
        (2, 11)
    );
    assert_eq!(polling.approved.borrow().len(), 1);
    polling.stop.cancel();
}

#[tokio::test(start_paused = true)]
async fn an_answer_on_the_second_list_turns_enforcement_back_on() {
    let logs = LogCapture::default();
    let _guard = logs.install();
    let polling = polling(DAY);
    polling.source.reply(Err(status(404)));
    polling.source.reply_v1(Ok(grafana_v1()));
    polling.events.send(ClientEvent::Connected).unwrap();
    reads_reach(&polling, 2).await;
    assert_eq!(polling.approved.borrow()[0].revision, None);
    polling.source.reply(Ok(grafana_v2()));
    polling.events.send(ClientEvent::Connected).unwrap();
    reads_reach(&polling, 3).await;
    assert_eq!(*polling.approved.borrow(), [approved_grafana()]);
    polling.source.reply(Ok(grafana_v2()));
    polling.announced.notify_one();
    reads_reach(&polling, 4).await;
    assert_eq!(
        (polling.source.v2_reads(), polling.source.v1_reads()),
        (3, 1)
    );
    assert_eq!(logs.text().matches(ENFORCEMENT_ON).count(), 1);
    polling.stop.cancel();
}

#[tokio::test(start_paused = true)]
async fn a_config_that_differs_from_the_approval_is_held_back_once_the_second_list_returns() {
    let config = AnnouncedService {
        kind: ServiceKind::Tcp,
        name: "grafana".to_owned(),
        labels: Default::default(),
        address: Some("10.0.0.9:3000".to_owned()),
        kubernetes: None,
        postgres: None,
        tcp: None,
    };
    let (approvals, directory) = approvals(ServiceAnnouncement {
        ssh_enabled: false,
        services: vec![config],
    });
    let polling = polling(DAY);
    tokio::spawn(approvals.follow(polling.approved.clone(), polling.stop.clone()));
    polling.source.reply(Err(status(404)));
    polling.source.reply_v1(Ok(grafana_v1()));
    polling.events.send(ClientEvent::Connected).unwrap();
    reads_reach(&polling, 2).await;
    settled("the first list to be served", || {
        directory.borrow().len() == 1
    })
    .await;
    polling.source.reply(Ok(grafana_v2()));
    polling.events.send(ClientEvent::Connected).unwrap();
    reads_reach(&polling, 3).await;
    settled("the differing config to be held back", || {
        directory.borrow().len() == 0
    })
    .await;
    polling.stop.cancel();
}

#[tokio::test(start_paused = true)]
async fn an_old_control_plane_is_asked_again_only_after_a_reconnection() {
    for old in [404, 405] {
        let polling = polling(APPROVAL_TIMING);
        polling.source.reply(Ok(grafana_v2()));
        polling.events.send(ClientEvent::Connected).unwrap();
        reads_reach(&polling, 1).await;
        assert_eq!(polling.approved.borrow().len(), 1);
        polling.source.reply(Err(status(old)));
        polling.source.reply_v1(Err(status(old)));
        polling.announced.notify_one();
        reads_reach(&polling, 3).await;
        assert!(polling.approved.borrow().is_empty(), "{old}");

        tokio::time::sleep(Duration::from_secs(600)).await;
        assert_eq!(polling.source.reads(), 3, "{old}");
        polling.source.reply(Err(status(old)));
        polling.source.reply_v1(Ok(grafana_v1()));
        polling.events.send(ClientEvent::Connected).unwrap();
        reads_reach(&polling, 5).await;
        assert_eq!(polling.approved.borrow().len(), 1);
        tokio::time::sleep(APPROVAL_TIMING.every_max + Duration::from_secs(1)).await;
        assert_eq!(polling.source.reads(), 6, "{old}");
        assert_eq!(polling.source.v2_reads(), 3, "{old}");
        polling.stop.cancel();
    }
}

#[tokio::test(start_paused = true)]
async fn a_good_read_after_an_old_answer_turns_the_periodic_reads_back_on() {
    for old in [404, 405] {
        let polling = polling(APPROVAL_TIMING);
        polling.source.reply(Err(status(old)));
        polling.source.reply_v1(Err(status(old)));
        polling.events.send(ClientEvent::Connected).unwrap();
        reads_reach(&polling, 2).await;
        tokio::time::sleep(Duration::from_secs(600)).await;
        assert_eq!(polling.source.reads(), 2, "{old}");
        polling.source.reply_v1(Ok(grafana_v1()));
        polling.announced.notify_one();
        reads_reach(&polling, 3).await;
        assert_eq!(polling.approved.borrow().len(), 1, "{old}");
        tokio::time::sleep(APPROVAL_TIMING.every_max + Duration::from_secs(1)).await;
        assert_eq!(polling.source.reads(), 4, "{old}");
        polling.stop.cancel();
    }
}

#[tokio::test(start_paused = true)]
async fn reading_the_same_set_again_wakes_nobody() {
    let mut polling = polling(DAY);
    polling.source.reply(Ok(grafana_v2()));
    polling.events.send(ClientEvent::Connected).unwrap();
    reads_reach(&polling, 1).await;
    assert!(polling.approved.has_changed().unwrap());
    polling.approved.mark_unchanged();
    polling.source.reply(Ok(grafana_v2()));
    polling.announced.notify_one();
    reads_reach(&polling, 2).await;
    assert!(!polling.approved.has_changed().unwrap());
    polling.stop.cancel();
}

#[tokio::test(start_paused = true)]
async fn an_unusable_or_failed_reply_keeps_the_set_and_a_removed_node_serves_nothing() {
    let polling = polling(DAY);
    polling.source.reply(Ok(grafana_v2()));
    polling.events.send(ClientEvent::Connected).unwrap();
    reads_reach(&polling, 1).await;
    let too_many = revisions(
        (0..65)
            .map(|index| {
                revision(
                    &format!("id-{index}"),
                    &format!("s{index}"),
                    "10.0.0.5:3000",
                    json!({}),
                )
            })
            .collect(),
    );
    let kept: Vec<Result<NodeServicesV2, ApiError>> = vec![
        Ok(revisions(vec![revision(
            "id-x",
            "Not_A_Label",
            "10.0.0.5:3000",
            json!({}),
        )])),
        Ok(revisions(vec![revision(
            "id x",
            "loki",
            "10.0.0.5:3000",
            json!({}),
        )])),
        Ok(too_many),
        Err(status(500)),
        Err(ApiError::CallTimeout),
        Err(ApiError::BadResponse),
    ];
    let mut reads = 1;
    for reply in kept {
        polling.source.reply(reply);
        polling.announced.notify_one();
        reads += 1;
        reads_reach(&polling, reads).await;
        assert_eq!(
            *polling.approved.borrow(),
            [approved_grafana()],
            "read {reads}"
        );
    }
    assert_eq!(polling.source.v1_reads(), 0);
    polling.source.reply(Err(ApiError::NodeRemoved));
    polling.announced.notify_one();
    reads_reach(&polling, reads + 1).await;
    assert!(polling.approved.borrow().is_empty());
    assert_eq!(polling.source.v1_reads(), 0);
    polling.stop.cancel();
}

#[test]
fn a_listed_set_becomes_approved_services_only_when_every_entry_is_usable() {
    let services = approved_of(Listed::V1(listed(&[
        (
            "4f0e7a52-6c1b-4b39-9d55-2a8f1f0c7e11",
            ServiceKind::Kubernetes,
            "prod-eu",
        ),
        ("id-2", ServiceKind::Postgres, "billing"),
    ])))
    .unwrap();
    assert_eq!(services[0].kind, StreamKind::Kube);
    assert_eq!(services[1].kind, StreamKind::Db);
    assert_eq!(services[1].name.as_str(), "billing");
    assert!(services.iter().all(|service| service.revision.is_none()));
    let long_id = "a".repeat(129);
    for (entries, problem) in [
        (vec![("", ServiceKind::Tcp, "a")], ApprovalProblem::Id),
        (
            vec![(long_id.as_str(), ServiceKind::Tcp, "a")],
            ApprovalProblem::Id,
        ),
        (vec![("id/1", ServiceKind::Tcp, "a")], ApprovalProblem::Id),
        (vec![("id-1", ServiceKind::Tcp, "")], ApprovalProblem::Name),
        (
            vec![("id-1", ServiceKind::Tcp, "a.b")],
            ApprovalProblem::Name,
        ),
    ] {
        assert_eq!(
            approved_of(Listed::V1(listed(&entries))),
            Err(problem),
            "{entries:?}"
        );
        let as_revisions = revisions(
            entries
                .iter()
                .map(|(id, _, name)| revision(id, name, "10.0.0.5:3000", json!({})))
                .collect(),
        );
        assert_eq!(
            approved_of(Listed::V2(as_revisions)),
            Err(problem),
            "{entries:?}"
        );
    }
}

#[test]
fn a_listed_revision_carries_its_address_and_typed_settings_and_unreadable_settings_stay_unreadable()
 {
    let services = approved_of(Listed::V2(revisions(vec![
        revision("id-1", "grafana", "10.0.0.5:3000", json!({})),
        revision(
            "id-2",
            "loki",
            "10.0.0.6:3100",
            json!({"idle_timeout_secs": 60, "extra": 1}),
        ),
        revision("id-3", "tempo", "10.0.0.7:3200", json!("text")),
    ])))
    .unwrap();
    assert_eq!(
        services[0].revision,
        Some(ApprovedRevision {
            address: Some("10.0.0.5:3000".to_owned()),
            settings: ApprovedSettings::Readable(ServiceSettings::Tcp(TcpSettings::default())),
        })
    );
    for service in &services[1..] {
        assert_eq!(
            service.revision.as_ref().unwrap().settings,
            ApprovedSettings::Unreadable,
            "{}",
            service.name
        );
    }
}
