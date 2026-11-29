use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use jaunt_proto::ServiceAnnouncement;
use jaunt_tunnel::StreamKind;
use serde_json::Value;
use tokio::sync::{mpsc, watch};
use tokio_util::sync::CancellationToken;

use super::{ConfigReader, ConfigReloader};
use crate::run::config::{self, AgentConfig, Reread};
use crate::runtime::handler::HandlerRegistry;
use crate::runtime::tests::support::{Behaviour, TestHandler};
use crate::testkit::{LogCapture, eventually, soon};

const STARTED: &str = "ssh: { enabled: false }\nservices:\n  - { kind: tcp, name: grafana, address: '10.0.0.5:3000' }\n  - { kind: tcp, name: billing, address: '10.0.0.7:5000' }\n";

struct Reloading {
    reloader: ConfigReloader,
    desired: watch::Receiver<Arc<ServiceAnnouncement>>,
    requests: mpsc::Sender<()>,
    path: PathBuf,
    _dir: tempfile::TempDir,
}

fn handlers(kinds: &[StreamKind]) -> Arc<HandlerRegistry> {
    let mut handlers = HandlerRegistry::default();
    for kind in kinds {
        handlers
            .register(*kind, TestHandler::new(Behaviour::Echo))
            .unwrap();
    }
    Arc::new(handlers)
}

fn config_of(path: &std::path::Path) -> AgentConfig {
    match config::reread(path).unwrap() {
        Reread::Config(config) => *config,
        Reread::Blank => panic!("the file holds a configuration"),
    }
}

fn reloading(handlers: Arc<HandlerRegistry>, started: &str) -> Reloading {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("agent.yaml");
    fs::write(&path, started).unwrap();
    let started = config_of(&path);
    let (desired, desired_changes) = watch::channel(Arc::new(started.announcement()));
    let (requests, requested) = mpsc::channel(8);
    Reloading {
        reloader: ConfigReloader {
            path: path.clone(),
            started,
            requests: requested,
            read: super::reader(),
            handlers,
            desired,
        },
        desired: desired_changes,
        requests,
        path,
        _dir: dir,
    }
}

impl Reloading {
    fn reload(&self, text: Option<&str>) {
        match text {
            Some(text) => fs::write(&self.path, text).unwrap(),
            None => fs::remove_file(&self.path).unwrap(),
        }
        self.reloader.apply(config::reread(&self.path));
    }

    fn names(&self) -> Vec<String> {
        self.desired
            .borrow()
            .services
            .iter()
            .map(|service| service.name.clone())
            .collect()
    }
}

struct Blocking {
    reads: Arc<AtomicUsize>,
    release: std::sync::mpsc::Sender<()>,
}

fn blocking(reloading: &mut Reloading) -> Blocking {
    let reads = Arc::new(AtomicUsize::new(0));
    let (release, released) = std::sync::mpsc::channel::<()>();
    let released = Mutex::new(released);
    let counted = reads.clone();
    let read: ConfigReader = Arc::new(move |path| {
        counted.fetch_add(1, Ordering::SeqCst);
        released
            .lock()
            .unwrap()
            .recv_timeout(Duration::from_secs(15))
            .unwrap();
        config::reread(path)
    });
    reloading.reloader.read = read;
    Blocking { reads, release }
}

fn events(logs: &LogCapture, event: &str) -> Vec<Value> {
    logs.text()
        .lines()
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .map(|line| line["fields"].clone())
        .filter(|fields| fields["event"] == event)
        .collect()
}

#[test]
fn a_broken_or_missing_file_keeps_the_running_set_and_says_why_without_its_content() {
    let logs = LogCapture::default();
    let _guard = logs.install();
    let reloading = reloading(handlers(&[StreamKind::Tcp, StreamKind::Db]), STARTED);
    let before = Arc::clone(&reloading.desired.borrow());
    let cases: [(Option<&str>, &str); 4] = [
        (
            Some("services:\n  - { kind: tcp, name: marker-one, address: 'h:1'\n"),
            "parse",
        ),
        (Some("servics-marker: []\n"), "parse"),
        (
            Some("services:\n  - { kind: tcp, name: Marker_Two, address: 'h:1' }\n"),
            "services",
        ),
        (None, "missing"),
    ];
    for (index, (text, reason)) in cases.into_iter().enumerate() {
        reloading.reload(text);
        assert!(
            Arc::ptr_eq(&before, &reloading.desired.borrow()),
            "{reason}"
        );
        let failed = events(&logs, "agent.config.reload_failed");
        assert_eq!(failed.len(), index + 1, "{failed:?}");
        assert_eq!(failed[index]["reason"], reason, "{failed:?}");
    }
    let failed = events(&logs, "agent.config.reload_failed");
    assert!(failed[1]["line"].is_u64(), "{failed:?}");
    assert!(events(&logs, "agent.config.reloaded").is_empty());
    let text = logs.text();
    assert!(
        !text.contains("marker") && !text.contains("servics"),
        "{text}"
    );
}

#[test]
fn a_change_of_a_restart_only_field_applies_the_services_and_names_the_field() {
    let logs = LogCapture::default();
    let _guard = logs.install();
    let reloading = reloading(handlers(&[StreamKind::Tcp, StreamKind::Db]), STARTED);
    reloading.reload(Some(
        "ssh: { enabled: true }\ninner: { sshd_addr: '127.0.0.1:2222' }\nservices:\n  - { kind: tcp, name: grafana, address: '10.0.0.9:3000' }\n  - { kind: tcp, name: loki, address: '10.0.0.6:3100' }\n",
    ));
    assert_eq!(reloading.names(), ["grafana", "loki"]);
    assert!(!reloading.desired.borrow().ssh_enabled);
    let reloaded = events(&logs, "agent.config.reloaded");
    assert_eq!(reloaded.len(), 1, "{reloaded:?}");
    assert_eq!(reloaded[0]["added"], "tcp/loki");
    assert_eq!(reloaded[0]["removed"], "tcp/billing");
    assert_eq!(reloaded[0]["changed"], "tcp/grafana");
    let restart = events(&logs, "agent.config.restart_needed");
    assert_eq!(restart.len(), 1, "{restart:?}");
    assert_eq!(restart[0]["fields"], "inner,ssh.enabled");
    assert!(!logs.text().contains("10.0.0."), "{}", logs.text());
}

#[test]
fn a_new_kind_without_a_handler_rejects_the_whole_configuration() {
    let logs = LogCapture::default();
    let _guard = logs.install();
    let reloading = reloading(handlers(&[StreamKind::Tcp, StreamKind::Db]), STARTED);
    let before = Arc::clone(&reloading.desired.borrow());
    reloading.reload(Some(&format!(
        "{STARTED}  - {{ kind: tcp, name: loki, address: '10.0.0.6:3100' }}\n  - {{ kind: kubernetes, name: prod-eu }}\n"
    )));
    assert!(Arc::ptr_eq(&before, &reloading.desired.borrow()));
    let failed = events(&logs, "agent.config.reload_failed");
    assert_eq!(failed.len(), 1, "{failed:?}");
    assert_eq!(failed[0]["reason"], "needs_restart");
    assert_eq!(failed[0]["kinds"], "kubernetes");
    assert!(events(&logs, "agent.config.reloaded").is_empty());
}

#[tokio::test]
async fn requests_that_arrive_during_a_reload_merge_into_one_more_reload() {
    let logs = LogCapture::default();
    let _guard = logs.install();
    let mut reloading = reloading(handlers(&[StreamKind::Tcp, StreamKind::Db]), STARTED);
    let Blocking { reads, release } = blocking(&mut reloading);
    fs::write(
        &reloading.path,
        format!("{STARTED}  - {{ kind: tcp, name: loki, address: '10.0.0.6:3100' }}\n"),
    )
    .unwrap();
    let Reloading {
        reloader,
        desired,
        requests,
        _dir,
        ..
    } = reloading;
    let stop = CancellationToken::new();
    let running = tokio::spawn(reloader.run(stop.clone()));
    requests.send(()).await.unwrap();
    eventually("the first read", || reads.load(Ordering::SeqCst) == 1).await;
    for _ in 0..5 {
        requests.send(()).await.unwrap();
    }
    release.send(()).unwrap();
    eventually("the second read", || reads.load(Ordering::SeqCst) == 2).await;
    release.send(()).unwrap();
    drop(requests);
    soon("the reloader to finish", running).await.unwrap();
    assert_eq!(reads.load(Ordering::SeqCst), 2);
    assert_eq!(events(&logs, "agent.config.reloaded").len(), 2);
    assert_eq!(desired.borrow().services.len(), 3);
}

#[test]
fn a_kind_already_declared_without_a_handler_does_not_block_other_changes() {
    let logs = LogCapture::default();
    let _guard = logs.install();
    let started = format!("{STARTED}  - {{ kind: kubernetes, name: prod-eu }}\n");
    let reloading = reloading(handlers(&[StreamKind::Tcp, StreamKind::Db]), &started);
    reloading.reload(Some(&format!(
        "{started}  - {{ kind: tcp, name: loki, address: '10.0.0.6:3100' }}\n"
    )));
    assert_eq!(reloading.names(), ["grafana", "billing", "prod-eu", "loki"]);
    assert!(events(&logs, "agent.config.reload_failed").is_empty());
    let reloaded = events(&logs, "agent.config.reloaded");
    assert_eq!(reloaded.len(), 1, "{reloaded:?}");
    assert_eq!(reloaded[0]["added"], "tcp/loki");
}

#[test]
fn a_blank_file_keeps_a_running_set_and_an_explicit_empty_list_removes_it() {
    let logs = LogCapture::default();
    let _guard = logs.install();
    let reloading = reloading(handlers(&[StreamKind::Tcp, StreamKind::Db]), STARTED);
    let before = Arc::clone(&reloading.desired.borrow());
    for blank in ["", "  \n# nothing here\n---\n"] {
        reloading.reload(Some(blank));
        assert!(
            Arc::ptr_eq(&before, &reloading.desired.borrow()),
            "{blank:?}"
        );
    }
    let failed = events(&logs, "agent.config.reload_failed");
    assert_eq!(failed.len(), 2, "{failed:?}");
    assert!(
        failed.iter().all(|fields| fields["reason"] == "empty"),
        "{failed:?}"
    );
    reloading.reload(Some("ssh: { enabled: false }\nservices: []\n"));
    assert!(reloading.names().is_empty());
    assert_eq!(
        events(&logs, "agent.config.reloaded")[0]["removed"],
        "tcp/grafana,tcp/billing"
    );
    reloading.reload(Some(""));
    assert_eq!(events(&logs, "agent.config.reload_failed").len(), 2);
    assert_eq!(events(&logs, "agent.config.reloaded").len(), 2);
}

#[test]
fn a_reload_of_the_same_set_in_any_order_publishes_nothing() {
    let logs = LogCapture::default();
    let _guard = logs.install();
    let reloading = reloading(handlers(&[StreamKind::Tcp, StreamKind::Db]), STARTED);
    reloading.reload(Some(STARTED));
    assert!(!reloading.desired.has_changed().unwrap());
    reloading.reload(Some(
        "ssh: { enabled: false }\nservices:\n  - { kind: tcp, name: billing, address: '10.0.0.7:5000' }\n  - { kind: tcp, name: grafana, address: '10.0.0.5:3000' }\n",
    ));
    assert!(!reloading.desired.has_changed().unwrap());
    assert_eq!(reloading.names(), ["grafana", "billing"]);
    let reloaded = events(&logs, "agent.config.reloaded");
    assert_eq!(reloaded.len(), 2, "{reloaded:?}");
    for fields in &reloaded {
        for list in ["added", "removed", "changed"] {
            assert_eq!(fields[list], "", "{reloaded:?}");
        }
    }
}

#[tokio::test]
async fn a_stopped_reloader_starts_no_read_and_a_stop_ends_a_blocked_read() {
    for _ in 0..16 {
        let mut queued = reloading(handlers(&[StreamKind::Tcp, StreamKind::Db]), STARTED);
        let Blocking { reads, .. } = blocking(&mut queued);
        let stop = CancellationToken::new();
        stop.cancel();
        queued.requests.send(()).await.unwrap();
        soon("the stopped reloader to end", queued.reloader.run(stop)).await;
        assert_eq!(reads.load(Ordering::SeqCst), 0);
    }

    let mut reading = reloading(handlers(&[StreamKind::Tcp, StreamKind::Db]), STARTED);
    let Blocking { reads, release } = blocking(&mut reading);
    let Reloading {
        reloader,
        requests,
        _dir,
        ..
    } = reading;
    let stop = CancellationToken::new();
    let running = tokio::spawn(reloader.run(stop.clone()));
    requests.send(()).await.unwrap();
    eventually("the read to start", || reads.load(Ordering::SeqCst) == 1).await;
    stop.cancel();
    soon("the reloader to end during the read", running)
        .await
        .unwrap();
    release.send(()).unwrap();
}
