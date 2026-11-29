use std::sync::Arc;
use std::time::SystemTime;

use jaunt_proto::{
    AnnouncedService, KubernetesAudit, KubernetesSettings, PostgresAudit, PostgresSettings,
    PostgresTls, QueryAudit, ServiceAnnouncement, ServiceKind, TcpSettings,
};
use jaunt_tunnel::{ServiceName, StreamKind};
use serde_json::{Value, json};
use tokio::sync::watch;

use super::support::{
    Behaviour, FakeServiceControl, TCP_ADDRESS, TestHandler, approved, fixed, local_services,
    served,
};
use crate::runtime::certs::{SERVICE_CERTIFICATE_BACKOFF, ServiceCertificates};
use crate::runtime::directory::{
    Approvals, ApprovedRevision, ApprovedService, ApprovedSettings, ServiceDirectory, differences,
    stream_kind,
};
use crate::runtime::handler::HandlerRegistry;
use crate::testkit::{LogCapture, ManualClock, TestPki};

const UNAPPROVED: &str = "agent.service.unapproved_settings";
const OTHER_ADDRESS: &str = "10.0.0.9:3000";

fn tcp(address: &str, idle_timeout_secs: Option<u64>) -> AnnouncedService {
    AnnouncedService {
        kind: ServiceKind::Tcp,
        name: "grafana".to_owned(),
        labels: Default::default(),
        address: Some(address.to_owned()),
        kubernetes: None,
        postgres: None,
        tcp: idle_timeout_secs.map(|idle_timeout_secs| TcpSettings { idle_timeout_secs }),
    }
}

fn postgres(server_name: &str, ca_file: &str, audit: PostgresAudit) -> AnnouncedService {
    AnnouncedService {
        kind: ServiceKind::Postgres,
        name: "billing".to_owned(),
        labels: Default::default(),
        address: Some("db.internal:5432".to_owned()),
        kubernetes: None,
        postgres: Some(PostgresSettings {
            tls: PostgresTls {
                ca_file: Some(ca_file.to_owned()),
                server_name: Some(server_name.to_owned()),
            },
            audit,
        }),
        tcp: None,
    }
}

fn kubernetes(audit: Option<KubernetesAudit>) -> AnnouncedService {
    AnnouncedService {
        kind: ServiceKind::Kubernetes,
        name: "prod-eu".to_owned(),
        labels: Default::default(),
        address: None,
        kubernetes: audit.map(|audit| KubernetesSettings {
            audit,
            ..KubernetesSettings::default()
        }),
        postgres: None,
        tcp: None,
    }
}

fn revision(kind: ServiceKind, address: Option<&str>, settings: Value) -> ApprovedRevision {
    ApprovedRevision {
        address: address.map(str::to_owned),
        settings: ApprovedSettings::of(kind, &settings),
    }
}

fn approved_as(id: &str, declared: &AnnouncedService, settings: Value) -> ApprovedService {
    ApprovedService {
        id: id.to_owned(),
        kind: stream_kind(declared.kind),
        name: ServiceName::new(declared.name.clone()).unwrap(),
        revision: Some(revision(
            declared.kind,
            declared.address.as_deref(),
            settings,
        )),
    }
}

fn desired(services: &[&AnnouncedService]) -> ServiceAnnouncement {
    ServiceAnnouncement {
        ssh_enabled: false,
        services: services.iter().map(|service| (*service).clone()).collect(),
    }
}

fn grafana() -> ServiceName {
    ServiceName::new("grafana").unwrap()
}

fn served_with(directory: &ServiceDirectory) -> Option<AnnouncedService> {
    directory
        .find(StreamKind::Tcp, &grafana())
        .map(|entry| (*entry.declared).clone())
}

#[test]
fn only_approved_declared_services_with_a_handler_are_served() {
    let grafana = approved(StreamKind::Tcp, "grafana");
    let billing = approved(StreamKind::Db, "billing");
    let prod = approved(StreamKind::Kube, "prod-eu");
    let local = local_services(&[grafana.clone(), billing.clone()]);
    let mut handlers = HandlerRegistry::default();
    handlers
        .register(StreamKind::Tcp, TestHandler::new(Behaviour::Echo))
        .unwrap();
    handlers
        .register(StreamKind::Kube, TestHandler::new(Behaviour::Echo))
        .unwrap();
    assert!(
        handlers
            .register(StreamKind::Ssh, TestHandler::new(Behaviour::Echo))
            .is_err()
    );
    let kinds = |ssh: bool, approved: &[ApprovedService]| {
        served(&local, approved)
            .served_kinds(ssh, &handlers)
            .map(|kinds| kinds.as_slice().to_vec())
    };
    assert_eq!(kinds(true, &[]), Some(vec![StreamKind::Ssh]));
    assert_eq!(kinds(false, &[]), None);
    assert_eq!(kinds(false, std::slice::from_ref(&billing)), None);
    assert_eq!(kinds(false, &[prod]), None);
    assert_eq!(
        kinds(true, &[grafana.clone(), billing]),
        Some(vec![StreamKind::Ssh, StreamKind::Tcp])
    );
    let directory = served(&local, std::slice::from_ref(&grafana));
    let entry = directory
        .find(StreamKind::Tcp, &ServiceName::new("grafana").unwrap())
        .unwrap();
    assert_eq!(entry.service, grafana);
    assert_eq!(entry.declared.address.as_deref(), Some(TCP_ADDRESS));
    assert!(
        directory
            .find(StreamKind::Kube, &ServiceName::new("grafana").unwrap())
            .is_none()
    );
}

#[test]
fn a_second_approval_of_the_same_service_is_ignored() {
    let declared = tcp(TCP_ADDRESS, None);
    let local = desired(&[&declared]);
    let grafana = approved(StreamKind::Tcp, "grafana");
    let twin = ApprovedService {
        id: "id-other".to_owned(),
        ..grafana.clone()
    };
    let directory = served(&local, &[grafana.clone(), twin]);
    assert_eq!(directory.len(), 1);
    assert!(directory.contains_id(&grafana.id));
    assert!(!directory.contains_id("id-other"));

    let withheld_first = approved_as("id-first", &tcp(OTHER_ADDRESS, None), json!({}));
    let matching_twin = approved_as("id-twin", &declared, json!({}));
    let decided = ServiceDirectory::decide(
        &local,
        &[withheld_first, matching_twin],
        &ServiceDirectory::default(),
    );
    assert_eq!(decided.directory.len(), 0);
    assert_eq!(decided.withheld.len(), 1);
}

#[test]
fn a_service_is_served_with_its_config_or_the_approved_settings_it_runs_or_not_at_all() {
    let config = tcp(TCP_ADDRESS, None);
    let changed = tcp(OTHER_ADDRESS, None);
    let old = approved_as("id-old", &config, json!({"idle_timeout_secs": 3600}));
    let new = approved_as("id-new", &changed, json!({}));
    let nothing = ServiceDirectory::default();
    let running_old =
        ServiceDirectory::decide(&desired(&[&config]), std::slice::from_ref(&old), &nothing);
    let running_unrelated = ServiceDirectory::decide(
        &desired(&[&tcp("10.0.0.7:3000", None)]),
        &[approved(StreamKind::Tcp, "grafana")],
        &nothing,
    );
    let relabeled = AnnouncedService {
        labels: [("team".to_owned(), "web".to_owned())].into(),
        ..tcp(TCP_ADDRESS, Some(3600))
    };
    let withheld_before =
        ServiceDirectory::decide(&desired(&[&changed]), std::slice::from_ref(&old), &nothing);
    assert_eq!(withheld_before.directory.len(), 0);
    let moved_again = tcp("10.0.0.7:3000", None);
    struct Case<'a> {
        name: &'a str,
        desired: ServiceAnnouncement,
        approved: Vec<ApprovedService>,
        last: &'a ServiceDirectory,
        served: Option<AnnouncedService>,
        withheld: Option<Vec<&'static str>>,
    }
    let cases = [
        Case {
            name: "the config equals the approved revision",
            desired: desired(&[&config]),
            approved: vec![old.clone()],
            last: &nothing,
            served: Some(config.clone()),
            withheld: None,
        },
        Case {
            name: "the config changed and the running settings are the approved ones",
            desired: desired(&[&changed]),
            approved: vec![old.clone()],
            last: &running_old.directory,
            served: Some(config.clone()),
            withheld: None,
        },
        Case {
            name: "the config changed and nothing runs",
            desired: desired(&[&changed]),
            approved: vec![old.clone()],
            last: &nothing,
            served: None,
            withheld: Some(vec!["address"]),
        },
        Case {
            name: "the config changed and what runs is not approved either",
            desired: desired(&[&changed]),
            approved: vec![old.clone()],
            last: &running_unrelated.directory,
            served: None,
            withheld: Some(vec!["address"]),
        },
        Case {
            name: "the change was approved",
            desired: desired(&[&changed]),
            approved: vec![new.clone()],
            last: &running_old.directory,
            served: Some(changed.clone()),
            withheld: None,
        },
        Case {
            name: "the first list carries no revision",
            desired: desired(&[&changed]),
            approved: vec![approved(StreamKind::Tcp, "grafana")],
            last: &running_old.directory,
            served: Some(changed.clone()),
            withheld: None,
        },
        Case {
            name: "the config equals the approved revision and differs from what runs only in labels and an explicit default",
            desired: desired(&[&relabeled]),
            approved: vec![old.clone()],
            last: &running_old.directory,
            served: Some(relabeled.clone()),
            withheld: None,
        },
        Case {
            name: "a withheld config was approved while the config moved on",
            desired: desired(&[&moved_again]),
            approved: vec![new.clone()],
            last: &withheld_before.directory,
            served: None,
            withheld: Some(vec!["address"]),
        },
        Case {
            name: "the service left the config",
            desired: desired(&[]),
            approved: vec![old.clone()],
            last: &running_old.directory,
            served: None,
            withheld: None,
        },
    ];
    for case in cases {
        let decided = ServiceDirectory::decide(&case.desired, &case.approved, case.last);
        assert_eq!(
            served_with(&decided.directory),
            case.served,
            "{}",
            case.name
        );
        assert_eq!(
            decided
                .withheld
                .first()
                .map(|withheld| withheld.differs.clone()),
            case.withheld,
            "{}",
            case.name
        );
        assert!(decided.withheld.len() <= 1, "{}", case.name);
    }
    let kept = ServiceDirectory::decide(
        &desired(&[&changed]),
        std::slice::from_ref(&old),
        &running_old.directory,
    );
    let before = running_old.directory.find(StreamKind::Tcp, &grafana());
    let after = kept.directory.find(StreamKind::Tcp, &grafana());
    assert!(Arc::ptr_eq(
        &before.unwrap().declared,
        &after.unwrap().declared
    ));
}

#[test]
fn an_approval_of_another_kind_or_with_unreadable_settings_holds_back_only_that_service() {
    let config = tcp(TCP_ADDRESS, None);
    let database = AnnouncedService {
        name: "grafana".to_owned(),
        ..postgres("db.internal", "/etc/ca.pem", PostgresAudit::default())
    };
    let tcp_approval_for_postgres = approved_as("id-tcp", &config, json!({}));
    let decided = ServiceDirectory::decide(
        &desired(&[&database]),
        std::slice::from_ref(&tcp_approval_for_postgres),
        &ServiceDirectory::default(),
    );
    assert_eq!(decided, Default::default());

    let loki = AnnouncedService {
        name: "loki".to_owned(),
        ..tcp("10.0.0.6:3100", None)
    };
    let unreadable = approved_as("id-grafana", &config, json!({"idle_timeout": 60}));
    let readable = approved_as("id-loki", &loki, json!({}));
    let decided = ServiceDirectory::decide(
        &desired(&[&config, &loki]),
        &[unreadable.clone(), readable.clone()],
        &ServiceDirectory::default(),
    );
    assert_eq!(decided.directory.len(), 1);
    assert!(decided.directory.contains_id(&readable.id));
    assert_eq!(decided.withheld.len(), 1);
    assert_eq!(decided.withheld[0].service, unreadable);
    assert_eq!(decided.withheld[0].differs, ["settings"]);
}

#[test]
fn settings_are_compared_typed_with_defaults_and_each_approved_field_counts() {
    let tcp_kind = ServiceKind::Tcp;
    let pg = ServiceKind::Postgres;
    let kube = ServiceKind::Kubernetes;
    let base_audit = PostgresAudit::default();
    let digest = PostgresAudit {
        queries: QueryAudit::Digest,
        ..base_audit
    };
    let shorter = PostgresAudit {
        max_query_bytes: 512,
        ..base_audit
    };
    let pg_approved = json!({"tls": {"ca_file": "/etc/ca.pem", "server_name": "db.internal"}});
    let pg_address = Some("db.internal:5432");
    let cases: Vec<(&str, AnnouncedService, ApprovedRevision, Vec<&str>)> = vec![
        (
            "tcp idle timeout omitted on both sides",
            tcp(TCP_ADDRESS, None),
            revision(tcp_kind, Some(TCP_ADDRESS), json!({})),
            vec![],
        ),
        (
            "tcp idle timeout filled in the approval only",
            tcp(TCP_ADDRESS, None),
            revision(
                tcp_kind,
                Some(TCP_ADDRESS),
                json!({"idle_timeout_secs": 3600}),
            ),
            vec![],
        ),
        (
            "tcp idle timeout filled in the config only",
            tcp(TCP_ADDRESS, Some(3600)),
            revision(tcp_kind, Some(TCP_ADDRESS), json!({})),
            vec![],
        ),
        (
            "tcp address only",
            tcp(OTHER_ADDRESS, None),
            revision(tcp_kind, Some(TCP_ADDRESS), json!({})),
            vec!["address"],
        ),
        (
            "tcp idle timeout only",
            tcp(TCP_ADDRESS, Some(60)),
            revision(tcp_kind, Some(TCP_ADDRESS), json!({})),
            vec!["idle_timeout_secs"],
        ),
        (
            "tcp address and idle timeout",
            tcp(OTHER_ADDRESS, Some(60)),
            revision(tcp_kind, Some(TCP_ADDRESS), json!({})),
            vec!["address", "idle_timeout_secs"],
        ),
        (
            "tcp settings that cannot be read",
            tcp(TCP_ADDRESS, None),
            revision(tcp_kind, Some(TCP_ADDRESS), json!({"idle_timeout": 60})),
            vec!["settings"],
        ),
        (
            "postgres audit omitted in the approval",
            postgres("db.internal", "/etc/ca.pem", base_audit),
            revision(pg, pg_address, pg_approved.clone()),
            vec![],
        ),
        (
            "postgres audit mode only",
            postgres("db.internal", "/etc/ca.pem", digest),
            revision(pg, pg_address, pg_approved.clone()),
            vec!["audit.queries"],
        ),
        (
            "postgres query size only",
            postgres("db.internal", "/etc/ca.pem", shorter),
            revision(pg, pg_address, pg_approved.clone()),
            vec!["audit.max_query_bytes"],
        ),
        (
            "postgres TLS name only",
            postgres("other.internal", "/etc/ca.pem", base_audit),
            revision(pg, pg_address, pg_approved.clone()),
            vec!["tls.server_name"],
        ),
        (
            "postgres TLS name set in the config only",
            AnnouncedService {
                postgres: Some(PostgresSettings {
                    tls: PostgresTls {
                        ca_file: Some("/etc/ca.pem".to_owned()),
                        server_name: None,
                    },
                    audit: base_audit,
                }),
                ..postgres("db.internal", "/etc/ca.pem", base_audit)
            },
            revision(pg, pg_address, pg_approved.clone()),
            vec!["tls.server_name"],
        ),
        (
            "postgres CA path only",
            postgres("db.internal", "/etc/other.pem", base_audit),
            revision(pg, pg_address, pg_approved.clone()),
            vec!["tls.ca_file"],
        ),
        (
            "postgres address only",
            postgres("db.internal", "/etc/ca.pem", base_audit),
            revision(pg, Some("db.internal:6432"), pg_approved),
            vec!["address"],
        ),
        (
            "kubernetes settings omitted on both sides",
            kubernetes(None),
            revision(kube, None, json!({})),
            vec![],
        ),
        (
            "kubernetes settings filled in the approval only",
            kubernetes(None),
            revision(
                kube,
                None,
                json!({"api": "in-cluster", "audit": "mutating"}),
            ),
            vec![],
        ),
        (
            "kubernetes compares no address",
            kubernetes(None),
            revision(kube, Some(TCP_ADDRESS), json!({})),
            vec![],
        ),
        (
            "kubernetes audit only",
            kubernetes(Some(KubernetesAudit::All)),
            revision(kube, None, json!({})),
            vec!["audit"],
        ),
    ];
    for (name, declared, approved, expected) in cases {
        assert_eq!(differences(&declared, &approved), expected, "{name}");
    }
}

pub(super) fn approvals(
    local: ServiceAnnouncement,
) -> (Approvals, watch::Receiver<Arc<ServiceDirectory>>) {
    let clock = ManualClock::new(SystemTime::now());
    let control = Arc::new(FakeServiceControl::new(
        Arc::new(TestPki::new()),
        clock.clone(),
        &[],
    ));
    let certificates = Arc::new(ServiceCertificates::new(
        control,
        clock,
        fixed(1.0),
        SERVICE_CERTIFICATE_BACKOFF,
    ));
    let mut handlers = HandlerRegistry::default();
    handlers
        .register(StreamKind::Tcp, TestHandler::new(Behaviour::Echo))
        .unwrap();
    let (directory, directory_changes) = watch::channel(Arc::new(ServiceDirectory::default()));
    let (served, _) = watch::channel(None);
    let approvals = Approvals::new(
        watch::channel(Arc::new(local)).1,
        Arc::new(handlers),
        directory,
        served,
        certificates,
    );
    (approvals, directory_changes)
}

fn unapproved_events(logs: &LogCapture) -> Vec<Value> {
    logs.text()
        .lines()
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .map(|line| line["fields"].clone())
        .filter(|fields| fields["event"] == UNAPPROVED)
        .collect()
}

#[test]
fn a_withheld_service_is_logged_once_per_transition_without_its_address() {
    let logs = LogCapture::default();
    let _guard = logs.install();
    let config = tcp(OTHER_ADDRESS, None);
    let loki = AnnouncedService {
        name: "loki".to_owned(),
        ..tcp("10.0.0.6:3100", None)
    };
    let (mut approvals, directory) = approvals(desired(&[&config, &loki]));
    let old = approved_as("id-old", &tcp(TCP_ADDRESS, None), json!({}));
    let loki_approved = approved_as("id-loki", &loki, json!({}));

    approvals.publish(std::slice::from_ref(&old));
    approvals.publish(std::slice::from_ref(&old));
    approvals.publish(&[old.clone(), loki_approved.clone()]);
    let events = unapproved_events(&logs);
    assert_eq!(events.len(), 1, "{events:?}");
    assert_eq!(events[0]["service"], "grafana");
    assert_eq!(events[0]["kind"], "tcp");
    assert_eq!(events[0]["service_id"], "id-old");
    assert_eq!(events[0]["differs"], "address");
    let line = events[0].to_string();
    assert!(
        !line.contains(TCP_ADDRESS) && !line.contains(OTHER_ADDRESS),
        "{line}"
    );
    assert_eq!(directory.borrow().len(), 1);
    assert!(served_with(&directory.borrow()).is_none());

    let new = approved_as("id-new", &config, json!({}));
    approvals.publish(&[new, loki_approved.clone()]);
    assert_eq!(served_with(&directory.borrow()), Some(config.clone()));
    assert_eq!(unapproved_events(&logs).len(), 1);
    approvals.publish(&[old, loki_approved]);
    assert_eq!(served_with(&directory.borrow()), None);
    assert_eq!(unapproved_events(&logs).len(), 2);
}

#[tokio::test]
async fn a_withdrawn_approval_drops_the_service_and_its_certificate() {
    let grafana = approved(StreamKind::Tcp, "grafana");
    let clock = ManualClock::new(SystemTime::now());
    let control = Arc::new(FakeServiceControl::new(
        Arc::new(TestPki::new()),
        clock.clone(),
        std::slice::from_ref(&grafana),
    ));
    let certificates = Arc::new(ServiceCertificates::new(
        control,
        clock,
        fixed(1.0),
        SERVICE_CERTIFICATE_BACKOFF,
    ));
    let mut handlers = HandlerRegistry::default();
    handlers
        .register(StreamKind::Tcp, TestHandler::new(Behaviour::Echo))
        .unwrap();
    let (directory, directory_changes) = watch::channel(Arc::new(ServiceDirectory::default()));
    let (served, served_changes) = watch::channel(None);
    let mut approvals = Approvals::new(
        watch::channel(Arc::new(local_services(std::slice::from_ref(&grafana)))).1,
        Arc::new(handlers),
        directory,
        served,
        certificates.clone(),
    );
    approvals.publish(std::slice::from_ref(&grafana));
    certificates.get(&grafana).await.unwrap();
    assert!(certificates.slot_serial(&grafana).is_some());
    assert_eq!(directory_changes.borrow().len(), 1);
    assert!(served_changes.borrow().is_some());

    let mut directory_changes = directory_changes;
    let mut served_changes = served_changes;
    directory_changes.mark_unchanged();
    served_changes.mark_unchanged();
    approvals.publish(std::slice::from_ref(&grafana));
    assert!(!directory_changes.has_changed().unwrap());
    assert!(!served_changes.has_changed().unwrap());
    assert!(certificates.slot_serial(&grafana).is_some());

    approvals.publish(&[]);
    assert!(directory_changes.has_changed().unwrap());
    assert!(served_changes.has_changed().unwrap());
    assert!(certificates.slot_serial(&grafana).is_none());
    assert_eq!(directory_changes.borrow().len(), 0);
    assert!(served_changes.borrow().is_none());
}

#[tokio::test]
async fn a_switch_between_the_lists_keeps_the_certificate_of_the_same_revision() {
    let clock = ManualClock::new(SystemTime::now());
    let grafana = approved_as("id-grafana", &tcp(TCP_ADDRESS, None), json!({}));
    let control = Arc::new(FakeServiceControl::new(
        Arc::new(TestPki::new()),
        clock.clone(),
        std::slice::from_ref(&grafana),
    ));
    let certificates = ServiceCertificates::new(
        control.clone(),
        clock,
        fixed(1.0),
        SERVICE_CERTIFICATE_BACKOFF,
    );
    let without_revision = ApprovedService {
        revision: None,
        ..grafana.clone()
    };
    certificates.get(&grafana).await.unwrap();
    let serial = certificates.slot_serial(&grafana);
    certificates.get(&without_revision).await.unwrap();
    certificates.get(&grafana).await.unwrap();
    assert_eq!(control.certificate_calls(), 1);
    assert_eq!(certificates.slot_serial(&without_revision), serial);
    let renamed = ApprovedService {
        name: ServiceName::new("loki").unwrap(),
        ..grafana.clone()
    };
    assert!(certificates.get(&renamed).await.is_err());
    assert_eq!(control.certificate_calls(), 2);
}
