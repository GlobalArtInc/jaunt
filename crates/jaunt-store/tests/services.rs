use jaunt_store::{
    AnnounceOutcome, Announced, AnnouncedService, Announcement, Labels, MAX_SERVICE_HISTORY,
    RevisionChange, RevisionOutcome, Service, ServiceApproval, ServiceApproveOutcome,
    ServiceChange, ServiceDecision, ServiceDecisionOutcome, ServiceKind, ServiceQuery,
    ServiceRejectOutcome, ServiceState, Store, same_settings,
};
use sqlx::SqlitePool;
use sqlx::sqlite::SqliteConnectOptions;
use tempfile::TempDir;

const RAW_NODE: &str = "INSERT INTO nodes (id, name, labels, hostname, tls_public_key, \
    ssh_host_public_key, tls_spki_sha256, ssh_host_key_fingerprint, state, approved_by, \
    created_at) VALUES (?, ?, '{}', 'h', 't', 's', 'f', 'f', ?, 'cli:root', 1)";

struct Fixture {
    store: Store,
    pool: SqlitePool,
    _dir: TempDir,
}

async fn fixture() -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("jaunt.db");
    let store = Store::open(&path).await.unwrap();
    store.migrate().await.unwrap();
    let pool = SqlitePool::connect_with(SqliteConnectOptions::new().filename(&path))
        .await
        .unwrap();
    for (id, state) in [("n1", "active"), ("n2", "active"), ("gone", "removed")] {
        sqlx::query(RAW_NODE)
            .bind(id)
            .bind(format!("node-{id}"))
            .bind(state)
            .execute(&pool)
            .await
            .unwrap();
    }
    Fixture {
        store,
        pool,
        _dir: dir,
    }
}

fn labels(pairs: &[(&str, &str)]) -> Labels {
    pairs
        .iter()
        .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
        .collect()
}

fn item(name: &str, env: &str, settings: &str) -> AnnouncedService {
    AnnouncedService {
        kind: ServiceKind::Tcp,
        name: name.to_owned(),
        labels: labels(&[("env", env)]),
        settings: settings.to_owned(),
        address_hint: Some("10.0.0.5:3000".to_owned()),
    }
}

impl Fixture {
    async fn announce_as(&self, node_id: &str, items: &[AnnouncedService], now: i64) -> Announced {
        self.announce_with(node_id, true, items, now).await
    }

    async fn announce_with(
        &self,
        node_id: &str,
        ssh_enabled: bool,
        items: &[AnnouncedService],
        now: i64,
    ) -> Announced {
        match self
            .store
            .services()
            .announce(&Announcement {
                node_id,
                ssh_enabled,
                services: items,
                now,
            })
            .await
            .unwrap()
        {
            AnnounceOutcome::Applied(announced) => announced,
            AnnounceOutcome::NodeNotActive => panic!("the node is not active"),
            AnnounceOutcome::TooMany => panic!("the announcement was refused as too many"),
        }
    }

    async fn approve(&self, id: &str, labels_override: Option<&Labels>) -> ServiceApproveOutcome {
        self.store
            .services()
            .approve(&ServiceApproval {
                id,
                approver: "web:admin",
                labels_override,
                now: 50,
            })
            .await
            .unwrap()
    }

    async fn reject(&self, id: &str) -> ServiceRejectOutcome {
        self.store.services().reject(&decision(id)).await.unwrap()
    }

    async fn remove(&self, id: &str) -> ServiceDecisionOutcome {
        self.store.services().remove(&decision(id)).await.unwrap()
    }

    async fn row(&self, id: &str) -> Service {
        self.store.services().get(id).await.unwrap().unwrap()
    }

    async fn all(&self) -> Vec<Service> {
        let mut services = Vec::new();
        for state in [
            ServiceState::Pending,
            ServiceState::Approved,
            ServiceState::Removed,
        ] {
            let page = self
                .store
                .services()
                .page(&ServiceQuery {
                    state: Some(state),
                    node_id: None,
                    after: None,
                    limit: 200,
                })
                .await
                .unwrap();
            services.extend(page.services);
        }
        services.sort_by_key(|service| (service.node_id.clone(), service.revision));
        services
    }
}

fn decision(id: &str) -> ServiceDecision<'_> {
    ServiceDecision {
        id,
        decided_by: "web:other",
        now: 60,
    }
}

fn requested(announced: &Announced) -> Vec<&Service> {
    announced
        .changes
        .iter()
        .filter_map(|change| match change {
            ServiceChange::Requested { service, .. } => Some(service),
            _ => None,
        })
        .collect()
}

#[tokio::test]
async fn a_new_service_is_pending_and_the_same_set_again_changes_nothing() {
    let f = fixture().await;
    let first = f
        .announce_as("n1", &[item("grafana", "prod", "{}")], 10)
        .await;
    let created = requested(&first);
    assert_eq!(created.len(), 1);
    assert_eq!(created[0].state, ServiceState::Pending);
    assert_eq!(created[0].revision, 1);
    assert!(created[0].announced && created[0].approved_by.is_none());
    assert_eq!(first.ssh_changed, None);

    let again = f
        .announce_as("n1", &[item("grafana", "prod", "{}")], 20)
        .await;
    assert_eq!(again, Announced::default());
    let stored = f.all().await;
    assert_eq!(stored.len(), 1);
    assert_eq!(stored[0].id, created[0].id);
    assert_eq!(stored[0].last_seen_at, 20);
    assert!(f.store.services().offered().await.unwrap().is_empty());
}

#[tokio::test]
async fn changed_labels_open_a_new_revision_while_the_approved_one_stays_in_effect() {
    let f = fixture().await;
    let first = f
        .announce_as("n1", &[item("grafana", "prod", "{}")], 10)
        .await;
    let pending_id = requested(&first)[0].id.clone();
    let ServiceApproveOutcome::Approved(approved) = f.approve(&pending_id, None).await else {
        panic!("approval refused");
    };
    assert_eq!(approved.service.state, ServiceState::Approved);
    assert_eq!(approved.service.approved_by.as_deref(), Some("web:admin"));

    let changed = f
        .announce_as("n1", &[item("grafana", "dev", "{}")], 20)
        .await;
    let revision = requested(&changed);
    assert_eq!(revision.len(), 1);
    assert_eq!(revision[0].revision, 2);
    assert_eq!(revision[0].labels, labels(&[("env", "dev")]));
    let offered = f.store.services().offered().await.unwrap();
    assert_eq!(offered.len(), 1);
    assert_eq!(offered[0].id, pending_id);
    assert_eq!(offered[0].labels, labels(&[("env", "prod")]));

    let back = f
        .announce_as("n1", &[item("grafana", "prod", "{}")], 30)
        .await;
    assert!(matches!(back.changes.as_slice(),
        [ServiceChange::Superseded(old)] if old.id == revision[0].id));
    assert_eq!(f.store.services().get(&revision[0].id).await.unwrap(), None);
    assert_eq!(
        f.store.services().offered().await.unwrap()[0].id,
        pending_id
    );
}

const TCP_SETTINGS: &str = "{\"idle_timeout_secs\":3600}";

fn sync_events(announced: &Announced) -> Vec<(&'static str, &str)> {
    announced
        .changes
        .iter()
        .filter_map(|change| match change {
            ServiceChange::OutOfSync(service) => Some(("out_of_sync", service.id.as_str())),
            ServiceChange::InSync(service) => Some(("in_sync", service.id.as_str())),
            _ => None,
        })
        .collect()
}

fn changes_of(announced: &Announced) -> Vec<RevisionChange> {
    announced
        .changes
        .iter()
        .filter_map(|change| match change {
            ServiceChange::Requested { change, .. } => Some(*change),
            _ => None,
        })
        .collect()
}

impl Fixture {
    async fn approved_grafana(&self) -> String {
        let first = self
            .announce_as("n1", &[item("grafana", "prod", TCP_SETTINGS)], 10)
            .await;
        assert_eq!(changes_of(&first), [RevisionChange::New]);
        let id = requested(&first)[0].id.clone();
        assert!(matches!(
            self.approve(&id, None).await,
            ServiceApproveOutcome::Approved(_)
        ));
        id
    }
}

#[tokio::test]
async fn a_changed_address_waits_while_the_approved_row_stays_as_approved_and_out_of_sync() {
    let f = fixture().await;
    let id = f.approved_grafana().await;
    let mut moved = item("grafana", "prod", TCP_SETTINGS);
    moved.address_hint = Some("10.0.0.6:3000".to_owned());

    let announced = f.announce_as("n1", std::slice::from_ref(&moved), 20).await;

    assert_eq!(changes_of(&announced), [RevisionChange::Settings]);
    let waiting = requested(&announced)[0].clone();
    assert_eq!(waiting.address_hint.as_deref(), Some("10.0.0.6:3000"));
    assert_eq!(waiting.revision, 2);
    assert_eq!(sync_events(&announced), [("out_of_sync", id.as_str())]);
    let approved = f.row(&id).await;
    assert_eq!(approved.state, ServiceState::Approved);
    assert_eq!(approved.address_hint.as_deref(), Some("10.0.0.5:3000"));
    assert_eq!(approved.settings, TCP_SETTINGS);
    assert_eq!(approved.last_seen_at, 20);
    assert!(!approved.in_sync);
    let services = f.store.services();
    assert!(services.served_by("n1", 64).await.unwrap().is_empty());
    let on = services.approved_on("n1", 64).await.unwrap();
    assert_eq!(on.len(), 1);
    assert_eq!(on[0].id, id);
    assert_eq!(on[0].address_hint.as_deref(), Some("10.0.0.5:3000"));

    let again = f.announce_as("n1", &[moved], 30).await;

    assert_eq!(again, Announced::default());
    assert_eq!(f.row(&waiting.id).await.last_seen_at, 30);
    assert!(!f.row(&id).await.in_sync);
}

#[tokio::test]
async fn a_labels_only_change_waits_and_keeps_the_approved_row_in_sync() {
    let f = fixture().await;
    let id = f.approved_grafana().await;

    let announced = f
        .announce_as("n1", &[item("grafana", "dev", TCP_SETTINGS)], 20)
        .await;

    assert_eq!(changes_of(&announced), [RevisionChange::Labels]);
    assert!(sync_events(&announced).is_empty());
    assert!(f.row(&id).await.in_sync);
    let served = f.store.services().served_by("n1", 64).await.unwrap();
    assert_eq!(served.len(), 1);
    assert_eq!(served[0].id, id);

    let mut both = item("grafana", "stage", "{\"idle_timeout_secs\":60}");
    both.address_hint = Some("10.0.0.5:3000".to_owned());
    let changed = f.announce_as("n1", &[both], 30).await;
    assert_eq!(changes_of(&changed), [RevisionChange::LabelsSettings]);
    assert_eq!(sync_events(&changed), [("out_of_sync", id.as_str())]);
}

#[tokio::test]
async fn returning_to_the_approved_config_drops_the_waiting_revision_and_restores_sync() {
    let f = fixture().await;
    let id = f.approved_grafana().await;
    let changed = f
        .announce_as(
            "n1",
            &[item("grafana", "prod", "{\"idle_timeout_secs\":60}")],
            20,
        )
        .await;
    let waiting = requested(&changed)[0].id.clone();

    let back = f
        .announce_as("n1", &[item("grafana", "prod", TCP_SETTINGS)], 30)
        .await;

    assert!(requested(&back).is_empty());
    assert!(
        back.changes
            .iter()
            .any(|change| matches!(change, ServiceChange::Superseded(old) if old.id == waiting))
    );
    assert_eq!(sync_events(&back), [("in_sync", id.as_str())]);
    assert_eq!(f.store.services().get(&waiting).await.unwrap(), None);
    assert!(f.row(&id).await.in_sync);
    assert_eq!(
        f.store.services().served_by("n1", 64).await.unwrap()[0].id,
        id
    );
    let quiet = f
        .announce_as("n1", &[item("grafana", "prod", TCP_SETTINGS)], 40)
        .await;
    assert_eq!(quiet, Announced::default());
}

#[tokio::test]
async fn a_row_written_before_the_settings_approval_stays_approved_for_the_same_config() {
    let f = fixture().await;
    let stored = "{\"audit\":{\"max_query_bytes\":4096,\"queries\":\"text\"},\
                  \"tls\":{\"server_name\":\"db-01\",\"ca_file\":\"/etc/jaunt/pg-ca.pem\"}}";
    sqlx::query(
        "INSERT INTO services (id, node_id, kind, name, labels, announced_labels, settings, \
         address_hint, state, revision, announced, approved_by, approved_at, created_at, \
         last_seen_at) VALUES ('old', 'n1', 'postgres', 'lk', '{\"env\":\"prod\"}', \
         '{\"env\":\"prod\"}', ?, '127.0.0.1:5432', 'approved', 1, 1, 'cli:root', 1, 1, 1)",
    )
    .bind(stored)
    .execute(&f.pool)
    .await
    .unwrap();
    let announced_settings = serde_json::to_string(&jaunt_proto::PostgresSettings {
        tls: jaunt_proto::PostgresTls {
            ca_file: Some("/etc/jaunt/pg-ca.pem".to_owned()),
            server_name: Some("db-01".to_owned()),
        },
        audit: jaunt_proto::PostgresAudit::default(),
    })
    .unwrap();
    assert_ne!(announced_settings, stored);
    let same = AnnouncedService {
        kind: ServiceKind::Postgres,
        name: "lk".to_owned(),
        labels: labels(&[("env", "prod")]),
        settings: announced_settings,
        address_hint: Some("127.0.0.1:5432".to_owned()),
    };

    let announced = f.announce_as("n1", &[same], 20).await;

    assert_eq!(announced, Announced::default());
    let rows = f.all().await;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].state, ServiceState::Approved);
    assert!(rows[0].in_sync);
    assert_eq!(rows[0].settings, stored);
    assert_eq!(rows[0].outcome, None);
    assert_eq!(
        f.store.services().served_by("n1", 64).await.unwrap().len(),
        1
    );
}

#[tokio::test]
async fn stored_settings_without_a_defaulted_field_equal_an_announcement_that_fills_it() {
    let f = fixture().await;
    let first = f
        .announce_as("n1", &[item("grafana", "prod", "{}")], 10)
        .await;
    let id = requested(&first)[0].id.clone();
    f.approve(&id, None).await;

    let filled = f
        .announce_as("n1", &[item("grafana", "prod", TCP_SETTINGS)], 20)
        .await;

    assert_eq!(filled, Announced::default());
    assert!(f.row(&id).await.in_sync);
}

#[test]
fn every_announced_setting_counts_and_defaults_and_key_order_do_not() {
    let pg = |ca: &str, server: &str, queries: &str, max: u32| {
        format!(
            "{{\"tls\":{{\"ca_file\":\"{ca}\",\"server_name\":\"{server}\"}},\
             \"audit\":{{\"queries\":\"{queries}\",\"max_query_bytes\":{max}}}}}"
        )
    };
    let base = pg("/ca.pem", "db-01", "text", 4096);
    let kube = "{\"api\":\"in-cluster\",\"audit\":\"mutating\"}";
    for (kind, a, b, same) in [
        (ServiceKind::Kubernetes, "{}", kube, true),
        (
            ServiceKind::Kubernetes,
            "{\"audit\":\"mutating\",\"api\":\"in-cluster\"}",
            kube,
            true,
        ),
        (ServiceKind::Kubernetes, "{\"audit\":\"all\"}", kube, false),
        (ServiceKind::Tcp, "{}", TCP_SETTINGS, true),
        (
            ServiceKind::Tcp,
            "{\"idle_timeout_secs\":60}",
            TCP_SETTINGS,
            false,
        ),
        (
            ServiceKind::Postgres,
            "{\"tls\":{\"ca_file\":\"/ca.pem\",\"server_name\":\"db-01\"}}",
            base.as_str(),
            true,
        ),
        (
            ServiceKind::Postgres,
            &pg("/other.pem", "db-01", "text", 4096),
            &base,
            false,
        ),
        (
            ServiceKind::Postgres,
            &pg("/ca.pem", "db-02", "text", 4096),
            &base,
            false,
        ),
        (
            ServiceKind::Postgres,
            &pg("/ca.pem", "db-01", "digest", 4096),
            &base,
            false,
        ),
        (
            ServiceKind::Postgres,
            &pg("/ca.pem", "db-01", "text", 1024),
            &base,
            false,
        ),
        (
            ServiceKind::Postgres,
            "{\"tls\":{\"ca_file\":\"/ca.pem\"}}",
            "{\"tls\":{\"ca_file\":\"/ca.pem\",\"server_name\":\"db-01\"}}",
            false,
        ),
        (ServiceKind::Tcp, "{\"a\":1}", "{\"a\":1}", true),
        (ServiceKind::Tcp, "{\"a\":1}", "{\"a\": 1}", false),
        (ServiceKind::Tcp, "{\"a\":1}", "{}", false),
    ] {
        assert_eq!(same_settings(kind, a, b), same, "{kind:?} {a} {b}");
        assert_eq!(same_settings(kind, b, a), same, "{kind:?} {b} {a}");
    }
}

#[tokio::test]
async fn decisions_record_who_closed_a_revision_and_an_approval_marks_the_one_it_replaces() {
    let f = fixture().await;
    let first = f.approved_grafana().await;
    let changed = f
        .announce_as("n1", &[item("grafana", "dev", TCP_SETTINGS)], 20)
        .await;
    let second = requested(&changed)[0].id.clone();

    let ServiceApproveOutcome::Approved(approved) = f.approve(&second, None).await else {
        panic!("approval refused");
    };

    let replaced = approved.replaced.unwrap();
    assert_eq!(replaced.id, first);
    assert_eq!(replaced.outcome, Some(RevisionOutcome::Replaced));
    let old = f.row(&first).await;
    assert_eq!(old.state, ServiceState::Removed);
    assert_eq!(old.outcome, Some(RevisionOutcome::Replaced));
    assert_eq!(
        (old.decided_by.as_deref(), old.decided_at),
        (Some("web:admin"), Some(50))
    );
    assert_eq!(old.approved_by.as_deref(), Some("web:admin"));
    let new = f.row(&second).await;
    assert_eq!(
        (
            new.state,
            new.outcome,
            new.decided_by.as_deref(),
            new.in_sync
        ),
        (ServiceState::Approved, None, None, true)
    );

    let waiting = requested(
        &f.announce_as("n1", &[item("grafana", "stage", TCP_SETTINGS)], 30)
            .await,
    )[0]
    .id
    .clone();
    assert!(matches!(
        f.reject(&waiting).await,
        ServiceRejectOutcome::Rejected(_)
    ));
    let rejected = f.row(&waiting).await;
    assert_eq!(
        (
            rejected.outcome,
            rejected.decided_by.as_deref(),
            rejected.decided_at
        ),
        (Some(RevisionOutcome::Rejected), Some("web:other"), Some(60))
    );
    assert!(matches!(
        f.remove(&second).await,
        ServiceDecisionOutcome::Done(_)
    ));
    let removed = f.row(&second).await;
    assert_eq!(
        (
            removed.state,
            removed.outcome,
            removed.decided_by.as_deref(),
            removed.decided_at
        ),
        (
            ServiceState::Removed,
            Some(RevisionOutcome::Removed),
            Some("web:other"),
            Some(60)
        )
    );
}

#[tokio::test]
async fn a_service_left_out_is_withdrawn_and_comes_back_without_approval() {
    let f = fixture().await;
    let first = f
        .announce_as("n1", &[item("grafana", "prod", "{}")], 10)
        .await;
    let id = requested(&first)[0].id.clone();
    f.approve(&id, None).await;

    let gone = f.announce_as("n1", &[], 20).await;
    assert!(matches!(gone.changes.as_slice(),
        [ServiceChange::Withdrawn(service)] if service.id == id && !service.announced
            && service.state == ServiceState::Approved));
    assert!(f.store.services().offered().await.unwrap().is_empty());
    assert_eq!(f.announce_as("n1", &[], 25).await, Announced::default());

    let back = f
        .announce_as("n1", &[item("grafana", "prod", "{}")], 30)
        .await;
    assert!(matches!(back.changes.as_slice(),
        [ServiceChange::Reannounced(service)] if service.id == id && service.announced));
    assert_eq!(f.store.services().offered().await.unwrap().len(), 1);
}

#[tokio::test]
async fn an_override_is_kept_and_the_agent_proposal_does_not_reopen_it() {
    let f = fixture().await;
    let first = f
        .announce_as("n1", &[item("grafana", "prod", "{}")], 10)
        .await;
    let id = requested(&first)[0].id.clone();
    let chosen = labels(&[("env", "staging")]);
    let ServiceApproveOutcome::Approved(approved) = f.approve(&id, Some(&chosen)).await else {
        panic!("approval refused");
    };
    assert_eq!(approved.service.labels, chosen);
    assert_eq!(
        approved.service.announced_labels,
        labels(&[("env", "prod")])
    );

    let again = f
        .announce_as("n1", &[item("grafana", "prod", "{}")], 20)
        .await;

    assert_eq!(again, Announced::default());
    assert_eq!(
        f.store.services().offered().await.unwrap()[0].labels,
        chosen
    );
}

#[tokio::test]
async fn an_approved_pair_belongs_to_one_active_node() {
    let f = fixture().await;
    let one = f
        .announce_as("n1", &[item("grafana", "prod", "{}")], 10)
        .await;
    let two = f
        .announce_as("n2", &[item("grafana", "prod", "{}")], 10)
        .await;
    let first = requested(&one)[0].id.clone();
    let second = requested(&two)[0].id.clone();
    assert!(matches!(
        f.approve(&first, None).await,
        ServiceApproveOutcome::Approved(_)
    ));

    assert_eq!(
        f.approve(&second, None).await,
        ServiceApproveOutcome::NameTaken {
            node_id: "n1".to_owned(),
            node_name: "node-n1".to_owned(),
        }
    );
    assert_eq!(
        f.store
            .services()
            .get(&second)
            .await
            .unwrap()
            .unwrap()
            .state,
        ServiceState::Pending
    );
    let mut other_kind = item("grafana", "prod", "{}");
    other_kind.kind = ServiceKind::Kubernetes;
    let kube = f
        .announce_as("n2", &[item("grafana", "prod", "{}"), other_kind], 20)
        .await;
    assert!(matches!(
        f.approve(&requested(&kube)[0].id, None).await,
        ServiceApproveOutcome::Approved(_)
    ));

    sqlx::query("UPDATE nodes SET state = 'removed' WHERE id = 'n1'")
        .execute(&f.pool)
        .await
        .unwrap();
    assert!(matches!(
        f.approve(&second, None).await,
        ServiceApproveOutcome::Approved(_)
    ));
    assert_eq!(
        f.approve(&first, None).await,
        ServiceApproveOutcome::NotPending(ServiceState::Approved)
    );
}

#[tokio::test]
async fn reject_takes_only_pending_and_remove_only_approved() {
    let f = fixture().await;
    let announced = f
        .announce_as(
            "n1",
            &[item("a", "prod", "{}"), item("b", "prod", "{}")],
            10,
        )
        .await;
    let ids: Vec<String> = requested(&announced)
        .iter()
        .map(|service| service.id.clone())
        .collect();
    let services = f.store.services();
    f.approve(&ids[1], None).await;

    assert_eq!(
        f.remove(&ids[0]).await,
        ServiceDecisionOutcome::WrongState(ServiceState::Pending)
    );
    assert!(matches!(f.reject(&ids[0]).await,
        ServiceRejectOutcome::Rejected(rejected) if rejected.service.state == ServiceState::Removed));
    assert_eq!(
        f.reject(&ids[1]).await,
        ServiceRejectOutcome::WrongState(ServiceState::Approved)
    );
    assert!(matches!(f.remove(&ids[1]).await,
        ServiceDecisionOutcome::Done(service) if service.state == ServiceState::Removed));
    assert_eq!(f.remove("missing").await, ServiceDecisionOutcome::NotFound);
    assert!(services.offered().await.unwrap().is_empty());
    assert_eq!(
        f.approve(&ids[0], None).await,
        ServiceApproveOutcome::NotPending(ServiceState::Removed)
    );

    let again = f
        .announce_as(
            "n1",
            &[item("a", "prod", "{}"), item("b", "prod", "{}")],
            20,
        )
        .await;
    let revisions: Vec<(&str, i64)> = requested(&again)
        .iter()
        .map(|service| (service.name.as_str(), service.revision))
        .collect();
    assert_eq!(revisions, [("b", 2)]);
}

#[tokio::test]
async fn a_removed_node_cannot_announce_and_the_ssh_flag_is_stored() {
    let f = fixture().await;
    let refused = f
        .store
        .services()
        .announce(&Announcement {
            node_id: "gone",
            ssh_enabled: true,
            services: &[item("a", "prod", "{}")],
            now: 10,
        })
        .await
        .unwrap();
    assert_eq!(refused, AnnounceOutcome::NodeNotActive);
    assert!(f.all().await.is_empty());

    assert!(
        f.store
            .nodes()
            .get("n1")
            .await
            .unwrap()
            .unwrap()
            .ssh_enabled
    );
    let off = f.announce_with("n1", false, &[], 10).await;
    assert_eq!(off.ssh_changed, Some(false));
    assert!(
        !f.store
            .nodes()
            .get("n1")
            .await
            .unwrap()
            .unwrap()
            .ssh_enabled
    );
    assert_eq!(
        f.announce_with("n1", false, &[], 11).await.ssh_changed,
        None
    );
    assert_eq!(
        f.announce_with("n1", true, &[], 12).await.ssh_changed,
        Some(true)
    );
}

#[tokio::test]
async fn rows_grow_only_by_an_admin_decision_while_the_content_stays_the_same() {
    let f = fixture().await;
    let same = [item("grafana", "prod", "{}")];
    let first = f.announce_as("n1", &same, 10).await;
    for now in 11..16 {
        assert_eq!(f.announce_as("n1", &same, now).await, Announced::default());
    }
    assert_eq!(f.all().await.len(), 1);

    let mut rejected = requested(&first)[0].id.clone();
    for (round, now) in (20..23).enumerate() {
        f.reject(&rejected).await;
        let next = [item("grafana", &format!("r{round}"), "{}")];
        let again = f.announce_as("n1", &next, now).await;
        rejected = requested(&again)[0].id.clone();
        for repeat in 1..4 {
            assert_eq!(
                f.announce_as("n1", &next, now + repeat * 100).await,
                Announced::default()
            );
        }
        assert_eq!(f.all().await.len(), round + 2);
    }
}

#[tokio::test]
async fn label_flips_keep_one_pending_row_and_never_touch_the_approved_one() {
    let f = fixture().await;
    let first = f
        .announce_as("n1", &[item("grafana", "prod", "{}")], 10)
        .await;
    let approved_id = requested(&first)[0].id.clone();
    f.approve(&approved_id, None).await;
    let mut superseded = Vec::new();
    let mut current = String::new();
    for flip in 0..200_i64 {
        let env = if flip % 2 == 0 { "dev" } else { "stage" };
        let announced = f
            .announce_as("n1", &[item("grafana", env, "{}")], 20 + flip)
            .await;
        let created = requested(&announced);
        assert_eq!(created.len(), 1, "{flip}");
        if !current.is_empty() {
            superseded.push(current.clone());
        }
        current = created[0].id.clone();
        let offered = f.store.services().offered().await.unwrap();
        assert_eq!(offered.len(), 1, "{flip}");
        assert_eq!(offered[0].id, approved_id, "{flip}");
        assert_eq!(offered[0].labels, labels(&[("env", "prod")]), "{flip}");
    }

    let rows = f.all().await;
    let count = |state: ServiceState| rows.iter().filter(|row| row.state == state).count();
    assert_eq!(count(ServiceState::Approved), 1);
    assert_eq!(count(ServiceState::Pending), 1);
    assert!(count(ServiceState::Removed) <= usize::try_from(MAX_SERVICE_HISTORY).unwrap());
    assert_eq!(rows.len(), 2);
    let approved = f.store.services().get(&approved_id).await.unwrap().unwrap();
    assert_eq!(approved.state, ServiceState::Approved);
    assert_eq!(approved.labels, labels(&[("env", "prod")]));

    assert_eq!(
        f.approve(&superseded[0], None).await,
        ServiceApproveOutcome::NotFound
    );
    assert_eq!(
        f.approve(superseded.last().unwrap(), None).await,
        ServiceApproveOutcome::NotFound
    );
    let ServiceApproveOutcome::Approved(approved) = f.approve(&current, None).await else {
        panic!("the current pending revision was not approved");
    };
    assert_eq!(approved.service.labels, labels(&[("env", "stage")]));
    assert_eq!(approved.replaced.map(|old| old.id), Some(approved_id));
}

#[tokio::test]
async fn at_most_eight_history_rows_are_kept_per_service_and_the_oldest_go_first() {
    let f = fixture().await;
    let same = [item("grafana", "prod", "{}")];
    let mut pending = requested(&f.announce_as("n1", &same, 10).await)[0]
        .id
        .clone();
    for round in 0..12_i64 {
        f.reject(&pending).await;
        let next = [item("grafana", &format!("r{round}"), "{}")];
        pending = requested(&f.announce_as("n1", &next, 20 + round).await)[0]
            .id
            .clone();
    }
    let ServiceApproveOutcome::Approved(_) = f.approve(&pending, None).await else {
        panic!("approval refused");
    };
    for round in 0..3_i64 {
        let changed = f
            .announce_as("n1", &[item("grafana", "dev", "{}")], 40 + round * 2)
            .await;
        let next = requested(&changed)[0].id.clone();
        f.approve(&next, None).await;
        f.announce_as("n1", &[item("grafana", "dev", "{}")], 41 + round * 2)
            .await;
        let back = f
            .announce_as("n1", &[item("grafana", "stage", "{}")], 41 + round * 2)
            .await;
        f.approve(&requested(&back)[0].id, None).await;
    }

    let rows = f.all().await;
    let history: Vec<i64> = rows
        .iter()
        .filter(|row| row.state == ServiceState::Removed)
        .map(|row| row.revision)
        .collect();
    let newest = rows.iter().map(|row| row.revision).max().unwrap();
    assert_eq!(history.len(), 8, "{history:?}");
    assert_eq!(history, ((newest - 8)..newest).collect::<Vec<_>>());
    assert_eq!(
        rows.iter()
            .filter(|row| row.state == ServiceState::Approved)
            .count(),
        1
    );
}

fn many(prefix: &str, count: usize) -> Vec<AnnouncedService> {
    (0..count)
        .map(|index| item(&format!("{prefix}{index}"), "prod", "{}"))
        .collect()
}

fn ids_in(rows: &[Service], state: ServiceState) -> Vec<String> {
    let mut ids: Vec<String> = rows
        .iter()
        .filter(|row| row.state == state)
        .map(|row| row.id.clone())
        .collect();
    ids.sort();
    ids
}

#[tokio::test]
async fn pending_rows_leave_with_the_set_so_new_names_cannot_pile_up() {
    let f = fixture().await;
    let mut previous: Vec<String> = Vec::new();
    for (round, prefix) in ["a", "b", "c"].into_iter().enumerate() {
        let announced = f
            .announce_as("n1", &many(prefix, 64), 10 + round as i64)
            .await;
        let withdrawn = announced
            .changes
            .iter()
            .filter(|change| matches!(change, ServiceChange::Withdrawn(_)))
            .count();
        assert_eq!(withdrawn, previous.len(), "{prefix}");
        for gone in &previous {
            assert_eq!(
                f.store.services().get(gone).await.unwrap(),
                None,
                "{prefix}"
            );
        }
        previous = requested(&announced)
            .iter()
            .map(|service| service.id.clone())
            .collect();
        assert_eq!(previous.len(), 64);
        assert_eq!(f.all().await.len(), 64, "{prefix}");
    }
    for now in 20..25 {
        assert_eq!(
            f.announce_as("n1", &many("c", 64), now).await,
            Announced::default()
        );
    }
    assert_eq!(f.all().await.len(), 64);
}

#[tokio::test]
async fn the_live_cap_refuses_a_whole_announcement_above_one_hundred_twenty_eight() {
    let f = fixture().await;
    let first = f.announce_as("n1", &many("a", 64), 10).await;
    for service in requested(&first) {
        assert!(matches!(
            f.approve(&service.id, None).await,
            ServiceApproveOutcome::Approved(_)
        ));
    }
    let second = f.announce_as("n1", &many("b", 64), 11).await;
    assert_eq!(f.all().await.len(), 128);
    f.approve(&requested(&second)[0].id, None).await;

    let at_cap = f.announce_as("n1", &many("c", 63), 12).await;
    assert_eq!(requested(&at_cap).len(), 63);
    let before = f.all().await;
    assert_eq!(ids_in(&before, ServiceState::Approved).len(), 65);
    assert_eq!(ids_in(&before, ServiceState::Pending).len(), 63);

    let refused = f
        .store
        .services()
        .announce(&Announcement {
            node_id: "n1",
            ssh_enabled: false,
            services: &many("d", 64),
            now: 13,
        })
        .await
        .unwrap();
    assert_eq!(refused, AnnounceOutcome::TooMany);
    let after = f.all().await;
    assert_eq!(after, before);
    assert!(
        f.store
            .nodes()
            .get("n1")
            .await
            .unwrap()
            .unwrap()
            .ssh_enabled
    );
}

#[tokio::test]
async fn a_node_reads_only_its_own_approved_and_announced_services() {
    let f = fixture().await;
    let first = f
        .announce_as(
            "n1",
            &[
                item("a", "prod", "{}"),
                item("b", "prod", "{}"),
                item("c", "prod", "{}"),
            ],
            10,
        )
        .await;
    let ids: Vec<String> = requested(&first)
        .iter()
        .map(|service| service.id.clone())
        .collect();
    for id in &ids[..2] {
        assert!(matches!(
            f.approve(id, None).await,
            ServiceApproveOutcome::Approved(_)
        ));
    }
    let other = f.announce_as("n2", &[item("z", "prod", "{}")], 10).await;
    let other_id = requested(&other)[0].id.clone();
    assert!(matches!(
        f.approve(&other_id, None).await,
        ServiceApproveOutcome::Approved(_)
    ));
    let names = |rows: Vec<Service>| -> Vec<String> {
        rows.into_iter().map(|service| service.name).collect()
    };
    let services = f.store.services();
    assert_eq!(
        names(services.served_by("n1", 64).await.unwrap()),
        ["a", "b"]
    );
    assert_eq!(names(services.served_by("n1", 1).await.unwrap()), ["a"]);
    assert_eq!(names(services.served_by("n2", 64).await.unwrap()), ["z"]);

    f.announce_as(
        "n1",
        &[item("a", "prod", "{}"), item("c", "prod", "{}")],
        20,
    )
    .await;
    assert_eq!(names(services.served_by("n1", 64).await.unwrap()), ["a"]);

    sqlx::query("UPDATE nodes SET state = 'removed' WHERE id = 'n1'")
        .execute(&f.pool)
        .await
        .unwrap();
    assert!(services.served_by("n1", 64).await.unwrap().is_empty());
    assert!(services.served_by("unknown", 64).await.unwrap().is_empty());
}

#[tokio::test]
async fn revisions_come_newest_first_and_pending_services_are_counted_on_active_nodes_only() {
    let fixture = fixture().await;
    let services = fixture.store.services();
    let first = requested(
        &fixture
            .announce_as("n1", &[item("grafana", "prod", "{}")], 10)
            .await,
    )[0]
    .id
    .clone();
    assert!(matches!(
        fixture.approve(&first, None).await,
        ServiceApproveOutcome::Approved(_)
    ));
    let second = requested(
        &fixture
            .announce_as("n1", &[item("grafana", "dev", "{}")], 20)
            .await,
    )[0]
    .id
    .clone();
    fixture
        .announce_as("n2", &[item("metrics", "prod", "{}")], 30)
        .await;
    sqlx::query(
        "INSERT INTO services (id, node_id, kind, name, labels, announced_labels, settings, \
         state, revision, announced, created_at, last_seen_at) \
         VALUES ('stale', 'gone', 'tcp', 'old', '{}', '{}', '{}', 'pending', 1, 1, 1, 1)",
    )
    .execute(&fixture.pool)
    .await
    .unwrap();

    let revisions = services.revisions(&first).await.unwrap().unwrap();
    let seen: Vec<(i64, ServiceState)> = revisions
        .iter()
        .map(|service| (service.revision, service.state))
        .collect();
    assert_eq!(
        seen,
        [(2, ServiceState::Pending), (1, ServiceState::Approved)]
    );
    assert_eq!(services.revisions(&second).await.unwrap().unwrap().len(), 2);
    assert_eq!(services.revisions("missing").await.unwrap(), None);
    assert_eq!(services.count_pending().await.unwrap(), 2);

    let live = services
        .of_states(&[ServiceState::Pending, ServiceState::Approved], 10)
        .await
        .unwrap();
    let names: Vec<(&str, i64)> = live
        .iter()
        .map(|service| (service.name.as_str(), service.revision))
        .collect();
    assert_eq!(
        names,
        [("grafana", 1), ("grafana", 2), ("metrics", 1), ("old", 1)]
    );
    assert_eq!(
        services
            .of_states(&[ServiceState::Approved], 10)
            .await
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        services
            .of_states(&[ServiceState::Pending], 1)
            .await
            .unwrap()
            .len(),
        1
    );
    assert!(services.of_states(&[], 10).await.unwrap().is_empty());
}

#[tokio::test]
async fn approved_on_reads_only_the_own_announced_rows_of_an_active_node() {
    let f = fixture().await;
    let first = f
        .announce_as(
            "n1",
            &[item("a", "prod", "{}"), item("b", "prod", "{}")],
            10,
        )
        .await;
    for service in requested(&first) {
        f.approve(&service.id, None).await;
    }
    let other = f.announce_as("n2", &[item("z", "prod", "{}")], 10).await;
    f.approve(&requested(&other)[0].id, None).await;
    let names = |rows: Vec<Service>| -> Vec<String> {
        rows.into_iter().map(|service| service.name).collect()
    };
    let services = f.store.services();
    assert_eq!(
        names(services.approved_on("n1", 64).await.unwrap()),
        ["a", "b"]
    );
    assert_eq!(names(services.approved_on("n2", 64).await.unwrap()), ["z"]);
    f.announce_as("n1", &[item("a", "prod", "{}")], 20).await;
    assert_eq!(names(services.approved_on("n1", 64).await.unwrap()), ["a"]);
    sqlx::query("UPDATE nodes SET state = 'removed' WHERE id = 'n1'")
        .execute(&f.pool)
        .await
        .unwrap();
    assert!(services.approved_on("n1", 64).await.unwrap().is_empty());
}

#[tokio::test]
async fn a_second_settings_change_replaces_the_waiting_revision() {
    let f = fixture().await;
    let id = f.approved_grafana().await;
    let mut moved = item("grafana", "prod", TCP_SETTINGS);
    moved.address_hint = Some("10.0.0.6:3000".to_owned());
    let first = f.announce_as("n1", std::slice::from_ref(&moved), 20).await;
    let stale = requested(&first)[0].id.clone();
    let mut again = item("grafana", "prod", "{\"idle_timeout_secs\":60}");
    again.address_hint = Some("10.0.0.7:3000".to_owned());

    let second = f.announce_as("n1", std::slice::from_ref(&again), 30).await;

    let waiting = requested(&second);
    assert_eq!(waiting.len(), 1);
    assert_eq!(waiting[0].address_hint.as_deref(), Some("10.0.0.7:3000"));
    assert_eq!(waiting[0].settings, "{\"idle_timeout_secs\":60}");
    assert_eq!(f.store.services().get(&stale).await.unwrap(), None);
    let pending: Vec<String> = f
        .all()
        .await
        .into_iter()
        .filter(|row| row.state == ServiceState::Pending)
        .map(|row| row.id)
        .collect();
    assert_eq!(pending, [waiting[0].id.clone()]);
    assert_eq!(
        f.approve(&stale, None).await,
        ServiceApproveOutcome::NotFound
    );
    assert!(sync_events(&second).is_empty());
    assert!(!f.row(&id).await.in_sync);
}

#[tokio::test]
async fn the_replaced_revision_records_the_approver_and_time_of_the_replacement() {
    let f = fixture().await;
    let first = f.approved_grafana().await;
    let changed = f
        .announce_as("n1", &[item("grafana", "dev", TCP_SETTINGS)], 20)
        .await;
    let second = requested(&changed)[0].id.clone();

    f.store
        .services()
        .approve(&ServiceApproval {
            id: &second,
            approver: "web:second",
            labels_override: None,
            now: 90,
        })
        .await
        .unwrap();

    let old = f.row(&first).await;
    assert_eq!(
        (old.decided_by.as_deref(), old.decided_at),
        (Some("web:second"), Some(90))
    );
    assert_eq!(old.approved_by.as_deref(), Some("web:admin"));
}
