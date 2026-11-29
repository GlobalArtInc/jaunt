use jaunt_store::{
    AnnounceOutcome, Announced, AnnouncedService, Announcement, ApproveEnrollment, ApproveOutcome,
    CreateOutcome, EnrollmentLimits, ForgetOutcome, JoinEnrollment, JoinOutcome, Labels,
    MAX_REJECTIONS_PER_NODE, NameScope, NewEnrollment, NewJoinToken, NewRevocation, NodeState,
    RejectionQuery, RevocationKind, Service, ServiceApproval, ServiceApproveOutcome, ServiceChange,
    ServiceDecision, ServiceKind, ServiceRejectOutcome, ServiceRejection, ServiceState, Store,
    service_fingerprint,
};
use sqlx::SqlitePool;
use sqlx::sqlite::SqliteConnectOptions;
use tempfile::TempDir;

const RAW_NODE: &str = "INSERT INTO nodes (id, name, labels, hostname, tls_public_key, \
    ssh_host_public_key, tls_spki_sha256, ssh_host_key_fingerprint, state, approved_by, \
    created_at) VALUES (?, ?, '{}', 'h', 't', 's', 'f', 'f', 'active', 'cli:root', 1)";

const TCP_SETTINGS: &str = "{\"idle_timeout_secs\":3600}";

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
    for id in ["n1", "n2"] {
        sqlx::query(RAW_NODE)
            .bind(id)
            .bind(format!("node-{id}"))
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

fn tcp(name: &str, env: &str) -> AnnouncedService {
    AnnouncedService {
        kind: ServiceKind::Tcp,
        name: name.to_owned(),
        labels: [("env".to_owned(), env.to_owned())].into(),
        settings: TCP_SETTINGS.to_owned(),
        address_hint: Some("10.0.0.5:3000".to_owned()),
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

impl Fixture {
    async fn announce(&self, node_id: &str, items: &[AnnouncedService], now: i64) -> Announced {
        match self
            .store
            .services()
            .announce(&Announcement {
                node_id,
                ssh_enabled: true,
                services: items,
                now,
            })
            .await
            .unwrap()
        {
            AnnounceOutcome::Applied(announced) => announced,
            other => panic!("the announcement was not applied: {other:?}"),
        }
    }

    async fn pending(&self, node_id: &str, item: &AnnouncedService, now: i64) -> String {
        let announced = self
            .announce(node_id, std::slice::from_ref(item), now)
            .await;
        let created = requested(&announced);
        assert_eq!(created.len(), 1, "{announced:?}");
        created[0].id.clone()
    }

    async fn approve(&self, id: &str) {
        let outcome = self
            .store
            .services()
            .approve(&ServiceApproval {
                id,
                approver: "web:admin",
                labels_override: None,
                now: 5,
            })
            .await
            .unwrap();
        assert!(matches!(outcome, ServiceApproveOutcome::Approved(_)));
    }

    async fn reject(&self, id: &str, now: i64) -> ServiceRejection {
        let outcome = self
            .store
            .services()
            .reject(&ServiceDecision {
                id,
                decided_by: "web:admin",
                now,
            })
            .await
            .unwrap();
        let ServiceRejectOutcome::Rejected(rejected) = outcome else {
            panic!("the rejection was refused: {outcome:?}");
        };
        rejected.rejection
    }

    async fn rejections(&self, node_id: &str) -> Vec<ServiceRejection> {
        self.store
            .services()
            .rejections(&RejectionQuery {
                node_id: node_id.to_owned(),
                after: None,
                limit: 200,
            })
            .await
            .unwrap()
            .rejections
    }

    async fn pending_count(&self, node_id: &str) -> usize {
        self.store
            .services()
            .page(&jaunt_store::ServiceQuery {
                state: Some(ServiceState::Pending),
                node_id: Some(node_id.to_owned()),
                after: None,
                limit: 200,
            })
            .await
            .unwrap()
            .services
            .len()
    }
}

#[tokio::test]
async fn a_rejected_announcement_repeated_creates_no_revision_and_is_marked_current() {
    let f = fixture().await;
    let id = f.pending("n1", &tcp("grafana", "prod"), 10).await;
    let rejection = f.reject(&id, 20).await;
    assert!(rejection.current);
    assert_eq!(
        (
            rejection.service_id.as_str(),
            rejection.rejected_by.as_str()
        ),
        (id.as_str(), "web:admin")
    );
    f.announce("n1", &[], 25).await;
    assert!(!f.rejections("n1").await[0].current);

    let again = f.announce("n1", &[tcp("grafana", "prod")], 30).await;

    assert_eq!(again, Announced::default());
    assert_eq!(f.pending_count("n1").await, 0);
    let stored = f.rejections("n1").await;
    assert_eq!(stored.len(), 1);
    assert_eq!((stored[0].current, stored[0].last_announced_at), (true, 30));
}

#[tokio::test]
async fn a_changed_label_address_or_setting_is_asked_again() {
    let mut labels = tcp("grafana", "dev");
    labels.labels.insert("team".to_owned(), "ops".to_owned());
    let mut address = tcp("grafana", "prod");
    address.address_hint = Some("10.0.0.6:3000".to_owned());
    let mut setting = tcp("grafana", "prod");
    setting.settings = "{\"idle_timeout_secs\":60}".to_owned();
    for changed in [labels, address, setting] {
        let f = fixture().await;
        let id = f.pending("n1", &tcp("grafana", "prod"), 10).await;
        let old = f.reject(&id, 20).await;

        let created = f.pending("n1", &changed, 30).await;

        assert_ne!(created, id, "{changed:?}");
        assert!(!f.rejections("n1").await[0].current, "{changed:?}");
        assert_eq!(f.rejections("n1").await[0].id, old.id);
    }
}

#[tokio::test]
async fn forgetting_a_current_rejection_asks_again_at_once_and_a_stale_one_does_not() {
    let f = fixture().await;
    let first = f.pending("n1", &tcp("grafana", "prod"), 10).await;
    let stale = f.reject(&first, 20).await;
    let second = f.pending("n1", &tcp("grafana", "dev"), 30).await;
    let current = f.reject(&second, 40).await;
    let services = f.store.services();

    let ForgetOutcome::Forgotten(forgotten) =
        services.forget_rejection(&stale.id, 50).await.unwrap()
    else {
        panic!("the stale rejection was not forgotten");
    };
    assert_eq!(forgotten.requested, None);
    assert_eq!(f.pending_count("n1").await, 0);

    let ForgetOutcome::Forgotten(forgotten) =
        services.forget_rejection(&current.id, 60).await.unwrap()
    else {
        panic!("the current rejection was not forgotten");
    };
    let requested = forgotten.requested.unwrap();
    assert_eq!(requested.service.state, ServiceState::Pending);
    assert_eq!(
        requested.service.announced_labels,
        tcp("grafana", "dev").labels
    );
    assert_eq!(requested.service.revision, 3);
    assert_eq!(
        services
            .get(&requested.service.id)
            .await
            .unwrap()
            .unwrap()
            .created_at,
        60
    );
    assert!(f.rejections("n1").await.is_empty());
    assert_eq!(
        services.forget_rejection(&current.id, 70).await.unwrap(),
        ForgetOutcome::NotFound
    );
    assert_eq!(
        f.announce("n1", &[tcp("grafana", "dev")], 80).await,
        Announced::default()
    );
}

#[tokio::test]
async fn forgetting_is_refused_whole_when_the_new_request_would_exceed_the_pending_cap() {
    let f = fixture().await;
    let id = f.pending("n1", &tcp("extra", "prod"), 10).await;
    let rejection = f.reject(&id, 20).await;
    let mut set: Vec<AnnouncedService> = (0..64).map(|i| tcp(&format!("s{i}"), "prod")).collect();
    set.push(tcp("extra", "prod"));
    f.announce("n1", &set, 30).await;
    assert_eq!(f.pending_count("n1").await, 64);

    let refused = f
        .store
        .services()
        .forget_rejection(&rejection.id, 40)
        .await
        .unwrap();

    assert_eq!(refused, ForgetOutcome::TooMany);
    assert_eq!(f.rejections("n1").await.len(), 1);
    assert_eq!(f.pending_count("n1").await, 64);
}

#[tokio::test]
async fn the_sixty_fifth_rejection_of_a_node_evicts_its_oldest() {
    let f = fixture().await;
    let cap = usize::try_from(MAX_REJECTIONS_PER_NODE).unwrap();
    let mut first = None;
    for index in 0..cap {
        let id = f
            .pending("n1", &tcp(&format!("s{index}"), "prod"), 10)
            .await;
        let rejection = f.reject(&id, 100 + i64::try_from(index).unwrap()).await;
        first.get_or_insert(rejection);
    }
    let other = f.pending("n2", &tcp("s0", "prod"), 10).await;
    f.reject(&other, 1).await;
    let id = f.pending("n1", &tcp("last", "prod"), 10).await;

    let outcome = f
        .store
        .services()
        .reject(&ServiceDecision {
            id: &id,
            decided_by: "web:admin",
            now: 500,
        })
        .await
        .unwrap();

    let ServiceRejectOutcome::Rejected(rejected) = outcome else {
        panic!("the rejection was refused");
    };
    let first = first.unwrap();
    assert_eq!(rejected.evicted.len(), 1);
    assert_eq!(rejected.evicted[0].id, first.id);
    let kept = f.rejections("n1").await;
    assert_eq!(kept.len(), cap);
    assert!(kept.iter().all(|rejection| rejection.id != first.id));
    assert!(
        kept.iter()
            .any(|rejection| rejection.id == rejected.rejection.id)
    );
    assert_eq!(f.rejections("n2").await.len(), 1);
}

#[derive(Debug, Clone, Copy)]
enum Removal {
    ByName,
    ByIdAndName,
    EnrolmentReplace,
    JoinTokenReplace,
    Revocation,
}

impl Fixture {
    async fn remove_node(&self, removal: Removal) {
        match removal {
            Removal::ByName => {
                self.store
                    .nodes()
                    .remove_by_name("node-n1", 30)
                    .await
                    .unwrap()
                    .unwrap();
            }
            Removal::ByIdAndName => {
                self.store
                    .nodes()
                    .remove_by_id_and_name("n1", "node-n1", 30)
                    .await
                    .unwrap()
                    .unwrap();
            }
            Removal::EnrolmentReplace => {
                let created = self
                    .store
                    .enrollments()
                    .create(
                        &NewEnrollment {
                            handle_hash: "handle-r".to_owned(),
                            code_hash: "code-r".to_owned(),
                            name: "node-n1".to_owned(),
                            labels: Labels::new(),
                            hostname: "h".to_owned(),
                            source_ip: "203.0.113.5".to_owned(),
                            peer_addr: "203.0.113.5".to_owned(),
                            tls_public_key: "tls-r".to_owned(),
                            ssh_host_public_key: "ssh-r".to_owned(),
                            replace_existing: true,
                            agent_version: "0.1.0".to_owned(),
                            ttl_secs: 900,
                        },
                        EnrollmentLimits {
                            max_pending: 10,
                            max_pending_per_ip: 10,
                        },
                        30,
                    )
                    .await
                    .unwrap();
                let CreateOutcome::Created(enrollment) = created else {
                    panic!("the enrolment was refused: {created:?}");
                };
                let approved = self
                    .store
                    .enrollments()
                    .approve_enrollment(ApproveEnrollment {
                        enrollment_id: &enrollment.id,
                        code_hash: &enrollment.code_hash,
                        approver: "cli:root",
                        labels_override: None,
                        tls_spki_sha256: "aa",
                        ssh_host_key_fingerprint: "SHA256:bb",
                        now: 31,
                    })
                    .await
                    .unwrap();
                assert!(
                    matches!(approved, ApproveOutcome::Approved(_)),
                    "{approved:?}"
                );
            }
            Removal::JoinTokenReplace => {
                let token = self
                    .store
                    .join_tokens()
                    .create(
                        &NewJoinToken {
                            hash: "hash-r".to_owned(),
                            scope: NameScope::Prefix("node-".to_owned()),
                            labels: Labels::new(),
                            services: Vec::new(),
                            max_uses: 1,
                            allow_replace: true,
                            created_by: "cli:root".to_owned(),
                            ttl_secs: 3600,
                        },
                        30,
                    )
                    .await
                    .unwrap();
                let joined = self
                    .store
                    .join_tokens()
                    .enroll(JoinEnrollment {
                        token_id: &token.id,
                        token_hash: "hash-r",
                        handle_hash: "handle-r",
                        name: "node-n1",
                        labels: &Labels::new(),
                        hostname: "h",
                        source_ip: "203.0.113.5",
                        peer_addr: "203.0.113.5",
                        tls_public_key: "tls-r",
                        ssh_host_public_key: "ssh-r",
                        tls_spki_sha256: "aa",
                        ssh_host_key_fingerprint: "SHA256:bb",
                        replace_existing: true,
                        agent_version: "0.1.0",
                        approved_by: "join-token:r",
                        ttl_secs: 900,
                        now: 31,
                    })
                    .await
                    .unwrap();
                assert!(matches!(joined, JoinOutcome::Joined(_)), "{joined:?}");
            }
            Removal::Revocation => {
                let revoked = self
                    .store
                    .revocations()
                    .insert(
                        &NewRevocation {
                            kind: RevocationKind::Node,
                            subject: "n1".to_owned(),
                            reason: "stolen".to_owned(),
                            created_by: "cli:root".to_owned(),
                        },
                        30,
                    )
                    .await
                    .unwrap();
                assert!(revoked.removed_node.is_some());
            }
        }
    }
}

#[tokio::test]
async fn every_way_of_removing_a_node_deletes_its_rejections_and_only_its_own() {
    for removal in [
        Removal::ByName,
        Removal::ByIdAndName,
        Removal::EnrolmentReplace,
        Removal::JoinTokenReplace,
        Removal::Revocation,
    ] {
        let f = fixture().await;
        for node in ["n1", "n2"] {
            let id = f.pending(node, &tcp("grafana", "prod"), 10).await;
            f.reject(&id, 20).await;
        }

        f.remove_node(removal).await;

        let node = f.store.nodes().get("n1").await.unwrap().unwrap();
        assert_eq!(node.state, NodeState::Removed, "{removal:?}");
        assert!(f.rejections("n1").await.is_empty(), "{removal:?}");
        assert_eq!(f.rejections("n2").await.len(), 1, "{removal:?}");
    }
}

#[tokio::test]
async fn a_revision_of_a_removed_node_cannot_be_rejected_and_leaves_no_rejection() {
    let f = fixture().await;
    let id = f.pending("n1", &tcp("grafana", "prod"), 10).await;
    f.store
        .nodes()
        .remove_by_name("node-n1", 15)
        .await
        .unwrap()
        .unwrap();

    let refused = f
        .store
        .services()
        .reject(&ServiceDecision {
            id: &id,
            decided_by: "web:admin",
            now: 20,
        })
        .await
        .unwrap();

    assert_eq!(refused, ServiceRejectOutcome::NodeNotActive);
    assert!(f.rejections("n1").await.is_empty());
    let row = f.store.services().get(&id).await.unwrap().unwrap();
    assert_eq!((row.state, row.outcome), (ServiceState::Pending, None));
}

#[tokio::test]
async fn forgetting_a_rejection_of_a_node_no_longer_active_deletes_it_and_asks_nothing() {
    let f = fixture().await;
    let id = f.pending("n1", &tcp("grafana", "prod"), 10).await;
    let rejection = f.reject(&id, 20).await;
    sqlx::query("UPDATE nodes SET state = 'removed', removed_at = 25 WHERE id = 'n1'")
        .execute(&f.pool)
        .await
        .unwrap();

    let outcome = f
        .store
        .services()
        .forget_rejection(&rejection.id, 30)
        .await
        .unwrap();

    assert_eq!(outcome, ForgetOutcome::NodeNotActive);
    assert!(f.rejections("n1").await.is_empty());
    assert_eq!(f.pending_count("n1").await, 0);
    assert_eq!(
        f.store
            .services()
            .forget_rejection(&rejection.id, 40)
            .await
            .unwrap(),
        ForgetOutcome::NotFound
    );
}

#[tokio::test]
async fn announcing_an_earlier_rejected_configuration_makes_only_that_rejection_current() {
    let f = fixture().await;
    let first = f.pending("n1", &tcp("grafana", "prod"), 10).await;
    let older = f.reject(&first, 20).await;
    let second = f.pending("n1", &tcp("grafana", "dev"), 30).await;
    let newer = f.reject(&second, 40).await;

    let again = f.announce("n1", &[tcp("grafana", "prod")], 50).await;

    assert_eq!(again, Announced::default());
    let current: Vec<(String, bool)> = f
        .rejections("n1")
        .await
        .into_iter()
        .map(|rejection| (rejection.id, rejection.current))
        .collect();
    assert_eq!(current, [(older.id, true), (newer.id, false)]);
}

#[tokio::test]
async fn the_database_holds_at_most_one_current_rejection_per_service() {
    let f = fixture().await;
    let id = f.pending("n1", &tcp("grafana", "prod"), 10).await;
    f.reject(&id, 20).await;

    let second = sqlx::query(
        "INSERT INTO service_rejections (id, node_id, kind, name, fingerprint, labels, \
         settings, address_hint, service_id, rejected_by, rejected_at, last_announced_at, \
         current) VALUES ('r-2', 'n1', 'tcp', 'grafana', 'other', '{}', '{}', NULL, 's', \
         'web:admin', 30, 30, 1)",
    )
    .execute(&f.pool)
    .await;

    assert!(second.is_err());
    assert_eq!(f.rejections("n1").await.len(), 1);
}

#[tokio::test]
async fn rejections_made_within_one_second_never_evict_the_one_just_made() {
    let f = fixture().await;
    let mut made = Vec::new();
    let mut evicted = Vec::new();
    for index in 0..70 {
        let id = f
            .pending("n1", &tcp(&format!("s{index}"), "prod"), 10)
            .await;
        let outcome = f
            .store
            .services()
            .reject(&ServiceDecision {
                id: &id,
                decided_by: "web:admin",
                now: 100,
            })
            .await
            .unwrap();
        let ServiceRejectOutcome::Rejected(rejected) = outcome else {
            panic!("the rejection was refused");
        };
        assert!(
            rejected
                .evicted
                .iter()
                .all(|gone| gone.id != rejected.rejection.id),
            "{index}"
        );
        made.push(rejected.rejection.id.clone());
        evicted.extend(rejected.evicted.into_iter().map(|gone| gone.id));
    }

    let kept: Vec<String> = f
        .rejections("n1")
        .await
        .into_iter()
        .map(|rejection| rejection.id)
        .collect();
    assert_eq!(kept.len(), 64);
    assert_eq!(evicted.len(), 6);
    let distinct: std::collections::BTreeSet<&String> = evicted.iter().collect();
    assert_eq!(distinct.len(), 6);
    assert!(kept.contains(made.last().unwrap()));
    assert!(evicted.iter().all(|gone| !kept.contains(gone)));
}

#[tokio::test]
async fn a_rejected_change_keeps_the_approved_revision_out_of_sync_and_away_from_v1_agents() {
    let f = fixture().await;
    let approved = f.pending("n1", &tcp("grafana", "prod"), 10).await;
    f.approve(&approved).await;
    let mut moved = tcp("grafana", "prod");
    moved.address_hint = Some("10.0.0.6:3000".to_owned());
    let waiting = f.pending("n1", &moved, 20).await;
    f.reject(&waiting, 30).await;

    let again = f.announce("n1", std::slice::from_ref(&moved), 40).await;

    assert!(requested(&again).is_empty());
    let row = f.store.services().get(&approved).await.unwrap().unwrap();
    assert_eq!(
        (row.state, row.in_sync, row.address_hint.as_deref()),
        (ServiceState::Approved, false, Some("10.0.0.5:3000"))
    );
    assert!(
        f.store
            .services()
            .served_by("n1", 64)
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        f.store
            .services()
            .approved_on("n1", 64)
            .await
            .unwrap()
            .len(),
        1
    );
    assert!(f.rejections("n1").await[0].current);
}

#[tokio::test]
async fn a_rejection_on_one_node_leaves_the_same_service_approved_on_another_node() {
    let f = fixture().await;
    let theirs = f.pending("n2", &tcp("grafana", "prod"), 10).await;
    f.approve(&theirs).await;
    let ours = f.pending("n1", &tcp("grafana", "prod"), 10).await;
    f.reject(&ours, 20).await;

    let again = f.announce("n2", &[tcp("grafana", "prod")], 30).await;

    assert_eq!(again, Announced::default());
    let row = f.store.services().get(&theirs).await.unwrap().unwrap();
    assert_eq!((row.state, row.in_sync), (ServiceState::Approved, true));
    assert_eq!(f.store.services().offered().await.unwrap().len(), 1);
    assert!(f.rejections("n2").await.is_empty());
}

#[tokio::test]
async fn announcing_the_approved_revision_again_clears_the_current_rejection() {
    let f = fixture().await;
    let approved = f.pending("n1", &tcp("grafana", "prod"), 10).await;
    f.approve(&approved).await;
    let waiting = f.pending("n1", &tcp("grafana", "dev"), 20).await;
    f.reject(&waiting, 30).await;
    assert!(f.rejections("n1").await[0].current);

    let back = f.announce("n1", &[tcp("grafana", "prod")], 40).await;

    assert_eq!(back, Announced::default());
    let stored = f.rejections("n1").await;
    assert_eq!(stored.len(), 1);
    assert!(!stored[0].current);
}

#[test]
fn the_fingerprint_follows_the_typed_settings_and_not_their_spelling() {
    let base = tcp("grafana", "prod");
    let mut defaulted = base.clone();
    defaulted.settings = "{}".to_owned();
    let mut spaced = base.clone();
    spaced.settings = "{ \"idle_timeout_secs\" : 3600 }".to_owned();
    let mut kube = AnnouncedService {
        kind: ServiceKind::Kubernetes,
        name: "prod-eu".to_owned(),
        labels: base.labels.clone(),
        settings: "{\"audit\":\"mutating\",\"api\":\"in-cluster\"}".to_owned(),
        address_hint: None,
    };
    let kube_fingerprint = service_fingerprint(&kube);
    kube.settings = "{\"api\":\"in-cluster\"}".to_owned();
    let mut other = base.clone();
    other.settings = "{\"idle_timeout_secs\":60}".to_owned();
    let mut unparsed = base.clone();
    unparsed.settings = "{\"unknown\":1}".to_owned();

    let fingerprint = service_fingerprint(&base);

    assert_eq!(fingerprint.len(), 64);
    assert!(fingerprint.bytes().all(|byte| byte.is_ascii_hexdigit()));
    assert_eq!(service_fingerprint(&defaulted), fingerprint);
    assert_eq!(service_fingerprint(&spaced), fingerprint);
    assert_eq!(service_fingerprint(&kube), kube_fingerprint);
    assert_ne!(service_fingerprint(&other), fingerprint);
    assert_ne!(service_fingerprint(&unparsed), fingerprint);
    assert_ne!(
        service_fingerprint(&unparsed),
        service_fingerprint(&AnnouncedService {
            settings: "{\"unknown\": 1}".to_owned(),
            ..unparsed.clone()
        })
    );
}

#[tokio::test]
async fn a_join_token_allowance_does_not_approve_an_announcement_that_was_rejected() {
    let f = fixture().await;
    let kube = AnnouncedService {
        kind: ServiceKind::Kubernetes,
        name: "prod-eu".to_owned(),
        labels: [("env".to_owned(), "prod".to_owned())].into(),
        settings: "{\"api\":\"in-cluster\",\"audit\":\"mutating\"}".to_owned(),
        address_hint: None,
    };
    let id = f.pending("n1", &kube, 10).await;
    f.reject(&id, 20).await;
    f.announce("n1", &[], 25).await;
    sqlx::query(
        "INSERT INTO node_service_allowances (node_id, kind, name, labels, granted_by, \
         created_at) VALUES ('n1', 'kubernetes', 'prod-eu', '{\"env\":\"prod\"}', \
         'join-token:j1', 1)",
    )
    .execute(&f.pool)
    .await
    .unwrap();

    let again = f.announce("n1", std::slice::from_ref(&kube), 30).await;

    assert_eq!(again, Announced::default());
    assert!(
        f.store
            .services()
            .approved_on("n1", 64)
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(f.pending_count("n1").await, 0);
}

#[test]
fn changing_the_canonical_fingerprint_form_makes_every_stored_rejection_ask_again() {
    let item = AnnouncedService {
        kind: ServiceKind::Tcp,
        name: "grafana".to_owned(),
        labels: [
            ("team".to_owned(), "ops".to_owned()),
            ("env".to_owned(), "prod".to_owned()),
        ]
        .into(),
        settings: "{\"idle_timeout_secs\":600}".to_owned(),
        address_hint: Some("10.0.0.5:3000".to_owned()),
    };

    assert_eq!(
        service_fingerprint(&item),
        "14ee94271074b6e3df6d7abac0f4ba1b032ed3e2417a0a5973c39aa000bc6160"
    );
}
