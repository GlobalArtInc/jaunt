use std::path::PathBuf;

use jaunt_proto::{ServiceAllowance, ServiceKind as WireKind};
use jaunt_store::{
    AnnounceOutcome, Announced, AnnouncedService, Announcement, JoinEnrollment, JoinOutcome,
    JoinToken, Labels, NameScope, NewJoinToken, RevisionChange, Service, ServiceApproval,
    ServiceApproveOutcome, ServiceChange, ServiceDecision, ServiceDecisionOutcome, ServiceKind,
    ServiceQuery, ServiceRejectOutcome, ServiceState, Store,
};
use sqlx::sqlite::SqliteConnectOptions;
use sqlx::{Row, SqlitePool};
use tempfile::TempDir;

const NOW: i64 = 10_000;
const KUBE_SETTINGS: &str = "{\"api\":\"in-cluster\",\"audit\":\"mutating\"}";
const PROD: &[(&str, &str)] = &[("env", "prod")];

struct Fixture {
    store: Store,
    path: PathBuf,
    _dir: TempDir,
}

async fn fixture() -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("jaunt.db");
    let store = Store::open(&path).await.unwrap();
    store.migrate().await.unwrap();
    Fixture {
        store,
        path,
        _dir: dir,
    }
}

fn labels(pairs: &[(&str, &str)]) -> Labels {
    pairs
        .iter()
        .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
        .collect()
}

fn allowance(kind: WireKind, name: &str, pinned: &[(&str, &str)]) -> ServiceAllowance {
    ServiceAllowance {
        kind,
        name: name.to_owned(),
        labels: labels(pinned),
    }
}

fn prod(name: &str) -> ServiceAllowance {
    allowance(WireKind::Kubernetes, name, PROD)
}

fn new_token(hash: &str, services: Vec<ServiceAllowance>, allow_replace: bool) -> NewJoinToken {
    NewJoinToken {
        hash: hash.to_owned(),
        scope: NameScope::Prefix("kube-".to_owned()),
        labels: Labels::new(),
        services,
        max_uses: 5,
        allow_replace,
        created_by: "cli:root".to_owned(),
        ttl_secs: 3600,
    }
}

fn kube(name: &str, announced: &[(&str, &str)]) -> AnnouncedService {
    AnnouncedService {
        kind: ServiceKind::Kubernetes,
        name: name.to_owned(),
        labels: labels(announced),
        settings: KUBE_SETTINGS.to_owned(),
        address_hint: None,
    }
}

fn addressed(kind: ServiceKind, name: &str) -> AnnouncedService {
    AnnouncedService {
        kind,
        name: name.to_owned(),
        labels: Labels::new(),
        settings: "{}".to_owned(),
        address_hint: Some("10.0.0.5:5432".to_owned()),
    }
}

fn pre_approved(announced: &Announced) -> Vec<(&Service, &str)> {
    announced
        .changes
        .iter()
        .filter_map(|change| match change {
            ServiceChange::PreApproved {
                service,
                approved_by,
            } => Some((service, approved_by.as_str())),
            _ => None,
        })
        .collect()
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

fn pre_approved_names(announced: &Announced) -> Vec<&str> {
    let mut names: Vec<&str> = pre_approved(announced)
        .into_iter()
        .map(|(service, _)| service.name.as_str())
        .collect();
    names.sort_unstable();
    names
}

impl Fixture {
    async fn token(&self, hash: &str, services: Vec<ServiceAllowance>) -> JoinToken {
        self.store
            .join_tokens()
            .create(&new_token(hash, services, true), NOW)
            .await
            .unwrap()
    }

    async fn join_as(&self, token: &JoinToken, hash: &str, name: &str, replace: bool) -> String {
        let approved_by = format!("join-token:{}", token.id);
        let outcome = self
            .store
            .join_tokens()
            .enroll(JoinEnrollment {
                token_id: &token.id,
                token_hash: hash,
                handle_hash: &format!("handle-{name}-{replace}"),
                name,
                labels: &Labels::new(),
                hostname: "host.example.com",
                source_ip: "203.0.113.5",
                peer_addr: "203.0.113.5",
                tls_public_key: "tls",
                ssh_host_public_key: "ssh",
                tls_spki_sha256: "aa",
                ssh_host_key_fingerprint: "SHA256:bb",
                replace_existing: replace,
                agent_version: "0.1.0",
                approved_by: &approved_by,
                ttl_secs: 900,
                now: NOW,
            })
            .await
            .unwrap();
        match outcome {
            JoinOutcome::Joined(joined) => joined.node.id,
            other => panic!("unexpected {other:?}"),
        }
    }

    async fn join(&self, token: &JoinToken, hash: &str, name: &str) -> String {
        self.join_as(token, hash, name, false).await
    }

    async fn try_announce(
        &self,
        node_id: &str,
        services: &[AnnouncedService],
        now: i64,
    ) -> AnnounceOutcome {
        self.store
            .services()
            .announce(&Announcement {
                node_id,
                ssh_enabled: false,
                services,
                now,
            })
            .await
            .unwrap()
    }

    async fn announce(&self, node_id: &str, services: &[AnnouncedService], now: i64) -> Announced {
        match self.try_announce(node_id, services, now).await {
            AnnounceOutcome::Applied(announced) => announced,
            other => panic!("unexpected {other:?}"),
        }
    }

    async fn state_of(&self, node_id: &str, name: &str) -> Vec<(i64, ServiceState)> {
        let mut rows: Vec<(i64, ServiceState)> = self
            .live_and_removed(node_id)
            .await
            .into_iter()
            .filter(|service| service.name == name)
            .map(|service| (service.revision, service.state))
            .collect();
        rows.sort_by_key(|row| row.0);
        rows
    }

    async fn live_and_removed(&self, node_id: &str) -> Vec<Service> {
        let mut found = Vec::new();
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
                    node_id: Some(node_id.to_owned()),
                    after: None,
                    limit: 200,
                })
                .await
                .unwrap();
            found.extend(page.services);
        }
        found
    }

    async fn allowances(&self, node_id: &str) -> Vec<(String, String, String, String)> {
        let pool = SqlitePool::connect_with(SqliteConnectOptions::new().filename(&self.path))
            .await
            .unwrap();
        let rows = sqlx::query(
            "SELECT kind, name, labels, granted_by FROM node_service_allowances \
             WHERE node_id = ? ORDER BY kind, name",
        )
        .bind(node_id)
        .fetch_all(&pool)
        .await
        .unwrap();
        pool.close().await;
        rows.iter()
            .map(|row| {
                (
                    row.get("kind"),
                    row.get("name"),
                    row.get("labels"),
                    row.get("granted_by"),
                )
            })
            .collect()
    }

    async fn allowance_names(&self, node_id: &str) -> Vec<String> {
        self.allowances(node_id)
            .await
            .into_iter()
            .map(|(_, name, _, _)| name)
            .collect()
    }

    async fn admin_approve(&self, id: &str, now: i64) -> ServiceApproveOutcome {
        self.store
            .services()
            .approve(&ServiceApproval {
                id,
                approver: "web:admin",
                labels_override: None,
                now,
            })
            .await
            .unwrap()
    }
}

#[tokio::test]
async fn a_token_keeps_its_allowances_in_order_and_refuses_a_bad_set_before_storing_it() {
    let f = fixture().await;
    let token = f
        .token(
            "hash-a",
            vec![
                prod("prod-us"),
                allowance(
                    WireKind::Kubernetes,
                    "prod-eu",
                    &[("team", "payments"), ("env", "prod")],
                ),
            ],
        )
        .await;
    let bare = f.token("hash-b", Vec::new()).await;

    assert_eq!(
        token.services,
        vec![
            allowance(
                WireKind::Kubernetes,
                "prod-eu",
                &[("env", "prod"), ("team", "payments")]
            ),
            prod("prod-us"),
        ]
    );
    assert!(bare.services.is_empty());

    let numbered = |count: usize| -> Vec<ServiceAllowance> {
        (0..count).map(|index| prod(&format!("c{index}"))).collect()
    };
    let refused_sets = [
        numbered(9),
        vec![prod("prod-eu"), prod("prod-eu")],
        vec![
            prod("prod-eu"),
            allowance(WireKind::Kubernetes, "prod-eu", &[("env", "dev")]),
        ],
        vec![allowance(WireKind::Kubernetes, "", &[])],
    ];
    for (index, services) in refused_sets.into_iter().enumerate() {
        let refused = f
            .store
            .join_tokens()
            .create(
                &new_token(&format!("hash-bad-{index}"), services, false),
                NOW,
            )
            .await;
        assert!(refused.is_err(), "{index}");
    }
    let listed = f.store.join_tokens().list().await.unwrap();
    assert_eq!(listed.len(), 2, "{listed:?}");
    assert!(listed.contains(&token) && listed.contains(&bare));
    assert_eq!(f.token("hash-eight", numbered(8)).await.services.len(), 8);
}

#[tokio::test]
async fn only_an_allowed_kubernetes_service_of_a_node_joined_with_the_token_is_approved_at_once() {
    let f = fixture().await;
    let token = f
        .token(
            "hash-a",
            vec![
                prod("prod-eu"),
                allowance(WireKind::Postgres, "lk", &[]),
                allowance(WireKind::Tcp, "grafana", &[]),
            ],
        )
        .await;
    let bare = f.token("hash-b", Vec::new()).await;
    let node = f.join(&token, "hash-a", "kube-a").await;
    let plain = f.join(&bare, "hash-b", "kube-b").await;
    let granted = format!("join-token:{}", token.id);

    assert_eq!(
        f.allowances(&node).await,
        [
            ("kubernetes", "prod-eu", "{\"env\":\"prod\"}"),
            ("postgres", "lk", "{}"),
            ("tcp", "grafana", "{}"),
        ]
        .map(|(kind, name, pinned)| (
            kind.to_owned(),
            name.to_owned(),
            pinned.to_owned(),
            granted.clone()
        ))
    );
    assert!(f.allowances(&plain).await.is_empty());

    let other_node = f.announce(&plain, &[kube("prod-eu", PROD)], NOW + 1).await;
    assert!(pre_approved(&other_node).is_empty());
    assert_eq!(
        f.state_of(&plain, "prod-eu").await,
        [(1, ServiceState::Pending)]
    );

    let announced = f
        .announce(
            &node,
            &[
                kube("prod-eu", PROD),
                kube("Prod-EU", PROD),
                kube("prod-eu2", PROD),
                kube("prod", PROD),
                addressed(ServiceKind::Postgres, "lk"),
                addressed(ServiceKind::Tcp, "grafana"),
            ],
            NOW + 2,
        )
        .await;

    assert_eq!(requested(&announced).len(), 6);
    let approved = pre_approved(&announced);
    assert_eq!(approved.len(), 1, "{announced:?}");
    let (service, approved_by) = approved[0];
    assert_eq!(approved_by, granted);
    assert_eq!(
        (service.kind, service.name.as_str(), service.state),
        (ServiceKind::Kubernetes, "prod-eu", ServiceState::Approved)
    );
    assert_eq!(service.approved_by.as_deref(), Some(approved_by));
    assert_eq!(service.approved_at, Some(NOW + 2));
    assert_eq!(service.labels, labels(PROD));
    assert_eq!(service.revision, 1);
    for name in ["Prod-EU", "prod-eu2", "prod", "lk", "grafana"] {
        assert_eq!(
            f.state_of(&node, name).await,
            [(1, ServiceState::Pending)],
            "{name}"
        );
    }
    let offered = f.store.services().offered().await.unwrap();
    assert_eq!(offered.len(), 1);
    assert_eq!(offered[0].id, service.id);
}

#[tokio::test]
async fn the_announced_labels_must_equal_the_pinned_ones_exactly() {
    let f = fixture().await;
    let token = f
        .token(
            "hash-a",
            vec![
                prod("prod-eu"),
                allowance(WireKind::Kubernetes, "bare", &[]),
            ],
        )
        .await;
    let mismatches: [&[(&str, &str)]; 3] =
        [&[], &[("env", "dev")], &[("env", "prod"), ("team", "x")]];
    for (index, announced) in mismatches.into_iter().enumerate() {
        let node = f.join(&token, "hash-a", &format!("kube-{index}")).await;
        let outcome = f
            .announce(
                &node,
                &[kube("prod-eu", announced), kube("bare", PROD)],
                NOW + 1,
            )
            .await;
        assert!(pre_approved(&outcome).is_empty(), "{index}: {outcome:?}");
        assert_eq!(requested(&outcome).len(), 2, "{index}");
        assert_eq!(
            f.allowance_names(&node).await,
            ["bare", "prod-eu"],
            "{index}"
        );
    }
    let node = f.join(&token, "hash-a", "kube-exact").await;

    let exact = f
        .announce(&node, &[kube("prod-eu", PROD), kube("bare", &[])], NOW + 2)
        .await;

    assert_eq!(pre_approved_names(&exact), ["bare", "prod-eu"]);
}

#[tokio::test]
async fn a_name_served_by_another_active_node_waits_until_that_node_is_gone() {
    let f = fixture().await;
    let token = f.token("hash-a", vec![prod("prod-eu")]).await;
    let first = f.join(&token, "hash-a", "kube-a").await;
    let second = f.join(&token, "hash-a", "kube-b").await;

    let held = f.announce(&first, &[kube("prod-eu", PROD)], NOW + 1).await;
    let refused = f.announce(&second, &[kube("prod-eu", PROD)], NOW + 2).await;

    assert_eq!(pre_approved(&held).len(), 1);
    assert!(pre_approved(&refused).is_empty());
    let pending_id = requested(&refused)[0].id.clone();
    assert!(matches!(
        f.admin_approve(&pending_id, NOW + 3).await,
        ServiceApproveOutcome::NameTaken { node_id, .. } if node_id == first
    ));

    f.store
        .nodes()
        .remove_by_name("kube-a", NOW + 4)
        .await
        .unwrap()
        .unwrap();
    let again = f.announce(&second, &[kube("prod-eu", PROD)], NOW + 5).await;

    let approved = pre_approved(&again);
    assert_eq!(approved.len(), 1, "{again:?}");
    assert_eq!(approved[0].0.id, pending_id);
    assert_eq!(
        f.state_of(&second, "prod-eu").await,
        [(1, ServiceState::Approved)]
    );
}

#[tokio::test]
async fn only_the_first_revision_is_approved_by_the_token_and_a_settings_change_waits() {
    let f = fixture().await;
    let token = f
        .token("hash-a", vec![prod("prod-eu"), prod("prod-us")])
        .await;
    let node = f.join(&token, "hash-a", "kube-a").await;
    let first = f
        .announce(
            &node,
            &[kube("prod-eu", PROD), kube("prod-us", &[("env", "dev")])],
            NOW + 1,
        )
        .await;
    let eu = pre_approved(&first)[0].0.id.clone();
    let us = requested(&first)
        .into_iter()
        .find(|service| service.name == "prod-us")
        .unwrap()
        .id
        .clone();
    assert!(matches!(
        f.admin_approve(&us, NOW + 2).await,
        ServiceApproveOutcome::Approved(_)
    ));
    let mut audit_all = kube("prod-eu", PROD);
    audit_all.settings = "{\"api\":\"in-cluster\",\"audit\":\"all\"}".to_owned();

    let later = f
        .announce(&node, &[audit_all, kube("prod-us", PROD)], NOW + 3)
        .await;

    assert!(pre_approved(&later).is_empty(), "{later:?}");
    let mut changes: Vec<(&str, RevisionChange)> = later
        .changes
        .iter()
        .filter_map(|change| match change {
            ServiceChange::Requested { service, change } => Some((service.name.as_str(), *change)),
            _ => None,
        })
        .collect();
    changes.sort_unstable_by_key(|(name, _)| *name);
    assert_eq!(
        changes,
        [
            ("prod-eu", RevisionChange::Settings),
            ("prod-us", RevisionChange::Labels)
        ]
    );
    assert_eq!(
        f.state_of(&node, "prod-us").await,
        [(1, ServiceState::Approved), (2, ServiceState::Pending)]
    );
    assert_eq!(
        f.state_of(&node, "prod-eu").await,
        [(1, ServiceState::Approved), (2, ServiceState::Pending)]
    );
    let kept = f.store.services().get(&eu).await.unwrap().unwrap();
    assert_eq!(kept.state, ServiceState::Approved);
    assert_eq!(kept.settings, KUBE_SETTINGS);
    assert!(!kept.in_sync);
    assert_eq!(f.allowance_names(&node).await, ["prod-eu", "prod-us"]);
}

#[tokio::test]
async fn an_administrator_decision_ends_the_allowance_of_that_service_only() {
    let f = fixture().await;
    let token = f
        .token(
            "hash-a",
            vec![prod("prod-eu"), prod("prod-us"), prod("stage")],
        )
        .await;
    let node = f.join(&token, "hash-a", "kube-a").await;
    let dev: &[(&str, &str)] = &[("env", "dev")];
    let first = f
        .announce(
            &node,
            &[
                kube("prod-eu", PROD),
                kube("prod-us", dev),
                kube("stage", dev),
            ],
            NOW + 1,
        )
        .await;
    let eu = pre_approved(&first)[0].0.id.clone();
    let stage = requested(&first)
        .into_iter()
        .find(|service| service.name == "stage")
        .unwrap()
        .id
        .clone();

    let removed = f
        .store
        .services()
        .remove(&ServiceDecision {
            id: &eu,
            decided_by: "web:admin",
            now: NOW + 2,
        })
        .await
        .unwrap();
    let rejected = f
        .store
        .services()
        .reject(&ServiceDecision {
            id: &stage,
            decided_by: "web:admin",
            now: NOW + 2,
        })
        .await
        .unwrap();

    assert!(matches!(removed, ServiceDecisionOutcome::Done(_)));
    assert!(matches!(rejected, ServiceRejectOutcome::Rejected(_)));
    assert_eq!(f.allowance_names(&node).await, ["prod-us"]);
    let again = f
        .announce(
            &node,
            &[
                kube("prod-eu", PROD),
                kube("prod-us", PROD),
                kube("stage", PROD),
            ],
            NOW + 2,
        )
        .await;
    assert_eq!(pre_approved_names(&again), ["prod-us"]);
    assert_eq!(
        f.state_of(&node, "prod-eu").await,
        [(1, ServiceState::Removed), (2, ServiceState::Pending)]
    );
    assert_eq!(
        f.state_of(&node, "stage").await,
        [(1, ServiceState::Removed), (2, ServiceState::Pending)]
    );
}

#[tokio::test]
async fn the_allowance_outlives_the_revocation_and_the_purge_of_its_token() {
    let f = fixture().await;
    let token = f
        .token("hash-a", vec![prod("prod-eu"), prod("prod-us")])
        .await;
    let node = f.join(&token, "hash-a", "kube-a").await;
    let first = f.announce(&node, &[kube("prod-eu", PROD)], NOW + 1).await;
    let eu = pre_approved(&first)[0].0.id.clone();

    f.store
        .join_tokens()
        .revoke(&token.id, NOW + 2)
        .await
        .unwrap();
    let purged = f.store.join_tokens().purge_expired(i64::MAX).await.unwrap();
    let later = f
        .announce(
            &node,
            &[kube("prod-eu", PROD), kube("prod-us", PROD)],
            NOW + 3,
        )
        .await;

    assert_eq!(purged, 1);
    assert!(f.store.join_tokens().list().await.unwrap().is_empty());
    let approved = pre_approved(&later);
    assert_eq!(approved.len(), 1, "{later:?}");
    assert_eq!(approved[0].0.name, "prod-us");
    assert_eq!(approved[0].1, format!("join-token:{}", token.id));
    let eu_now = f.store.services().get(&eu).await.unwrap().unwrap();
    assert_eq!(eu_now.state, ServiceState::Approved);
}

#[tokio::test]
async fn a_replacing_node_gets_its_own_allowances_and_the_old_node_is_shut_out() {
    let f = fixture().await;
    let token = f.token("hash-a", vec![prod("prod-eu")]).await;
    let old = f.join(&token, "hash-a", "kube-a").await;
    let first = f.announce(&old, &[kube("prod-eu", PROD)], NOW + 1).await;
    assert_eq!(pre_approved(&first).len(), 1);

    let new = f.join_as(&token, "hash-a", "kube-a", true).await;

    assert_ne!(new, old);
    assert_eq!(f.allowance_names(&new).await, ["prod-eu"]);
    let announced = f.announce(&new, &[kube("prod-eu", PROD)], NOW + 2).await;
    let approved = pre_approved(&announced);
    assert_eq!(approved.len(), 1, "{announced:?}");
    assert_eq!(approved[0].0.node_id, new);
    assert_eq!(
        f.try_announce(&old, &[kube("prod-eu", PROD)], NOW + 3)
            .await,
        AnnounceOutcome::NodeNotActive
    );
}

#[tokio::test]
async fn the_caps_refuse_an_announcement_that_carries_an_allowed_service() {
    let f = fixture().await;
    let token = f.token("hash-a", vec![prod("prod-eu")]).await;
    let node = f.join(&token, "hash-a", "kube-a").await;
    let mut services: Vec<AnnouncedService> = (0..65)
        .map(|index| addressed(ServiceKind::Tcp, &format!("t{index}")))
        .collect();
    services.push(kube("prod-eu", PROD));

    let outcome = f.try_announce(&node, &services, NOW + 1).await;

    assert_eq!(outcome, AnnounceOutcome::TooMany);
    assert!(f.live_and_removed(&node).await.is_empty());
}

#[tokio::test]
async fn tokens_and_nodes_from_before_the_migration_carry_no_allowance() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("jaunt.db");
    let raw = SqlitePool::connect_with(
        SqliteConnectOptions::new()
            .filename(&path)
            .create_if_missing(true),
    )
    .await
    .unwrap();
    let mut before = sqlx::migrate!("./migrations");
    let ours = before
        .migrations
        .iter()
        .find(|migration| migration.description == "join token services")
        .map(|migration| migration.version)
        .unwrap();
    before.migrations = std::borrow::Cow::Owned(
        before
            .migrations
            .iter()
            .filter(|migration| migration.version < ours)
            .cloned()
            .collect(),
    );
    before.run(&raw).await.unwrap();
    sqlx::query(
        "INSERT INTO join_tokens (id, hash, name, name_prefix, labels, max_uses, uses_left, \
         expires_at, allow_replace, created_by, created_at) \
         VALUES ('old', 'hash-old', NULL, 'kube-', '{}', 1, 1, 99999, 0, 'cli:root', 1)",
    )
    .execute(&raw)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO nodes (id, name, labels, hostname, tls_public_key, ssh_host_public_key, \
         tls_spki_sha256, ssh_host_key_fingerprint, state, approved_by, created_at) \
         VALUES ('n-old', 'kube-old', '{}', 'h', 't', 's', 'f', 'f', 'active', \
         'join-token:old', 1)",
    )
    .execute(&raw)
    .await
    .unwrap();
    raw.close().await;

    let store = Store::open(&path).await.unwrap();
    store.migrate().await.unwrap();
    let f = Fixture {
        store,
        path,
        _dir: dir,
    };

    let tokens = f.store.join_tokens().list().await.unwrap();
    assert_eq!(tokens.len(), 1);
    assert!(tokens[0].services.is_empty());
    let joined = f.join(&tokens[0], "hash-old", "kube-new").await;
    assert!(f.allowances(&joined).await.is_empty());
    let announced = f.announce("n-old", &[kube("prod-eu", PROD)], NOW).await;
    assert!(pre_approved(&announced).is_empty());
    assert_eq!(requested(&announced).len(), 1);
}
