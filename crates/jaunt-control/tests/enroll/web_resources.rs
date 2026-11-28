use axum::http::StatusCode;
use serde_json::{Value, json};

use crate::service_support::{
    OPS_ROLE, SERVICE_NODE, Stand, announce, approve, db_service, kube_service, tcp_service,
    web_recording_stand,
};
use crate::session_support::{raw_pool, role, user};
use crate::support::Harness;
use crate::web_resource_guard::bounded;
use crate::web_support::{ADMIN_ROLES, Admin, admin, get};

pub const SHELL_ROLE_GROUP: &str = "shell";
const DENY_METRICS: &str = "apiVersion: jaunt/v1\nkind: Role\nmetadata: { name: no-metrics }\nspec:\n  \
     members: { groups: [ops] }\n  deny: { tcp: { services: { name: [metrics] } } }\n";

pub async fn person(harness: &Harness, subject: &str, groups: &[&str]) -> Admin {
    let user_id = user(harness, subject, groups).await;
    let opened = harness.control.open_web_session(&user_id).await.unwrap();
    Admin {
        user_id,
        cookie: opened.cookie,
        csrf: opened.csrf_token,
    }
}

pub async fn inventory() -> Stand {
    let stand = web_recording_stand(&[
        OPS_ROLE.to_owned(),
        ADMIN_ROLES.to_owned(),
        DENY_METRICS.to_owned(),
        role("shell", SHELL_ROLE_GROUP, false, false),
    ])
    .await;
    let mut changed_metrics = tcp_service("metrics");
    changed_metrics["labels"]["tier"] = json!("gold");
    announce(
        &stand.harness,
        &stand.node_id,
        &[
            tcp_service("grafana"),
            changed_metrics,
            tcp_service("shared"),
            db_service("shared"),
            db_service("lk"),
            kube_service("prod-eu"),
        ],
    )
    .await;
    announce(
        &stand.harness,
        &stand.other_node_id,
        &[tcp_service("grafana")],
    )
    .await;
    stand.presence.disconnect(&stand.other_node_id);
    stand
}

async fn listed(harness: &Harness, who: &Admin, query: &str) -> Value {
    let reply = get(harness, &format!("/v1/web/resources{query}"), who).await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.text());
    reply.json()
}

pub fn rows(body: &Value) -> Vec<String> {
    body["resources"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| {
            format!(
                "{}/{}/{}",
                row["kind"].as_str().unwrap(),
                row["name"].as_str().unwrap(),
                row["state"].as_str().unwrap()
            )
        })
        .collect()
}

pub fn row<'a>(body: &'a Value, kind: &str, name: &str) -> &'a Value {
    body["resources"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["kind"] == kind && row["name"] == name)
        .unwrap_or_else(|| panic!("no {kind}/{name} in {body}"))
}

#[tokio::test]
async fn a_person_sees_only_what_their_roles_reach_without_hosts_addresses_or_ids() {
    bounded(async {
        let stand = inventory().await;
        let harness = &stand.harness;
        let bob = person(harness, "bob", &["ops"]).await;
        let carol = person(harness, "carol", &["ops", SHELL_ROLE_GROUP]).await;

        let seen = listed(harness, &bob, "").await;
        assert_eq!(
            rows(&seen),
            [
                "tcp/grafana/connected",
                "postgres/lk/connected",
                "kubernetes/prod-eu/connected",
                "postgres/shared/connected",
                "tcp/shared/connected",
            ]
        );
        assert_eq!(
            seen["counts"],
            json!({"all": 5, "server": 0, "kubernetes": 1, "postgres": 2, "tcp": 2})
        );
        assert_eq!(seen["next"], Value::Null);
        assert_eq!(
            row(&seen, "postgres", "lk")["connect"],
            json!({"db_users": ["app", "bob"], "db_names": ["*"]})
        );
        assert_eq!(
            row(&seen, "kubernetes", "prod-eu")["connect"],
            json!({"kube_groups": ["view"]})
        );
        assert_eq!(row(&seen, "tcp", "grafana")["connect"], json!({}));
        for row in seen["resources"].as_array().unwrap() {
            let keys: Vec<&str> = row
                .as_object()
                .unwrap()
                .keys()
                .map(String::as_str)
                .collect();
            assert_eq!(
                keys,
                ["connect", "kind", "labels", "name", "state"],
                "{row}"
            );
        }
        let text = seen.to_string();
        for hidden in [
            SERVICE_NODE,
            "svc-02",
            stand.node_id.as_str(),
            stand.other_node_id.as_str(),
            "10.0.0.5",
            "127.0.0.1",
            "internal.example.com",
            "metrics",
        ] {
            assert!(!text.contains(hidden), "{hidden}: {text}");
        }
        let pending = listed(harness, &bob, "?state=pending").await;
        assert!(rows(&pending).is_empty());
        assert_eq!(pending["counts"]["all"], 0);

        let shell = listed(harness, &carol, "?kind=server").await;
        assert_eq!(
            rows(&shell),
            ["server/svc-01/connected", "server/svc-02/offline"]
        );
        assert_eq!(shell["counts"]["all"], 7);
        assert_eq!(
            row(&shell, "server", "svc-02")["connect"],
            json!({"logins": ["deploy"]})
        );
        assert!(row(&shell, "server", "svc-02").get("hostname").is_none());
    })
    .await;
}

#[tokio::test]
async fn an_administrator_sees_the_whole_inventory_with_hosts_states_and_flags() {
    bounded(async {
        let stand = inventory().await;
        let harness = &stand.harness;
        let approver = admin(harness, "approver").await;

        let all = listed(harness, &approver, "").await;
        let mut sorted = rows(&all);
        sorted[..2].sort();
        assert_eq!(
            sorted,
            [
                "tcp/grafana/connected",
                "tcp/grafana/pending",
                "postgres/lk/connected",
                "tcp/metrics/connected",
                "kubernetes/prod-eu/connected",
                "postgres/shared/connected",
                "tcp/shared/connected",
                "server/svc-01/connected",
                "server/svc-02/offline",
            ]
        );
        assert_eq!(
            all["counts"],
            json!({"all": 9, "server": 2, "kubernetes": 1, "postgres": 2, "tcp": 4})
        );
        let waiting = listed(harness, &approver, "?state=pending").await;
        assert_eq!(rows(&waiting), ["tcp/grafana/pending"]);
        let taken = &waiting["resources"][0];
        assert_eq!(taken["host"]["id"], stand.other_node_id.as_str());
        assert_eq!(taken["host"]["name"], "svc-02");
        assert_eq!(taken["address_hint"], "10.0.0.5:3000");
        assert_eq!(taken["flags"], json!(["name_taken"]));
        assert_eq!(taken["connect"], Value::Null);
        let metrics = row(&all, "tcp", "metrics");
        assert_eq!(metrics["flags"], json!(["change_waiting", "not_reached"]));
        assert_eq!(metrics["labels"], json!({"team": "ops"}));
        let server = row(&all, "server", "svc-02");
        assert_eq!(server["hostname"], "svc-02.internal.example.com");
        assert_eq!(server["host"], Value::Null);
        assert_eq!(server["revoked"], false);
        assert_eq!(server["id"], stand.other_node_id.as_str());
        assert_eq!(
            row(&all, "server", "svc-01")["last_seen_at"],
            harness.clock.now_secs()
        );

        let mut walked = Vec::new();
        let mut query = "?limit=4".to_owned();
        loop {
            let page = listed(harness, &approver, &query).await;
            walked.extend(rows(&page));
            assert!(page["resources"].as_array().unwrap().len() <= 4);
            match page["next"].as_str() {
                Some(next) => query = format!("?limit=4&cursor={next}"),
                None => break,
            }
        }
        assert_eq!(walked, rows(&all));

        let databases = listed(harness, &approver, "?kind=postgres&q=sh").await;
        assert_eq!(rows(&databases), ["postgres/shared/connected"]);
        assert_eq!(databases["counts"]["all"], 2);
        let labelled = listed(harness, &approver, "?label=team:ops&state=connected").await;
        assert_eq!(
            rows(&labelled),
            [
                "tcp/grafana/connected",
                "tcp/metrics/connected",
                "tcp/shared/connected"
            ]
        );
        for bad in [
            "?kind=server&kind=tcp",
            "?state=active",
            "?limit=501",
            "?cursor=x",
        ] {
            let reply = get(harness, &format!("/v1/web/resources{bad}"), &approver).await;
            assert!(reply.status.is_client_error(), "{bad}: {}", reply.status);
        }
    })
    .await;
}

#[tokio::test]
async fn an_offline_node_keeps_the_last_time_the_sweep_saw_it_connected() {
    bounded(async {
        let stand = inventory().await;
        let harness = &stand.harness;
        let approver = admin(harness, "approver").await;
        let first = harness.clock.now_secs();
        let marked = harness.control.record_connected_nodes_seen().await.unwrap();
        assert_eq!(marked, 1);
        harness.clock.advance(300);
        stand.presence.disconnect(&stand.node_id);
        assert_eq!(
            harness.control.record_connected_nodes_seen().await.unwrap(),
            0
        );

        let seen = harness
            .store
            .nodes()
            .last_seen_among(&[stand.node_id.clone(), stand.other_node_id.clone()])
            .await
            .unwrap();
        assert_eq!(seen.get(&stand.node_id), Some(&first));
        assert_eq!(seen.get(&stand.other_node_id), None);
        let all = listed(harness, &approver, "?kind=server").await;
        assert_eq!(
            rows(&all),
            ["server/svc-01/offline", "server/svc-02/offline"]
        );
        assert_eq!(row(&all, "server", "svc-01")["last_seen_at"], first);
        assert_eq!(row(&all, "server", "svc-02")["last_seen_at"], Value::Null);
        let lk = listed(harness, &approver, "?kind=postgres&q=lk").await;
        assert_eq!(lk["resources"][0]["state"], "offline");
        assert_eq!(lk["resources"][0]["last_seen_at"], first);
    })
    .await;
}

pub async fn exposure_stand() -> Stand {
    let stand = web_recording_stand(&[
        OPS_ROLE.to_owned(),
        ADMIN_ROLES.to_owned(),
        role("shell", SHELL_ROLE_GROUP, false, false),
    ])
    .await;
    let harness = &stand.harness;
    announce(harness, &stand.other_node_id, &[tcp_service("wiki")]).await;
    approve(harness, &stand.other_node_id, "tcp", "wiki").await;
    let raw = raw_pool(harness).await;
    sqlx::query(
        "INSERT INTO revocations (id, kind, subject, reason, created_at, created_by) \
         VALUES ('legacy-revocation', 'node', ?, 'compromised', 1, 'cli:tester')",
    )
    .bind(&stand.other_node_id)
    .execute(&raw)
    .await
    .unwrap();
    raw.close().await;
    announce(
        harness,
        &stand.node_id,
        &[
            tcp_service("grafana"),
            tcp_service("metrics"),
            db_service("shared"),
            db_service("lk"),
            kube_service("prod-eu"),
        ],
    )
    .await;
    stand
}

#[tokio::test]
async fn revoked_hosts_withdrawn_services_and_removed_nodes_never_reach_a_person() {
    bounded(async {
        let stand = exposure_stand().await;
        let harness = &stand.harness;
        let carol = person(harness, "carol", &["ops", SHELL_ROLE_GROUP]).await;
        let approver = admin(harness, "approver").await;

        let seen = listed(harness, &carol, "").await;
        assert_eq!(
            rows(&seen),
            [
                "tcp/grafana/connected",
                "postgres/lk/connected",
                "tcp/metrics/connected",
                "kubernetes/prod-eu/connected",
                "postgres/shared/connected",
                "server/svc-01/connected",
            ]
        );
        for hidden in ["svc-02", "wiki", stand.other_node_id.as_str()] {
            assert!(!seen.to_string().contains(hidden), "{hidden}: {seen}");
        }

        let all = listed(harness, &approver, "").await;
        let revoked = row(&all, "server", "svc-02");
        assert_eq!(revoked["revoked"], true);
        assert_eq!(revoked["connect"], Value::Null);
        let wiki = row(&all, "tcp", "wiki");
        assert_eq!(wiki["revoked"], true);
        assert_eq!(wiki["connect"], Value::Null);
        let withdrawn = row(&all, "tcp", "shared");
        assert_eq!(withdrawn["state"], "offline");
        assert_eq!(withdrawn["flags"], json!(["withdrawn", "not_reached"]));

        harness
            .store
            .nodes()
            .remove_by_name("svc-02", harness.clock.now_secs())
            .await
            .unwrap();
        for query in ["", "?state=removed", "?state=removed&kind=server", "?q=svc"] {
            let body = listed(harness, &carol, query).await;
            let text = body.to_string();
            assert!(
                !text.contains("svc-02") && !text.contains("wiki"),
                "{query}: {text}"
            );
        }
        let removed = listed(harness, &carol, "?state=removed").await;
        assert!(rows(&removed).is_empty());
        assert_eq!(removed["counts"]["all"], 0);
        let gone = listed(harness, &approver, "?state=removed").await;
        assert_eq!(rows(&gone), ["server/svc-02/removed", "tcp/wiki/removed"]);
        let current = listed(harness, &approver, "?kind=server").await;
        assert_eq!(rows(&current), ["server/svc-01/connected"]);
    })
    .await;
}

#[tokio::test]
async fn a_cut_inventory_is_marked_truncated_for_everyone() {
    bounded(async {
        let stand = inventory().await;
        let harness = &stand.harness;
        let approver = admin(harness, "approver").await;
        let bob = person(harness, "bob", &["ops"]).await;
        harness.control.set_resource_scan_caps(1, 2);
        let cut = listed(harness, &approver, "").await;
        assert_eq!(cut["truncated"], true);
        assert_eq!(cut["counts"]["server"], 1);
        assert!(cut["resources"].as_array().unwrap().len() <= 3);
        assert_eq!(listed(harness, &bob, "").await["truncated"], true);
        harness.control.set_resource_scan_caps(100, 100);
        assert_eq!(listed(harness, &approver, "").await["truncated"], false);
        assert_eq!(listed(harness, &bob, "").await["truncated"], false);
    })
    .await;
}
