use std::collections::BTreeSet;

use axum::http::{Method, StatusCode};
use jaunt_store::{
    AnnounceOutcome, AnnouncedService, Announcement, ServiceDecision, ServiceKind,
    ServiceRejectOutcome,
};
use serde_json::{Value, json};

use crate::audit::{Captured, start_recording, take_recording};
use crate::service_support::{OPS_ROLE, pending_id};
use crate::session_support::{audit_events, user};
use crate::support::Harness;
use crate::web_resource_guard::{bounded, resource_harness};
use crate::web_signed::{issue, signed};
use crate::web_support::{Admin, Csrf, admin, call, get, plant_token, post, with_token};

const TCP_SETTINGS: &str = "{\"idle_timeout_secs\":3600}";

fn tcp(name: &str, address: &str) -> AnnouncedService {
    AnnouncedService {
        kind: ServiceKind::Tcp,
        name: name.to_owned(),
        labels: [("team".to_owned(), "ops".to_owned())].into(),
        settings: TCP_SETTINGS.to_owned(),
        address_hint: Some(address.to_owned()),
    }
}

async fn announce_with_grafana(harness: &Harness, node_id: &str, extra: &[AnnouncedService]) {
    let mut services = vec![tcp("grafana", "10.0.0.5:3000")];
    services.extend(extra.iter().cloned());
    announce_exactly(harness, node_id, &services).await;
}

async fn announce_exactly(harness: &Harness, node_id: &str, services: &[AnnouncedService]) {
    let outcome = harness
        .store
        .services()
        .announce(&Announcement {
            node_id,
            ssh_enabled: true,
            services,
            now: harness.clock.now_secs(),
        })
        .await
        .unwrap();
    assert!(
        matches!(outcome, AnnounceOutcome::Applied(_)),
        "{outcome:?}"
    );
}

async fn reject_in_store(harness: &Harness, node_id: &str, name: &str) -> String {
    let id = pending_id(harness, node_id, "tcp", name).await;
    let outcome = harness
        .store
        .services()
        .reject(&ServiceDecision {
            id: &id,
            decided_by: "cli:tester",
            now: harness.clock.now_secs(),
        })
        .await
        .unwrap();
    let ServiceRejectOutcome::Rejected(rejected) = outcome else {
        panic!("the rejection was refused: {outcome:?}");
    };
    rejected.rejection.id
}

fn forget_path(id: &str) -> String {
    format!("/v1/admin/service-rejections/{id}")
}

async fn listed(harness: &Harness, who: &Admin, query: &str) -> Value {
    let reply = get(
        harness,
        &format!("/v1/admin/service-rejections?{query}"),
        who,
    )
    .await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.text());
    reply.json()
}

async fn person_with_groups(harness: &Harness, subject: &str, groups: &[&str]) -> Admin {
    let user_id = user(harness, subject, groups).await;
    let opened = harness.control.open_web_session(&user_id).await.unwrap();
    Admin {
        user_id,
        cookie: opened.cookie,
        csrf: opened.csrf_token,
    }
}

fn named<'a>(events: &'a [Captured], name: &str) -> &'a Captured {
    events
        .iter()
        .find(|event| event["event"] == name)
        .unwrap_or_else(|| panic!("no {name} in {events:?}"))
}

#[tokio::test]
async fn only_a_caller_with_nodes_approve_forgets_a_rejection_and_a_current_one_is_asked_again() {
    bounded(async {
        let (harness, node_id, _) = resource_harness(&[]).await;
        let chief = admin(&harness, "approver").await;
        let person = admin(&harness, "dora").await;
        let signer = issue(&harness, &chief.user_id).await;
        let approving =
            plant_token(&harness, &chief.user_id, "forgetAAAAA", &["nodes.approve"]).await;
        let narrow = plant_token(&harness, &chief.user_id, "narrowAAAAA", &["sessions.read"]).await;
        let extra = [
            tcp("a", "10.0.0.7:1"),
            tcp("b", "10.0.0.7:2"),
            tcp("c", "10.0.0.7:3"),
        ];
        announce_with_grafana(&harness, &node_id, &extra).await;
        let mut ids = Vec::new();
        for name in ["a", "b", "c"] {
            ids.push(reject_in_store(&harness, &node_id, name).await);
        }
        let first = forget_path(&ids[0]);

        let anonymous = call(&harness, Method::DELETE, &first, None, Csrf::Valid, None).await;
        assert_eq!(anonymous.status, StatusCode::UNAUTHORIZED);
        let by_person = call(
            &harness,
            Method::DELETE,
            &first,
            Some(&person),
            Csrf::Valid,
            None,
        )
        .await;
        assert_eq!(by_person.status, StatusCode::FORBIDDEN);
        let by_narrow = with_token(&harness, Method::DELETE, &first, &narrow, None).await;
        assert_eq!(by_narrow.status, StatusCode::FORBIDDEN);
        for csrf in [Csrf::Missing, Csrf::ForeignOrigin] {
            let refused = call(&harness, Method::DELETE, &first, Some(&chief), csrf, None).await;
            assert_eq!(refused.status, StatusCode::FORBIDDEN, "{csrf:?}");
        }
        let kept = listed(&harness, &chief, &format!("node_id={node_id}")).await;
        assert_eq!(kept["rejections"].as_array().unwrap().len(), 3);

        let by_cookie = call(
            &harness,
            Method::DELETE,
            &first,
            Some(&chief),
            Csrf::Valid,
            None,
        )
        .await;
        let by_signature = signed(
            &harness,
            &signer,
            Method::DELETE,
            &forget_path(&ids[1]),
            None,
        )
        .await;
        let by_token = with_token(
            &harness,
            Method::DELETE,
            &forget_path(&ids[2]),
            &approving,
            None,
        )
        .await;
        for (reply, name) in [(&by_cookie, "a"), (&by_signature, "b"), (&by_token, "c")] {
            assert_eq!(reply.status, StatusCode::OK, "{name}: {}", reply.text());
            assert_eq!(reply.headers["cache-control"], "no-store", "{name}");
            let waiting = pending_id(&harness, &node_id, "tcp", name).await;
            assert_eq!(reply.json(), json!({"requested": waiting}), "{name}");
        }

        let again = call(
            &harness,
            Method::DELETE,
            &first,
            Some(&chief),
            Csrf::Valid,
            None,
        )
        .await;
        assert_eq!(
            (again.status, again.error_code().as_str()),
            (StatusCode::NOT_FOUND, "not_found")
        );
        let unknown = forget_path("67e55044-10b1-426f-9247-bb680e5fe0c8");
        let missing = call(
            &harness,
            Method::DELETE,
            &unknown,
            Some(&chief),
            Csrf::Valid,
            None,
        )
        .await;
        assert_eq!(missing.status, StatusCode::NOT_FOUND);
        let empty = listed(&harness, &chief, &format!("node_id={node_id}")).await;
        assert_eq!(empty, json!({"rejections": [], "next": null}));
    })
    .await;
}

#[tokio::test]
async fn forgetting_a_rejection_the_agent_no_longer_announces_asks_nothing() {
    bounded(async {
        let (harness, node_id, _) = resource_harness(&[]).await;
        let chief = admin(&harness, "approver").await;
        announce_with_grafana(&harness, &node_id, &[tcp("a", "10.0.0.7:1")]).await;
        let id = reject_in_store(&harness, &node_id, "a").await;
        announce_with_grafana(&harness, &node_id, &[]).await;

        let forgotten = call(
            &harness,
            Method::DELETE,
            &forget_path(&id),
            Some(&chief),
            Csrf::Valid,
            None,
        )
        .await;

        assert_eq!(forgotten.status, StatusCode::OK, "{}", forgotten.text());
        assert_eq!(forgotten.json(), json!({"requested": null}));
        let pending = get(&harness, "/v1/admin/pending", &chief).await.json();
        assert_eq!(pending["services"], 0);
    })
    .await;
}

#[tokio::test]
async fn the_rejections_of_a_node_are_read_page_by_page_in_the_order_they_were_made() {
    bounded(async {
        let (harness, node_id, _) = resource_harness(&[]).await;
        let other = crate::session_support::node(&harness, "svc-02").await;
        let chief = admin(&harness, "approver").await;
        let mut made = Vec::new();
        for name in ["a", "b", "c"] {
            announce_with_grafana(&harness, &node_id, &[tcp(name, "10.0.0.7:1")]).await;
            made.push(reject_in_store(&harness, &node_id, name).await);
            harness.clock.advance(5);
        }
        announce_exactly(&harness, &other, &[tcp("a", "10.0.0.8:1")]).await;
        reject_in_store(&harness, &other, "a").await;

        let mut seen = Vec::new();
        let mut query = format!("node_id={node_id}&limit=2");
        let mut pages = 0;
        loop {
            let page = listed(&harness, &chief, &query).await;
            pages += 1;
            for row in page["rejections"].as_array().unwrap() {
                seen.push(row.clone());
            }
            let Some(next) = page["next"].as_str() else {
                break;
            };
            query = format!("node_id={node_id}&limit=2&cursor={next}");
        }

        assert_eq!(pages, 2);
        let ids: Vec<&str> = seen.iter().map(|row| row["id"].as_str().unwrap()).collect();
        assert_eq!(ids, made.iter().map(String::as_str).collect::<Vec<_>>());
        let last = &seen[2];
        assert_eq!(
            last.as_object()
                .unwrap()
                .keys()
                .cloned()
                .collect::<BTreeSet<_>>(),
            [
                "address_hint",
                "current",
                "id",
                "kind",
                "labels",
                "last_announced_at",
                "name",
                "rejected_at",
                "rejected_by",
                "settings",
            ]
            .map(str::to_owned)
            .into_iter()
            .collect()
        );
        assert_eq!(
            (&last["kind"], &last["name"], &last["labels"]),
            (&json!("tcp"), &json!("c"), &json!({"team": "ops"}))
        );
        assert_eq!(last["address_hint"], "10.0.0.7:1");
        assert_eq!(last["settings"], json!({"idle_timeout_secs": 3600}));
        assert_eq!(last["rejected_by"], "cli:tester");
        assert_eq!(last["current"], true);
        assert_eq!(seen[0]["current"], false);
        assert_eq!(last["rejected_at"], last["last_announced_at"]);
        let malformed = get(&harness, "/v1/admin/service-rejections?limit=2", &chief).await;
        assert_eq!(
            (malformed.status, malformed.error_code().as_str()),
            (StatusCode::UNPROCESSABLE_ENTITY, "invalid_node_id")
        );
    })
    .await;
}

#[tokio::test]
async fn administrators_see_rejected_and_change_rejected_rows_and_people_never_do() {
    bounded(async {
        let (harness, node_id, grafana_id) = resource_harness(&[OPS_ROLE]).await;
        let chief = admin(&harness, "approver").await;
        let person = person_with_groups(&harness, "dora", &["ops"]).await;
        announce_exactly(
            &harness,
            &node_id,
            &[tcp("grafana", "10.0.0.6:3000"), tcp("loki", "10.0.0.7:1")],
        )
        .await;
        let changed = reject_in_store(&harness, &node_id, "grafana").await;
        let fresh = reject_in_store(&harness, &node_id, "loki").await;

        let shown = get(&harness, "/v1/web/resources?kind=tcp", &chief)
            .await
            .json();
        let rows = shown["resources"].as_array().unwrap();
        let row = |id: &str| {
            rows.iter()
                .find(|row| row["id"] == id)
                .unwrap_or_else(|| panic!("no row {id} in {rows:?}"))
        };
        assert_eq!(rows.len(), 3, "{rows:?}");
        let approved = row(&grafana_id);
        assert_eq!(approved["state"], "change_rejected");
        assert_eq!(approved["in_sync"], false);
        assert_eq!(approved["rejection_id"], changed.as_str());
        assert_eq!(approved["address_hint"], "10.0.0.5:3000");
        for (id, name, address) in [
            (&changed, "grafana", "10.0.0.6:3000"),
            (&fresh, "loki", "10.0.0.7:1"),
        ] {
            let rejected = row(id);
            assert_eq!(rejected["state"], "rejected", "{name}");
            assert_eq!(rejected["name"], name);
            assert_eq!(rejected["rejection_id"], id.as_str());
            assert_eq!(rejected["host"]["id"], node_id.as_str());
            assert_eq!(rejected["address_hint"], address);
            assert_eq!(rejected["labels"], json!({"team": "ops"}));
            assert_eq!(rejected["connect"], Value::Null);
        }
        let filtered = get(&harness, "/v1/web/resources?state=rejected", &chief)
            .await
            .json();
        assert_eq!(filtered["resources"].as_array().unwrap().len(), 2);
        let v1 = crate::issuance_support::get(
            &harness.agent_router,
            "/v1/agent/services",
            None,
            Some(&node_id),
        )
        .await;
        assert_eq!(v1.json(), json!({"services": []}));

        let theirs = get(&harness, "/v1/web/resources", &person).await.json();
        let states: Vec<(&str, &str)> = theirs["resources"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|row| row["kind"] != "server")
            .map(|row| {
                (
                    row["name"].as_str().unwrap(),
                    row["state"].as_str().unwrap(),
                )
            })
            .collect();
        assert_eq!(states, [("grafana", "connected")]);
        for state in ["rejected", "change_rejected"] {
            let none = get(
                &harness,
                &format!("/v1/web/resources?state={state}"),
                &person,
            )
            .await;
            assert_eq!(none.status, StatusCode::OK);
            assert_eq!(none.json()["resources"], json!([]), "{state}");
        }

        announce_exactly(&harness, &node_id, &[tcp("grafana", "10.0.0.5:3000")]).await;
        let back = get(&harness, "/v1/web/resources?kind=tcp", &chief)
            .await
            .json();
        let rows = back["resources"].as_array().unwrap();
        assert_eq!(rows.len(), 1, "{rows:?}");
        assert_eq!(rows[0]["state"], "connected");
        assert_eq!(rows[0]["in_sync"], true);
        assert_eq!(rows[0]["rejection_id"], Value::Null);
    })
    .await;
}

#[tokio::test]
async fn rejecting_forgetting_and_evicting_are_audited_with_the_rejection() {
    bounded(async {
        let (harness, node_id, _) = resource_harness(&[]).await;
        let chief = admin(&harness, "approver").await;
        let many: Vec<AnnouncedService> = (0..64)
            .map(|index| tcp(&format!("r{index}"), "10.0.0.7:1"))
            .collect();
        announce_with_grafana(&harness, &node_id, &many).await;
        let mut stored = Vec::new();
        for index in 0..64 {
            stored.push(reject_in_store(&harness, &node_id, &format!("r{index}")).await);
        }
        harness.clock.advance(5);
        announce_with_grafana(&harness, &node_id, &[tcp("last", "10.0.0.9:1")]).await;
        let waiting = pending_id(&harness, &node_id, "tcp", "last").await;

        start_recording();
        let rejected = post(
            &harness,
            &format!("/v1/admin/services/{waiting}/reject"),
            &chief,
            &json!({}),
        )
        .await;
        let events = audit_events(take_recording());

        assert_eq!(rejected.status, StatusCode::OK, "{}", rejected.text());
        let event = named(&events, "service.rejected");
        let rejection_id = event["rejection_id"].clone();
        assert_eq!(event["rejected_by"], chief.actor());
        assert_eq!(event["fingerprint"].len(), 64);
        let evicted = named(&events, "service.rejection_evicted");
        let oldest = stored.iter().min().unwrap();
        assert_eq!(evicted["rejection_id"], oldest.as_str());
        assert_eq!(evicted["evicted_by"], chief.actor());
        assert_eq!(evicted["node_id"], node_id.as_str());
        let left = listed(&harness, &chief, &format!("node_id={node_id}&limit=200")).await;
        assert_eq!(left["rejections"].as_array().unwrap().len(), 64);

        start_recording();
        let forgotten = call(
            &harness,
            Method::DELETE,
            &forget_path(&rejection_id),
            Some(&chief),
            Csrf::Valid,
            None,
        )
        .await;
        let events = audit_events(take_recording());

        assert_eq!(forgotten.status, StatusCode::OK, "{}", forgotten.text());
        let requested = forgotten.json()["requested"].as_str().unwrap().to_owned();
        let event = named(&events, "service.rejection_forgotten");
        assert_eq!(event["forgotten_by"], chief.actor());
        assert_eq!(event["rejection_id"], rejection_id);
        assert_eq!(event["requested"], requested);
        assert_eq!(named(&events, "service.requested")["service_id"], requested);
    })
    .await;
}

#[tokio::test]
async fn forgetting_is_refused_with_409_while_the_node_is_at_its_pending_cap() {
    bounded(async {
        let (harness, node_id, _) = resource_harness(&[]).await;
        let chief = admin(&harness, "approver").await;
        announce_with_grafana(&harness, &node_id, &[tcp("extra", "10.0.0.7:1")]).await;
        let id = reject_in_store(&harness, &node_id, "extra").await;
        let mut full: Vec<AnnouncedService> = (0..64)
            .map(|index| tcp(&format!("s{index}"), "10.0.0.8:1"))
            .collect();
        full.push(tcp("extra", "10.0.0.7:1"));
        announce_with_grafana(&harness, &node_id, &full).await;

        let refused = call(
            &harness,
            Method::DELETE,
            &forget_path(&id),
            Some(&chief),
            Csrf::Valid,
            None,
        )
        .await;

        assert_eq!(
            (refused.status, refused.error_code().as_str()),
            (StatusCode::CONFLICT, "too_many_services")
        );
        let kept = listed(&harness, &chief, &format!("node_id={node_id}")).await;
        assert_eq!(kept["rejections"][0]["id"], id.as_str());
        assert_eq!(kept["rejections"][0]["current"], true);
    })
    .await;
}

#[tokio::test]
async fn a_revision_of_a_removed_node_is_not_rejected_and_leaves_no_rejection() {
    bounded(async {
        let (harness, node_id, _) = resource_harness(&[]).await;
        let chief = admin(&harness, "approver").await;
        announce_with_grafana(&harness, &node_id, &[tcp("a", "10.0.0.7:1")]).await;
        let waiting = pending_id(&harness, &node_id, "tcp", "a").await;
        harness
            .store
            .nodes()
            .remove_by_id_and_name(&node_id, "svc-01", harness.clock.now_secs())
            .await
            .unwrap()
            .unwrap();

        let refused = post(
            &harness,
            &format!("/v1/admin/services/{waiting}/reject"),
            &chief,
            &json!({}),
        )
        .await;

        assert_eq!(
            (refused.status, refused.error_code().as_str()),
            (StatusCode::CONFLICT, "node_not_active")
        );
        let left = listed(&harness, &chief, &format!("node_id={node_id}")).await;
        assert_eq!(left["rejections"], json!([]));
    })
    .await;
}
