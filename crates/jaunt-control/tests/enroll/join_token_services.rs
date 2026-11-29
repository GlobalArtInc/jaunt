use std::collections::BTreeMap;
use std::mem::discriminant;
use std::time::Duration;

use axum::http::StatusCode;
use jaunt_control::{JoinTokenError, JoinTokenRequest, LabelError, Labels};
use jaunt_proto::{ServiceAllowance, ServiceKind};
use jaunt_store::{NameScope, Service, ServiceQuery, ServiceState};
use serde_json::{Value, json};

use crate::audit::{Captured, start_recording, take_recording};
use crate::session_support::audit_events;
use crate::support::{Harness, Reply, new_agent, request, send};
use crate::web_resource_guard::{bounded, resource_harness};
use crate::web_support::{Admin, admin, get, post};

const ANNOUNCE: &str = "/v1/agent/services";
const JOIN_TOKENS: &str = "/v1/admin/join-tokens";

struct Issued {
    secret: String,
    id: String,
}

fn allowance(kind: ServiceKind, name: &str, pinned: &[(&str, &str)]) -> ServiceAllowance {
    ServiceAllowance {
        kind,
        name: name.to_owned(),
        labels: pinned
            .iter()
            .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
            .collect(),
    }
}

fn kubernetes(name: &str) -> ServiceAllowance {
    allowance(ServiceKind::Kubernetes, name, &[("env", "prod")])
}

fn token_request(name: &str, services: Vec<ServiceAllowance>) -> JoinTokenRequest {
    JoinTokenRequest {
        scope: NameScope::Exact(name.to_owned()),
        labels: Labels::default(),
        services,
        uses: 1,
        ttl: Duration::from_secs(3600),
        allow_replace: false,
    }
}

async fn issue(harness: &Harness, name: &str, services: Vec<ServiceAllowance>) -> Issued {
    let created = harness
        .control
        .join_tokens()
        .create(token_request(name, services), "cli:tester")
        .await
        .unwrap();
    Issued {
        secret: created.secret.expose().to_owned(),
        id: created.token.id,
    }
}

async fn join(harness: &Harness, name: &str, issued: &Issued) -> String {
    let mut body = new_agent().enroll_body(name);
    body["join_token"] = json!(issued.secret);
    body["labels"] = json!({});
    let reply = harness.enroll_body(&body).await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.text());
    let delivered = harness.poll(reply.json()["handle"].as_str().unwrap()).await;
    assert_eq!(delivered.state(), "approved", "{}", delivered.text());
    delivered.json()["node_id"].as_str().unwrap().to_owned()
}

fn kube(name: &str, audit: &str) -> Value {
    kube_labelled(name, audit, &json!({"env": "prod"}))
}

fn kube_labelled(name: &str, audit: &str, labels: &Value) -> Value {
    json!({
        "kind": "kubernetes",
        "name": name,
        "labels": labels,
        "kubernetes": {"api": "in-cluster", "audit": audit}
    })
}

fn tcp(name: &str) -> Value {
    json!({"kind": "tcp", "name": name, "address": "10.0.0.5:3000"})
}

async fn announce(harness: &Harness, node_id: &str, services: &[Value]) {
    let body = json!({"ssh_enabled": false, "services": services});
    let reply = send(
        harness.agent_router.clone(),
        request(ANNOUNCE, &body, None, Some(node_id)),
    )
    .await;
    assert_eq!(reply.status, StatusCode::NO_CONTENT, "{}", reply.text());
}

async fn services_of(harness: &Harness, node_id: &str) -> Vec<Service> {
    let mut found = Vec::new();
    for state in [
        ServiceState::Pending,
        ServiceState::Approved,
        ServiceState::Removed,
    ] {
        let page = harness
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
    found.sort_by(|left, right| (&left.name, left.revision).cmp(&(&right.name, right.revision)));
    found
}

fn shown(services: &[Service]) -> Vec<(&str, &'static str, Option<&str>)> {
    let mut rows: Vec<(&str, &'static str, Option<&str>)> = services
        .iter()
        .map(|service| {
            (
                service.name.as_str(),
                service.state.as_str(),
                service.approved_by.as_deref(),
            )
        })
        .collect();
    rows.sort();
    rows
}

fn named(events: &[Captured], name: &str) -> Vec<Captured> {
    events
        .iter()
        .filter(|event| event.get("event").is_some_and(|event| event == name))
        .cloned()
        .collect()
}

#[tokio::test]
async fn a_token_refuses_an_allowance_that_is_not_one_kubernetes_name_with_valid_labels_each() {
    let harness = Harness::new().await;
    let nine: Vec<ServiceAllowance> = (0..9)
        .map(|index| kubernetes(&format!("c{index}")))
        .collect();
    let seventeen: Vec<(String, String)> = (0..17)
        .map(|index| (format!("k{index}"), "v".to_owned()))
        .collect();
    let seventeen: Vec<(&str, &str)> = seventeen
        .iter()
        .map(|(key, value)| (key.as_str(), value.as_str()))
        .collect();
    let widest_labels: Vec<(String, String)> = (0..16)
        .map(|index| (format!("k{index:02}{}", "a".repeat(60)), "v".repeat(63)))
        .collect();
    let widest_labels: Vec<(&str, &str)> = widest_labels
        .iter()
        .map(|(key, value)| (key.as_str(), value.as_str()))
        .collect();
    let too_wide: Vec<ServiceAllowance> = (0..4)
        .map(|index| {
            allowance(
                ServiceKind::Kubernetes,
                &format!("{}{index}", "c".repeat(62)),
                &widest_labels,
            )
        })
        .collect();
    let too_long = "a".repeat(64);
    let label_error = || JoinTokenError::InvalidServiceLabels(LabelError::InvalidKey);
    let mut cases = vec![
        (nine, JoinTokenError::TooManyServices),
        (
            vec![allowance(ServiceKind::Postgres, "lk", &[])],
            JoinTokenError::ServiceKindNotAllowed,
        ),
        (
            vec![allowance(ServiceKind::Tcp, "grafana", &[])],
            JoinTokenError::ServiceKindNotAllowed,
        ),
        (
            vec![
                kubernetes("prod-eu"),
                allowance(ServiceKind::Kubernetes, "prod-eu", &[("env", "dev")]),
            ],
            JoinTokenError::DuplicateService,
        ),
        (too_wide, JoinTokenError::ServicesTooLong),
    ];
    for name in [
        "",
        "Prod-eu",
        "-eu",
        "eu-",
        "prod_eu",
        "prod.eu",
        "name=x",
        too_long.as_str(),
    ] {
        cases.push((
            vec![allowance(ServiceKind::Kubernetes, name, &[])],
            JoinTokenError::InvalidServiceName,
        ));
    }
    let bad_labels: [&[(&str, &str)]; 4] = [
        &[("name", "prod-eu")],
        &[("Env", "prod")],
        &[("env", "pro d")],
        &seventeen,
    ];
    for pinned in bad_labels {
        cases.push((
            vec![allowance(ServiceKind::Kubernetes, "prod-eu", pinned)],
            label_error(),
        ));
    }
    for (services, expected) in cases {
        let shown = format!("{services:?}");
        let refused = harness
            .control
            .join_tokens()
            .create(token_request("kube-prod-eu", services), "cli:tester")
            .await
            .unwrap_err();
        assert_eq!(
            discriminant(&refused),
            discriminant(&expected),
            "{shown}: {refused:?}"
        );
    }
    assert!(harness.store.join_tokens().list().await.unwrap().is_empty());

    start_recording();
    let created = issue(
        &harness,
        "kube-prod-eu",
        vec![
            allowance(ServiceKind::Kubernetes, "prod-us", &[]),
            allowance(
                ServiceKind::Kubernetes,
                "prod-eu",
                &[("team", "payments"), ("env", "prod")],
            ),
        ],
    )
    .await;
    let events = audit_events(take_recording());

    let stored = harness.store.join_tokens().list().await.unwrap();
    assert_eq!(stored.len(), 1);
    assert_eq!(
        stored[0].services[0].labels,
        BTreeMap::from([
            ("env".to_owned(), "prod".to_owned()),
            ("team".to_owned(), "payments".to_owned())
        ])
    );
    let logged = named(&events, "join_token.created");
    assert_eq!(logged.len(), 1);
    assert_eq!(logged[0]["join_id"], created.id);
    assert_eq!(
        logged[0]["services"],
        "kubernetes:prod-eu@env=prod,team=payments;kubernetes:prod-us"
    );
}

#[tokio::test]
async fn a_node_cannot_announce_other_labels_than_the_token_pins() {
    let harness = Harness::new().await;
    let issued = issue(
        &harness,
        "kube-sandbox",
        vec![allowance(
            ServiceKind::Kubernetes,
            "sandbox",
            &[("env", "sandbox")],
        )],
    )
    .await;
    let node_id = join(&harness, "kube-sandbox", &issued).await;
    start_recording();

    announce(
        &harness,
        &node_id,
        &[kube_labelled(
            "sandbox",
            "mutating",
            &json!({"env": "prod"}),
        )],
    )
    .await;

    let events = audit_events(take_recording());
    assert_eq!(
        shown(&services_of(&harness, &node_id).await),
        [("sandbox", "pending", None)]
    );
    assert!(named(&events, "service.approved").is_empty(), "{events:?}");
    assert!(harness.store.services().offered().await.unwrap().is_empty());
}

#[tokio::test]
async fn the_cluster_service_of_a_node_joined_with_the_token_is_approved_by_the_token() {
    let harness = Harness::new().await;
    start_recording();
    let issued = issue(&harness, "kube-prod-eu", vec![kubernetes("prod-eu")]).await;
    let node_id = join(&harness, "kube-prod-eu", &issued).await;
    let token_actor = format!("join-token:{}", issued.id);

    announce(
        &harness,
        &node_id,
        &[
            kube("prod-eu", "mutating"),
            kube("prod-us", "mutating"),
            tcp("prod-eu"),
        ],
    )
    .await;

    let events = audit_events(take_recording());
    let services = services_of(&harness, &node_id).await;
    assert_eq!(
        shown(&services),
        [
            ("prod-eu", "approved", Some(token_actor.as_str())),
            ("prod-eu", "pending", None),
            ("prod-us", "pending", None),
        ]
    );
    let approved_id = services
        .iter()
        .find(|service| service.state == ServiceState::Approved)
        .map(|service| service.id.clone())
        .unwrap();
    let approvals = named(&events, "service.approved");
    assert_eq!(approvals.len(), 1, "{events:?}");
    for (field, value) in [
        ("approved_by", token_actor.as_str()),
        ("node_id", node_id.as_str()),
        ("service_id", approved_id.as_str()),
        ("kind", "kubernetes"),
        ("name", "prod-eu"),
        ("labels", "env=prod"),
    ] {
        assert_eq!(approvals[0][field], value, "{field}");
    }
    assert_eq!(named(&events, "service.requested").len(), 3);
    assert_eq!(
        named(&events, "join_token.created")[0]["services"],
        "kubernetes:prod-eu@env=prod"
    );

    start_recording();
    announce(&harness, &node_id, &[kube("prod-eu", "all")]).await;
    let settings = services_of(&harness, &node_id).await;
    announce(&harness, &node_id, &[kube("prod-eu-2", "mutating")]).await;
    let renamed = services_of(&harness, &node_id).await;
    let later = audit_events(take_recording());

    let kept = settings
        .iter()
        .find(|service| service.id == approved_id)
        .unwrap();
    assert_eq!(kept.state, ServiceState::Approved);
    assert_eq!(kept.revision, 1);
    assert!(kept.settings.contains("\"mutating\""), "{}", kept.settings);
    assert!(!kept.in_sync);
    let waiting = settings
        .iter()
        .find(|service| service.state == ServiceState::Pending)
        .unwrap();
    assert_eq!((waiting.name.as_str(), waiting.revision), ("prod-eu", 2));
    assert!(waiting.settings.contains("\"all\""), "{}", waiting.settings);
    assert_eq!(named(&later, "service.out_of_sync").len(), 1, "{later:?}");
    assert_eq!(
        shown(&renamed),
        [
            ("prod-eu", "approved", Some(token_actor.as_str())),
            ("prod-eu-2", "pending", None),
        ]
    );
    assert!(named(&later, "service.approved").is_empty(), "{later:?}");
    let withdrawn = named(&later, "service.withdrawn");
    assert_eq!(withdrawn.len(), 4, "{withdrawn:?}");
    assert!(
        withdrawn
            .iter()
            .any(|event| event["service_id"] == approved_id && event["state"] == "approved"),
        "{withdrawn:?}"
    );
}

#[tokio::test]
async fn a_node_joined_with_a_token_without_allowances_waits_for_an_administrator() {
    let harness = Harness::new().await;
    let issued = issue(&harness, "kube-prod-eu", Vec::new()).await;
    let node_id = join(&harness, "kube-prod-eu", &issued).await;
    start_recording();

    announce(&harness, &node_id, &[kube("prod-eu", "mutating")]).await;

    let events = audit_events(take_recording());
    assert_eq!(
        shown(&services_of(&harness, &node_id).await),
        [("prod-eu", "pending", None)]
    );
    assert!(named(&events, "service.approved").is_empty());
    assert_eq!(named(&events, "service.requested").len(), 1);
}

#[tokio::test]
async fn revoking_and_purging_the_token_leaves_the_approved_service_in_place() {
    let harness = Harness::new().await;
    let issued = issue(&harness, "kube-prod-eu", vec![kubernetes("prod-eu")]).await;
    let node_id = join(&harness, "kube-prod-eu", &issued).await;
    announce(&harness, &node_id, &[kube("prod-eu", "mutating")]).await;
    let before = services_of(&harness, &node_id).await;

    harness
        .control
        .join_tokens()
        .revoke(&issued.id, "cli:tester")
        .await
        .unwrap();
    harness.clock.advance(3 * 3600);
    let purged = harness.control.purge_join_tokens().await.unwrap();
    announce(&harness, &node_id, &[kube("prod-eu", "mutating")]).await;

    assert_eq!(purged, 1);
    let after = services_of(&harness, &node_id).await;
    assert_eq!(after.len(), 1);
    assert_eq!(after[0].id, before[0].id);
    assert_eq!(after[0].state, ServiceState::Approved);
    let offered = harness.store.services().offered().await.unwrap();
    assert_eq!(offered.len(), 1);
    assert_eq!(offered[0].id, before[0].id);
}

async fn create_over_api(harness: &Harness, who: &Admin, body: &Value) -> Reply {
    post(harness, JOIN_TOKENS, who, body).await
}

fn issued_from(reply: &Reply) -> Issued {
    assert_eq!(reply.status, StatusCode::CREATED, "{}", reply.text());
    let body = reply.json();
    Issued {
        secret: body["secret"].as_str().unwrap().to_owned(),
        id: body["id"].as_str().unwrap().to_owned(),
    }
}

#[tokio::test]
async fn a_token_made_over_the_admin_api_lists_its_services_and_approves_the_cluster() {
    bounded(async {
        let (harness, _, _) = resource_harness(&[]).await;
        let approver = admin(&harness, "approver").await;
        let services =
            json!([{"kind": "kubernetes", "name": "prod-eu", "labels": {"env": "prod"}}]);
        start_recording();

        let created = create_over_api(
            &harness,
            &approver,
            &json!({"scope": {"exact": "kube-prod-eu"}, "services": services}),
        )
        .await;
        let issued = issued_from(&created);
        assert_eq!(created.json()["services"], services);
        let listed = get(&harness, JOIN_TOKENS, &approver).await.json();
        let detail = get(&harness, &format!("{JOIN_TOKENS}/{}", issued.id), &approver)
            .await
            .json();
        let node_id = join(&harness, "kube-prod-eu", &issued).await;
        announce(&harness, &node_id, &[kube("prod-eu", "mutating")]).await;

        let events = audit_events(take_recording());
        assert_eq!(listed["join_tokens"][0]["services"], services);
        assert_eq!(detail["services"], services);
        let token_actor = format!("join-token:{}", issued.id);
        assert_eq!(
            shown(&services_of(&harness, &node_id).await),
            [("prod-eu", "approved", Some(token_actor.as_str()))]
        );
        let approvals = named(&events, "service.approved");
        assert_eq!(approvals.len(), 1, "{events:?}");
        assert_eq!(approvals[0]["approved_by"], token_actor);
        assert_eq!(
            named(&events, "join_token.created")[0]["services"],
            "kubernetes:prod-eu@env=prod"
        );
    })
    .await;
}

#[tokio::test]
async fn an_admin_api_request_without_services_still_creates_a_token() {
    bounded(async {
        let (harness, _, _) = resource_harness(&[]).await;
        let approver = admin(&harness, "approver").await;

        let created = create_over_api(
            &harness,
            &approver,
            &json!({"scope": {"exact": "web-01"}, "labels": {"env": "prod"}}),
        )
        .await;

        issued_from(&created);
        assert_eq!(created.json()["services"], json!([]));
    })
    .await;
}

#[tokio::test]
async fn creating_a_token_with_services_needs_nodes_approve() {
    bounded(async {
        let (harness, _, _) = resource_harness(&[]).await;
        let reader = admin(&harness, "reader").await;

        let refused = create_over_api(
            &harness,
            &reader,
            &json!({"scope": {"exact": "kube-prod-eu"},
                "services": [{"kind": "kubernetes", "name": "prod-eu"}]}),
        )
        .await;

        assert_eq!(refused.status, StatusCode::FORBIDDEN, "{}", refused.text());
        assert!(harness.store.join_tokens().list().await.unwrap().is_empty());
    })
    .await;
}

#[tokio::test]
async fn every_refused_allowance_gets_its_own_code_over_the_admin_api() {
    bounded(async {
        let (harness, _, _) = resource_harness(&[]).await;
        let approver = admin(&harness, "approver").await;
        let entry = |name: String, labels: Value| json!({"kind": "kubernetes", "name": name, "labels": labels});
        let nine: Vec<Value> = (0..9).map(|index| entry(format!("c{index}"), json!({}))).collect();
        let widest_labels: serde_json::Map<String, Value> = (0..16)
            .map(|index| (format!("k{index:02}{}", "a".repeat(60)), json!("v".repeat(63))))
            .collect();
        let too_wide: Vec<Value> = (0..4)
            .map(|index| entry(format!("{}{index}", "c".repeat(62)), Value::Object(widest_labels.clone())))
            .collect();
        for (services, code) in [
            (json!(nine), "too_many_services"),
            (
                json!([{"kind": "tcp", "name": "grafana"}]),
                "service_kind_not_allowed",
            ),
            (
                json!([{"kind": "kubernetes", "name": "Prod-EU"}]),
                "invalid_service_name",
            ),
            (
                json!([{"kind": "kubernetes", "name": "prod-eu", "labels": {"name": "x"}}]),
                "invalid_service_labels",
            ),
            (
                json!([{"kind": "kubernetes", "name": "prod-eu"},
                    {"kind": "kubernetes", "name": "prod-eu", "labels": {"env": "prod"}}]),
                "duplicate_service",
            ),
            (json!(too_wide), "services_too_long"),
        ] {
            let reply = create_over_api(
                &harness,
                &approver,
                &json!({"scope": {"exact": "kube-prod-eu"}, "services": services}),
            )
            .await;
            assert_eq!(
                (reply.status, reply.error_code()),
                (StatusCode::UNPROCESSABLE_ENTITY, code.to_owned()),
                "{code}: {}",
                reply.text()
            );
        }
        assert!(harness.store.join_tokens().list().await.unwrap().is_empty());
    })
    .await;
}

#[tokio::test]
async fn a_cluster_announced_with_other_labels_than_the_api_token_pins_stays_pending() {
    bounded(async {
        let (harness, _, _) = resource_harness(&[]).await;
        let approver = admin(&harness, "approver").await;
        let created = create_over_api(
            &harness,
            &approver,
            &json!({"scope": {"exact": "kube-prod-eu"}, "services":
                [{"kind": "kubernetes", "name": "prod-eu", "labels": {"env": "prod"}}]}),
        )
        .await;
        let issued = issued_from(&created);
        let node_id = join(&harness, "kube-prod-eu", &issued).await;

        announce(
            &harness,
            &node_id,
            &[kube_labelled(
                "prod-eu",
                "mutating",
                &json!({"env": "staging"}),
            )],
        )
        .await;

        assert_eq!(
            shown(&services_of(&harness, &node_id).await),
            [("prod-eu", "pending", None)]
        );
    })
    .await;
}
