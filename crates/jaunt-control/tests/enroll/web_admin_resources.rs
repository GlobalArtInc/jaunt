use axum::http::{Method, StatusCode};
use jaunt_audit::{AuditEvent, ScopedCapture};
use serde_json::{Value, json};

use crate::service_support::OPS_ROLE;
use crate::session_support::{apply_policy, role, user};
use crate::support::{Harness, Reply};
use crate::web_resource_guard::{bounded, resource_harness};
use crate::web_resources::{SHELL_ROLE_GROUP, exposure_stand, inventory, person, row, rows};
use crate::web_signed::{Signer, issue, signed};
use crate::web_support::{Admin, Csrf, admin, call, get, plant_token, with_token};

const EVERY_OTHER_RIGHT: &str = "apiVersion: jaunt/v1\nkind: Role\nmetadata: { name: deputies }\nspec:\n  \
     members: { users: [deputy@example.com] }\n  \
     admin: [sessions.read, sessions.terminate, recordings.read, revocations.write, audit.read, tokens.write, policy.read]\n";

const SECOND_APPROVER: &str = "apiVersion: jaunt/v1\nkind: Role\nmetadata: { name: approvers-two }\nspec:\n  \
     members: { users: [approver2@example.com] }\n  admin: [nodes.approve]\n";

const ALIASES: [(&str, &str); 2] = [
    ("/v1/admin/resources", "/v1/web/resources"),
    ("/v1/admin/add-config", "/v1/web/add-config"),
];

enum Caller<'a> {
    Anonymous,
    Cookie(&'a Admin),
    Signed(&'a Signer),
    Token(&'a str),
}

async fn ask(harness: &Harness, caller: &Caller<'_>, path: &str) -> Reply {
    match caller {
        Caller::Anonymous => call(harness, Method::GET, path, None, Csrf::Valid, None).await,
        Caller::Cookie(who) => get(harness, path, who).await,
        Caller::Signed(signer) => signed(harness, signer, Method::GET, path, None).await,
        Caller::Token(token) => with_token(harness, Method::GET, path, token, None).await,
    }
}

async fn answered(harness: &Harness, caller: &Caller<'_>, path: &str) -> Value {
    let reply = ask(harness, caller, path).await;
    assert_eq!(reply.status, StatusCode::OK, "{path}: {}", reply.text());
    reply.json()
}

fn withheld(body: &Value) -> Value {
    let mut body = body.clone();
    if let Some(shown) = body.get_mut("resources").and_then(Value::as_array_mut) {
        for entry in shown {
            entry["connect"] = Value::Null;
            if let Some(flags) = entry.get_mut("flags").and_then(Value::as_array_mut) {
                flags.retain(|flag| flag != "not_reached");
            }
        }
    }
    body
}

fn expected_for(caller: &Caller<'_>, console: &Value) -> Value {
    match caller {
        Caller::Token(_) => withheld(console),
        Caller::Anonymous | Caller::Cookie(_) | Caller::Signed(_) => console.clone(),
    }
}

#[tokio::test]
async fn only_holders_of_nodes_approve_reach_the_admin_aliases_whatever_the_credential() {
    bounded(async {
        let (harness, _, _) = resource_harness(&[EVERY_OTHER_RIGHT]).await;
        let harness = &harness;
        let approver = admin(harness, "approver").await;
        let bob = person(harness, "bob", &["ops"]).await;
        let bob_id = bob.user_id.clone();
        let deputy = user(harness, "deputy", &[]).await;
        let approver_signer = issue(harness, &approver.user_id).await;
        let bob_signer = issue(harness, &bob_id).await;
        let deputy_signer = issue(harness, &deputy).await;
        let approving = plant_token(
            harness,
            &approver.user_id,
            "approveAAAA",
            &["nodes.approve"],
        )
        .await;
        let other_rights = plant_token(
            harness,
            &approver.user_id,
            "othersAAAAA",
            &[
                "sessions.read",
                "recordings.read",
                "revocations.write",
                "audit.read",
                "policy.read",
            ],
        )
        .await;
        let borrowed = plant_token(harness, &bob_id, "borrowAAAAA", &["nodes.approve"]).await;

        let allowed = [
            ("admin web session", Caller::Cookie(&approver)),
            (
                "signed request with nodes.approve",
                Caller::Signed(&approver_signer),
            ),
            ("token with nodes.approve", Caller::Token(&approving)),
        ];
        let refused = [
            (
                "web session of a person",
                Caller::Cookie(&bob),
                StatusCode::FORBIDDEN,
            ),
            (
                "signed request of a person",
                Caller::Signed(&bob_signer),
                StatusCode::FORBIDDEN,
            ),
            (
                "signed request with every other admin right",
                Caller::Signed(&deputy_signer),
                StatusCode::FORBIDDEN,
            ),
            (
                "token without nodes.approve",
                Caller::Token(&other_rights),
                StatusCode::FORBIDDEN,
            ),
            (
                "token whose creator lacks nodes.approve",
                Caller::Token(&borrowed),
                StatusCode::FORBIDDEN,
            ),
            (
                "no credentials",
                Caller::Anonymous,
                StatusCode::UNAUTHORIZED,
            ),
        ];

        for (alias, console) in ALIASES {
            let twin = answered(harness, &Caller::Cookie(&approver), console).await;
            for (label, caller) in &allowed {
                let reply = ask(harness, caller, alias).await;
                assert_eq!(
                    reply.status,
                    StatusCode::OK,
                    "{alias} {label}: {}",
                    reply.text()
                );
                assert_eq!(
                    reply.headers["cache-control"], "no-store",
                    "{alias} {label}"
                );
                assert_eq!(reply.json(), expected_for(caller, &twin), "{alias} {label}");
            }
            for (label, caller, status) in &refused {
                let reply = ask(harness, caller, alias).await;
                assert_eq!(reply.status, *status, "{alias} {label}: {}", reply.text());
                let code = if *status == StatusCode::FORBIDDEN {
                    "forbidden"
                } else {
                    "unauthorized"
                };
                assert_eq!(reply.json(), json!({ "error": code }), "{alias} {label}");
            }
        }

        let unparsed = "/v1/admin/resources?kind=bogus";
        for (label, caller, status) in &refused {
            let reply = ask(harness, caller, unparsed).await;
            assert_eq!(reply.status, *status, "{label}: {}", reply.text());
        }
        let parsed = ask(harness, &Caller::Cookie(&approver), unparsed).await;
        assert_eq!(parsed.status, StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(parsed.error_code(), "invalid_kind");
    })
    .await;
}

async fn alias_agrees(
    harness: &Harness,
    approver: &Admin,
    callers: &[Caller<'_>],
    query: &str,
) -> Value {
    let console = answered(
        harness,
        &Caller::Cookie(approver),
        &format!("/v1/web/resources{query}"),
    )
    .await;
    for caller in callers {
        let alias = answered(harness, caller, &format!("/v1/admin/resources{query}")).await;
        assert_eq!(alias, expected_for(caller, &console), "{query}");
    }
    console
}

#[tokio::test]
async fn the_admin_alias_answers_the_administrator_view_with_revoked_and_removed_rows() {
    bounded(async {
        let stand = exposure_stand().await;
        let harness = &stand.harness;
        let approver = admin(harness, "approver").await;
        let signer = issue(harness, &approver.user_id).await;
        let token = plant_token(
            harness,
            &approver.user_id,
            "aliasAAAAAA",
            &["nodes.approve"],
        )
        .await;
        let reader = person(harness, "reader", &["ops", SHELL_ROLE_GROUP]).await;
        let callers = [
            Caller::Cookie(&approver),
            Caller::Signed(&signer),
            Caller::Token(&token),
        ];

        let live = alias_agrees(harness, &approver, &callers, "").await;
        let revoked = row(&live, "server", "svc-02");
        assert_eq!(revoked["revoked"], true);
        assert_eq!(revoked["id"], stand.other_node_id.as_str());
        assert_eq!(revoked["hostname"], "svc-02.internal.example.com");
        assert_eq!(revoked["connect"], Value::Null);
        let wiki = row(&live, "tcp", "wiki");
        assert_eq!(wiki["revoked"], true);
        assert_eq!(wiki["host"]["id"], stand.other_node_id.as_str());
        assert_eq!(wiki["address_hint"], "10.0.0.5:3000");
        assert_eq!(
            row(&live, "tcp", "shared")["flags"],
            json!(["withdrawn", "not_reached"])
        );
        assert_eq!(
            row(&live, "server", "svc-01")["last_seen_at"],
            harness.clock.now_secs()
        );

        harness
            .store
            .nodes()
            .remove_by_name("svc-02", harness.clock.now_secs())
            .await
            .unwrap();
        let removed = alias_agrees(harness, &approver, &callers, "?state=removed").await;
        assert_eq!(
            rows(&removed),
            ["server/svc-02/removed", "tcp/wiki/removed"]
        );
        assert_eq!(
            row(&removed, "tcp", "wiki")["host"]["id"],
            stand.other_node_id.as_str()
        );

        let seen = answered(harness, &Caller::Cookie(&reader), "/v1/web/resources").await;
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
        for shown in seen["resources"].as_array().unwrap() {
            let keys: Vec<&str> = shown
                .as_object()
                .unwrap()
                .keys()
                .map(String::as_str)
                .collect();
            assert_eq!(
                keys,
                ["connect", "kind", "labels", "name", "state"],
                "{shown}"
            );
        }
        let refused = ask(harness, &Caller::Cookie(&reader), "/v1/admin/resources").await;
        assert_eq!(refused.status, StatusCode::FORBIDDEN);
    })
    .await;
}

#[tokio::test]
async fn filters_and_cursors_answer_the_same_on_the_admin_alias() {
    bounded(async {
        let stand = inventory().await;
        let harness = &stand.harness;
        let approver = admin(harness, "approver").await;
        let callers = [Caller::Cookie(&approver)];
        for (query, expected) in [
            (
                "?kind=postgres",
                vec!["postgres/lk/connected", "postgres/shared/connected"],
            ),
            ("?state=pending", vec!["tcp/grafana/pending"]),
            ("?state=offline", vec!["server/svc-02/offline"]),
            (
                "?label=team:ops&state=connected",
                vec![
                    "tcp/grafana/connected",
                    "tcp/metrics/connected",
                    "tcp/shared/connected",
                ],
            ),
            (
                "?q=sh",
                vec!["postgres/shared/connected", "tcp/shared/connected"],
            ),
        ] {
            let body = alias_agrees(harness, &approver, &callers, query).await;
            assert_eq!(rows(&body), expected, "{query}");
        }

        let mut query = "?limit=4".to_owned();
        let mut walked = Vec::new();
        loop {
            let body = alias_agrees(harness, &approver, &callers, &query).await;
            walked.extend(rows(&body));
            match body["next"].as_str() {
                Some(next) => query = format!("?limit=4&cursor={next}"),
                None => break,
            }
        }
        assert_eq!(walked.len(), 9);

        for bad in [
            "?kind=node",
            "?state=active",
            "?cursor=x",
            "?kind=tcp&kind=tcp",
            "?view=person",
            "?view=admin",
        ] {
            let console = get(harness, &format!("/v1/web/resources{bad}"), &approver).await;
            let alias = get(harness, &format!("/v1/admin/resources{bad}"), &approver).await;
            assert!(
                console.status.is_client_error(),
                "{bad}: {}",
                console.status
            );
            assert_eq!(
                (alias.status, alias.json()),
                (console.status, console.json()),
                "{bad}"
            );
        }
    })
    .await;
}

#[tokio::test]
async fn each_admin_alias_has_its_own_rate_bucket_per_caller_apart_from_its_console_twin() {
    bounded(async {
        let (harness, _, _) = resource_harness(&[SECOND_APPROVER]).await;
        let harness = &harness;
        let approver = admin(harness, "approver").await;
        let second = admin(harness, "approver2").await;
        let signer = issue(harness, &approver.user_id).await;
        for ((alias, console), rate) in ALIASES.into_iter().zip([30, 60]) {
            for attempt in 0..rate {
                let reply = get(harness, console, &approver).await;
                assert_eq!(reply.status, StatusCode::OK, "{console} #{attempt}");
            }
            let spent = get(harness, console, &approver).await;
            assert_eq!(spent.status, StatusCode::TOO_MANY_REQUESTS, "{console}");
            for attempt in 0..rate {
                let reply = get(harness, alias, &approver).await;
                assert_eq!(reply.status, StatusCode::OK, "{alias} #{attempt}");
            }
            let spent = get(harness, alias, &approver).await;
            assert_eq!(spent.status, StatusCode::TOO_MANY_REQUESTS, "{alias}");
            let by_signature = signed(harness, &signer, Method::GET, alias, None).await;
            assert_eq!(by_signature.status, StatusCode::OK, "{alias}");
            let other_admin = get(harness, alias, &second).await;
            assert_eq!(other_admin.status, StatusCode::OK, "{alias}");
        }
    })
    .await;
}

#[tokio::test]
async fn a_token_gets_the_administrator_view_without_the_access_map_of_its_creator() {
    bounded(async {
        let stand = inventory().await;
        let harness = &stand.harness;
        let approver = person(harness, "approver", &["ops", SHELL_ROLE_GROUP]).await;
        let signer = issue(harness, &approver.user_id).await;
        let token = plant_token(
            harness,
            &approver.user_id,
            "connectAAAA",
            &["nodes.approve"],
        )
        .await;
        let callers = [
            Caller::Cookie(&approver),
            Caller::Signed(&signer),
            Caller::Token(&token),
        ];

        let web = alias_agrees(harness, &approver, &callers, "").await;
        assert_eq!(
            row(&web, "postgres", "lk")["connect"],
            json!({"db_users": ["app", "approver"], "db_names": ["*"]})
        );
        assert_eq!(
            row(&web, "server", "svc-01")["connect"],
            json!({"logins": ["deploy"]})
        );
        assert_eq!(
            row(&web, "tcp", "metrics")["flags"],
            json!(["change_waiting", "not_reached"])
        );

        let by_token = answered(harness, &Caller::Token(&token), "/v1/admin/resources").await;
        assert_eq!(rows(&by_token), rows(&web));
        for entry in by_token["resources"].as_array().unwrap() {
            assert_eq!(entry["connect"], Value::Null, "{entry}");
            assert!(
                !entry["flags"]
                    .as_array()
                    .unwrap()
                    .contains(&json!("not_reached")),
                "{entry}"
            );
        }
        assert_eq!(row(&by_token, "postgres", "lk")["connect"], Value::Null);
        assert_eq!(
            row(&by_token, "tcp", "metrics")["flags"],
            json!(["change_waiting"])
        );

        apply_policy(
            harness,
            &[
                OPS_ROLE.to_owned(),
                role("shell", SHELL_ROLE_GROUP, false, false),
            ],
        );
        for caller in &callers {
            let refused = ask(harness, caller, "/v1/admin/resources").await;
            assert_eq!(refused.status, StatusCode::FORBIDDEN, "{}", refused.text());
        }
    })
    .await;
}

fn summary(event: &AuditEvent) -> Value {
    json!({
        "type": event.kind().name(),
        "actor": event.actor().as_wire(),
        "phase": event.text("phase"),
        "permission": event.text("permission"),
        "serial": event.int("serial"),
        "jat_id": event.text("jat_id"),
        "decision": event.text("decision"),
    })
}

#[tokio::test]
async fn the_admin_aliases_audit_refusals_and_token_uses_with_the_existing_events_only() {
    bounded(async {
        let (harness, _, _) = resource_harness(&[]).await;
        let harness = &harness;
        let approver = admin(harness, "approver").await;
        let bob = person(harness, "bob", &["ops"]).await;
        let approver_signer = issue(harness, &approver.user_id).await;
        let bob_signer = issue(harness, &bob.user_id).await;
        let approving =
            plant_token(harness, &approver.user_id, "approveAAAA", &["nodes.approve"]).await;
        let narrow = plant_token(harness, &approver.user_id, "narrowAAAAA", &["audit.read"]).await;
        let borrowed = plant_token(harness, &bob.user_id, "borrowAAAAA", &["nodes.approve"]).await;

        let capture = ScopedCapture::start();
        for (alias, _) in ALIASES {
            for (caller, status) in [
                (Caller::Cookie(&approver), StatusCode::OK),
                (Caller::Signed(&approver_signer), StatusCode::OK),
                (Caller::Cookie(&bob), StatusCode::FORBIDDEN),
                (Caller::Signed(&bob_signer), StatusCode::FORBIDDEN),
                (Caller::Token(&narrow), StatusCode::FORBIDDEN),
                (Caller::Token(&borrowed), StatusCode::FORBIDDEN),
                (Caller::Token(&approving), StatusCode::OK),
            ] {
                let reply = ask(harness, &caller, alias).await;
                assert_eq!(reply.status, status, "{alias}: {}", reply.text());
            }
        }
        let snapshot = capture.snapshot();
        let events = capture.finish().await;
        assert_eq!(
            (snapshot.fields_dropped, snapshot.unmapped, snapshot.unbound),
            (0, 0, 0)
        );

        let accepted = |user: &str, serial: i64| {
            json!({"type": "admin.signed_request", "actor": user, "phase": null, "permission": null,
                   "serial": serial, "jat_id": null, "decision": "accepted"})
        };
        let denied = |serial: Option<i64>| {
            json!({"type": "authz.deny", "actor": bob.user_id, "phase": "admin",
                   "permission": "nodes.approve", "serial": serial, "jat_id": null, "decision": null})
        };
        let used = |user: &str, id: &str, decision: &str| {
            json!({"type": "token.used", "actor": user, "phase": null, "permission": "nodes.approve",
                   "serial": null, "jat_id": id, "decision": decision})
        };
        let per_alias = [
            accepted(&approver.user_id, approver_signer.serial),
            denied(None),
            accepted(&bob.user_id, bob_signer.serial),
            denied(Some(bob_signer.serial)),
            used(&approver.user_id, "narrowAAAAA", "denied"),
            used(&bob.user_id, "borrowAAAAA", "denied"),
            used(&approver.user_id, "approveAAAA", "allowed"),
        ];
        let seen: Vec<Value> = events.iter().map(|event| summary(event)).collect();
        let expected: Vec<Value> = ALIASES
            .iter()
            .flat_map(|_| per_alias.iter().cloned())
            .collect();
        assert_eq!(seen, expected);
    })
    .await;
}
