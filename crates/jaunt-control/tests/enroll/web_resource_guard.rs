use std::time::Duration;

use axum::http::{Method, StatusCode};
use jaunt_control::JoinTokenRequest;
use jaunt_store::NameScope;
use serde_json::{Value, json};

use crate::issuance_support::DOMAIN;
use crate::service_support::{Presence, announce, approve, tcp_service};
use crate::session_support::{apply_policy, node};
use crate::support::{Harness, Options, Reply};
use crate::web_signed::{issue, send_signed, sign_headers, signed};
use crate::web_support::{ADMIN_ROLES, Admin, Csrf, admin, call, plant_token, with_token};

const CHIEF_ROLE: &str = "apiVersion: jaunt/v1\nkind: Role\nmetadata: { name: chief }\nspec:\n  \
     members: { users: [approver@example.com] }\n  \
     admin: [sessions.read, policy.read, audit.read, sessions.terminate, tokens.write]\n---\n\
     apiVersion: jaunt/v1\nkind: Role\nmetadata: { name: nobody }\nspec:\n  \
     members: { users: [nobody@example.com] }\n  admin: [audit.read]\n";

const TEST_BOUND: Duration = Duration::from_secs(120);

const UNKNOWN_REJECTION: &str = "/v1/admin/service-rejections/67e55044-10b1-426f-9247-bb680e5fe0c8";

pub async fn bounded<T>(work: impl std::future::Future<Output = T>) -> T {
    tokio::time::timeout(TEST_BOUND, work)
        .await
        .expect("the test did not finish within its bound")
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Needs {
    Session,
    Right(&'static str),
}

struct Route {
    method: Method,
    path: String,
    needs: Needs,
    body: Option<Value>,
    allowed: StatusCode,
}

pub async fn resource_harness(extra_roles: &[&str]) -> (Harness, String, String) {
    let harness = Harness::with(Options {
        web: true,
        services_domain: Some(DOMAIN),
        user_x509_root_age: Some(Duration::ZERO),
        db_client_root_age: Some(Duration::ZERO),
        ..Options::default()
    })
    .await;
    harness
        .control
        .install_agent_presence(std::sync::Arc::new(Presence::default()));
    let mut roles = vec![ADMIN_ROLES.to_owned()];
    roles.extend(extra_roles.iter().map(|role| (*role).to_owned()));
    apply_policy(&harness, &roles);
    let node_id = node(&harness, "svc-01").await;
    announce(&harness, &node_id, &[tcp_service("grafana")]).await;
    let service_id = approve(&harness, &node_id, "tcp", "grafana").await;
    (harness, node_id, service_id)
}

async fn as_cookie(harness: &Harness, route: &Route, who: Option<&Admin>, csrf: Csrf) -> Reply {
    call(
        harness,
        route.method.clone(),
        &route.path,
        who,
        csrf,
        route.body.as_ref(),
    )
    .await
}

fn body_bytes(route: &Route) -> Vec<u8> {
    route
        .body
        .as_ref()
        .map_or_else(Vec::new, |body| serde_json::to_vec(body).unwrap())
}

#[tokio::test]
async fn every_new_route_decides_the_same_for_cookies_tokens_and_signed_requests() {
    bounded(async {
        let (harness, node_id, service_id) = resource_harness(&[CHIEF_ROLE]).await;
        let chief = admin(&harness, "approver").await;
        let nobody = admin(&harness, "nobody").await;
        let signer = issue(&harness, &chief.user_id).await;
        let revocable = harness
            .control
            .join_tokens()
            .create(
                JoinTokenRequest {
                    scope: NameScope::Exact("web-09".to_owned()),
                    labels: Default::default(),
                    services: Vec::new(),
                    uses: 1,
                    ttl: Duration::from_secs(600),
                    allow_replace: false,
                },
                "cli:tester",
            )
            .await
            .unwrap()
            .token
            .id;
        let routes = [
            Route {
                method: Method::GET,
                path: "/v1/web/resources".to_owned(),
                needs: Needs::Session,
                body: None,
                allowed: StatusCode::OK,
            },
            Route {
                method: Method::GET,
                path: "/v1/web/add-config".to_owned(),
                needs: Needs::Session,
                body: None,
                allowed: StatusCode::OK,
            },
            Route {
                method: Method::GET,
                path: format!("/v1/admin/services/{service_id}"),
                needs: Needs::Right("nodes.approve"),
                body: None,
                allowed: StatusCode::OK,
            },
            Route {
                method: Method::GET,
                path: format!("/v1/admin/services/{service_id}/revisions"),
                needs: Needs::Right("nodes.approve"),
                body: None,
                allowed: StatusCode::OK,
            },
            Route {
                method: Method::GET,
                path: format!("/v1/admin/service-rejections?node_id={node_id}"),
                needs: Needs::Right("nodes.approve"),
                body: None,
                allowed: StatusCode::OK,
            },
            Route {
                method: Method::GET,
                path: format!("/v1/admin/services/{service_id}/access"),
                needs: Needs::Right("sessions.read"),
                body: None,
                allowed: StatusCode::OK,
            },
            Route {
                method: Method::GET,
                path: format!("/v1/admin/nodes/{node_id}/access"),
                needs: Needs::Right("sessions.read"),
                body: None,
                allowed: StatusCode::OK,
            },
            Route {
                method: Method::POST,
                path: "/v1/admin/access/preview".to_owned(),
                needs: Needs::Right("policy.read"),
                body: Some(json!({"kind": "tcp", "name": "grafana", "labels": {"team": "ops"}})),
                allowed: StatusCode::OK,
            },
            Route {
                method: Method::GET,
                path: "/v1/admin/pending".to_owned(),
                needs: Needs::Right("nodes.approve"),
                body: None,
                allowed: StatusCode::OK,
            },
            Route {
                method: Method::POST,
                path: "/v1/admin/join-tokens".to_owned(),
                needs: Needs::Right("nodes.approve"),
                body: Some(json!({"scope": {"prefix": "web-"}})),
                allowed: StatusCode::CREATED,
            },
            Route {
                method: Method::GET,
                path: "/v1/admin/join-tokens".to_owned(),
                needs: Needs::Right("nodes.approve"),
                body: None,
                allowed: StatusCode::OK,
            },
            Route {
                method: Method::GET,
                path: format!("/v1/admin/join-tokens/{revocable}"),
                needs: Needs::Right("nodes.approve"),
                body: None,
                allowed: StatusCode::OK,
            },
            Route {
                method: Method::DELETE,
                path: format!("/v1/admin/join-tokens/{revocable}"),
                needs: Needs::Right("nodes.approve"),
                body: None,
                allowed: StatusCode::NO_CONTENT,
            },
            Route {
                method: Method::GET,
                path: "/v1/admin/ca/db-client.pem".to_owned(),
                needs: Needs::Right("nodes.approve"),
                body: None,
                allowed: StatusCode::OK,
            },
            Route {
                method: Method::GET,
                path: "/v1/admin/resources".to_owned(),
                needs: Needs::Right("nodes.approve"),
                body: None,
                allowed: StatusCode::OK,
            },
            Route {
                method: Method::GET,
                path: "/v1/admin/add-config".to_owned(),
                needs: Needs::Right("nodes.approve"),
                body: None,
                allowed: StatusCode::OK,
            },
        ];

        let session_token =
            plant_token(&harness, &chief.user_id, "sessionAAAA", &["nodes.approve"]).await;
        let narrow = plant_token(&harness, &chief.user_id, "narrowAAAAA", &["audit.read"]).await;
        let mut by_right = std::collections::BTreeMap::new();
        for (right, id) in [
            ("nodes.approve", "approveAAAA"),
            ("sessions.read", "readerAAAAA"),
            ("policy.read", "policyAAAAA"),
        ] {
            by_right.insert(
                right,
                plant_token(&harness, &chief.user_id, id, &[right]).await,
            );
        }

        for route in &routes {
            let label = format!("{} {}", route.method, route.path);
            let anonymous = as_cookie(&harness, route, None, Csrf::Valid).await;
            assert_eq!(anonymous.status, StatusCode::UNAUTHORIZED, "{label}");
            let allowed = as_cookie(&harness, route, Some(&chief), Csrf::Valid).await;
            assert_eq!(allowed.status, route.allowed, "{label}: {}", allowed.text());
            assert_eq!(allowed.headers["cache-control"], "no-store", "{label}");

            let bytes = body_bytes(route);
            let headers = sign_headers(&harness, &signer, &route.method, &route.path, &bytes);
            let by_signature = send_signed(
                &harness,
                route.method.clone(),
                &route.path,
                &headers,
                &bytes,
            )
            .await;
            let replayed = send_signed(
                &harness,
                route.method.clone(),
                &route.path,
                &headers,
                &bytes,
            )
            .await;
            let elsewhere =
                sign_headers(&harness, &signer, &route.method, "/v1/admin/whoami", &bytes);
            let forged = send_signed(
                &harness,
                route.method.clone(),
                &route.path,
                &elsewhere,
                &bytes,
            )
            .await;

            match route.needs {
                Needs::Session => {
                    let refused = as_cookie(&harness, route, Some(&nobody), Csrf::Valid).await;
                    assert_eq!(refused.status, StatusCode::OK, "{label}");
                    let by_token = with_token(
                        &harness,
                        route.method.clone(),
                        &route.path,
                        &session_token,
                        None,
                    )
                    .await;
                    assert_eq!(by_token.status, StatusCode::UNAUTHORIZED, "{label}");
                    assert_eq!(by_signature.status, StatusCode::UNAUTHORIZED, "{label}");
                }
                Needs::Right(right) => {
                    let refused = as_cookie(&harness, route, Some(&nobody), Csrf::Valid).await;
                    assert_eq!(refused.status, StatusCode::FORBIDDEN, "{label}");
                    assert_eq!(refused.json(), json!({"error": "forbidden"}), "{label}");
                    if route.method != Method::GET {
                        for csrf in [Csrf::Missing, Csrf::ForeignOrigin] {
                            let refused = as_cookie(&harness, route, Some(&chief), csrf).await;
                            assert_eq!(refused.status, StatusCode::FORBIDDEN, "{label} {csrf:?}");
                        }
                    }
                    let by_token = with_token(
                        &harness,
                        route.method.clone(),
                        &route.path,
                        &by_right[right],
                        route.body.as_ref(),
                    )
                    .await;
                    assert_eq!(
                        by_token.status,
                        route.allowed,
                        "{label}: {}",
                        by_token.text()
                    );
                    let refused = with_token(
                        &harness,
                        route.method.clone(),
                        &route.path,
                        &narrow,
                        route.body.as_ref(),
                    )
                    .await;
                    assert_eq!(refused.status, StatusCode::FORBIDDEN, "{label}");
                    assert_eq!(
                        by_signature.status,
                        route.allowed,
                        "{label}: {}",
                        by_signature.text()
                    );
                    assert_eq!(replayed.status, StatusCode::UNAUTHORIZED, "{label}");
                    assert_eq!(forged.status, StatusCode::UNAUTHORIZED, "{label}");
                }
            }
        }
    })
    .await;
}

#[tokio::test]
async fn a_token_can_neither_hold_nor_use_session_termination_or_token_writing() {
    bounded(async {
        let (harness, _, _) = resource_harness(&[CHIEF_ROLE]).await;
        let chief = admin(&harness, "approver").await;
        for scope in ["sessions.terminate", "tokens.write"] {
            let created = call(
                &harness,
                Method::POST,
                "/v1/admin/tokens",
                Some(&chief),
                Csrf::Valid,
                Some(&json!({"name": "too-wide", "scope": [scope]})),
            )
            .await;
            assert_eq!(
                (created.status, created.error_code().as_str()),
                (StatusCode::UNPROCESSABLE_ENTITY, "invalid_scope"),
                "{scope}"
            );
        }
        let planted = plant_token(
            &harness,
            &chief.user_id,
            "wideAAAAAAA",
            &[
                "sessions.terminate",
                "tokens.write",
                "sessions.read",
                "policy.read",
            ],
        )
        .await;
        let terminate = with_token(
            &harness,
            Method::POST,
            "/v1/admin/sessions/67e55044-10b1-426f-9247-bb680e5fe0c8/terminate",
            &planted,
            None,
        )
        .await;
        assert_eq!(terminate.status, StatusCode::FORBIDDEN);
        for method in [Method::GET, Method::POST] {
            let tokens = with_token(
                &harness,
                method.clone(),
                "/v1/admin/tokens",
                &planted,
                Some(&json!({"name": "minted", "scope": ["audit.read"]})),
            )
            .await;
            assert_eq!(tokens.status, StatusCode::FORBIDDEN, "{method}");
        }
        let sessions =
            with_token(&harness, Method::GET, "/v1/admin/sessions", &planted, None).await;
        assert_eq!(sessions.status, StatusCode::OK, "{}", sessions.text());
        let preview = with_token(
            &harness,
            Method::POST,
            "/v1/admin/access/preview",
            &planted,
            Some(&json!({"kind": "server", "name": "web-01"})),
        )
        .await;
        assert_eq!(preview.status, StatusCode::OK, "{}", preview.text());
        let whoami = with_token(&harness, Method::GET, "/v1/admin/whoami", &planted, None).await;
        assert_eq!(
            whoami.json()["token"]["rights"],
            json!(["sessions.read", "policy.read"])
        );
    })
    .await;
}

#[tokio::test]
async fn list_and_preview_routes_are_limited_per_principal_and_per_route() {
    bounded(async {
        let (harness, _, _) = resource_harness(&[CHIEF_ROLE]).await;
        let chief = admin(&harness, "approver").await;
        let other = admin(&harness, "approver").await;
        let preview = json!({"kind": "tcp", "name": "grafana"});
        let post_preview = |who| {
            call(
                &harness,
                Method::POST,
                "/v1/admin/access/preview",
                Some(who),
                Csrf::Valid,
                Some(&preview),
            )
        };
        for attempt in 0..30 {
            assert_eq!(
                post_preview(&chief).await.status,
                StatusCode::OK,
                "{attempt}"
            );
        }
        let limited = post_preview(&chief).await;
        assert_eq!(limited.status, StatusCode::TOO_MANY_REQUESTS);
        assert!(limited.headers.contains_key("retry-after"));
        assert_eq!(
            post_preview(&other).await.status,
            StatusCode::TOO_MANY_REQUESTS
        );
        let token = plant_token(&harness, &chief.user_id, "limitAAAAAA", &["policy.read"]).await;
        let by_token = with_token(
            &harness,
            Method::POST,
            "/v1/admin/access/preview",
            &token,
            Some(&preview),
        )
        .await;
        assert_eq!(by_token.status, StatusCode::OK);
        let list = call(
            &harness,
            Method::GET,
            "/v1/admin/join-tokens",
            Some(&chief),
            Csrf::Valid,
            None,
        )
        .await;
        assert_eq!(list.status, StatusCode::OK);
        harness.clock.advance(2);
        assert_eq!(post_preview(&chief).await.status, StatusCode::OK);
        assert_eq!(
            post_preview(&chief).await.status,
            StatusCode::TOO_MANY_REQUESTS
        );

        for attempt in 0..60 {
            let reply = call(
                &harness,
                Method::GET,
                "/v1/admin/join-tokens",
                Some(&chief),
                Csrf::Valid,
                None,
            )
            .await;
            assert_eq!(reply.status, StatusCode::OK, "{attempt}");
        }
        let cut = call(
            &harness,
            Method::GET,
            "/v1/admin/join-tokens",
            Some(&chief),
            Csrf::Valid,
            None,
        )
        .await;
        assert_eq!(cut.status, StatusCode::TOO_MANY_REQUESTS);
        let signer = issue(&harness, &chief.user_id).await;
        let signed_list = signed(
            &harness,
            &signer,
            Method::GET,
            "/v1/admin/join-tokens",
            None,
        )
        .await;
        assert_eq!(signed_list.status, StatusCode::OK);
    })
    .await;
}

#[tokio::test]
async fn every_limited_route_answers_429_one_call_past_its_rate_and_only_for_that_caller() {
    bounded(async {
        let (harness, node_id, service_id) = resource_harness(&[CHIEF_ROLE]).await;
        let chief = admin(&harness, "approver").await;
        let other = admin(&harness, "nobody").await;
        let token_id = harness
            .control
            .join_tokens()
            .create(
                JoinTokenRequest {
                    scope: NameScope::Exact("web-08".to_owned()),
                    labels: Default::default(),
                    services: Vec::new(),
                    uses: 1,
                    ttl: Duration::from_secs(3600),
                    allow_replace: false,
                },
                "cli:tester",
            )
            .await
            .unwrap()
            .token
            .id;
        let preview = json!({"kind": "tcp", "name": "grafana"});
        let create = json!({"scope": {"prefix": "web-"}});
        let routes: [(Method, String, Option<&Value>, usize); 17] = [
            (Method::GET, "/v1/web/resources".to_owned(), None, 30),
            (Method::GET, "/v1/admin/resources".to_owned(), None, 30),
            (Method::GET, "/v1/admin/pending".to_owned(), None, 30),
            (
                Method::GET,
                format!("/v1/admin/services/{service_id}/access"),
                None,
                30,
            ),
            (
                Method::GET,
                format!("/v1/admin/nodes/{node_id}/access"),
                None,
                30,
            ),
            (
                Method::POST,
                "/v1/admin/access/preview".to_owned(),
                Some(&preview),
                30,
            ),
            (
                Method::GET,
                format!("/v1/admin/services/{service_id}"),
                None,
                60,
            ),
            (
                Method::GET,
                format!("/v1/admin/services/{service_id}/revisions"),
                None,
                60,
            ),
            (
                Method::GET,
                format!("/v1/admin/service-rejections?node_id={node_id}"),
                None,
                60,
            ),
            (Method::DELETE, UNKNOWN_REJECTION.to_owned(), None, 60),
            (Method::GET, "/v1/admin/join-tokens".to_owned(), None, 60),
            (
                Method::GET,
                format!("/v1/admin/join-tokens/{token_id}"),
                None,
                60,
            ),
            (
                Method::POST,
                "/v1/admin/join-tokens".to_owned(),
                Some(&create),
                60,
            ),
            (
                Method::DELETE,
                format!("/v1/admin/join-tokens/{token_id}"),
                None,
                60,
            ),
            (Method::GET, "/v1/web/add-config".to_owned(), None, 60),
            (Method::GET, "/v1/admin/add-config".to_owned(), None, 60),
            (
                Method::GET,
                "/v1/admin/ca/db-client.pem".to_owned(),
                None,
                60,
            ),
        ];
        for (method, path, body, rate) in &routes {
            harness.clock.advance(60);
            let label = format!("{method} {path}");
            for attempt in 0..*rate {
                let reply = call(
                    &harness,
                    method.clone(),
                    path,
                    Some(&chief),
                    Csrf::Valid,
                    *body,
                )
                .await;
                let unknown = path == UNKNOWN_REJECTION && reply.status == StatusCode::NOT_FOUND;
                assert!(
                    reply.status.is_success() || reply.status == StatusCode::CONFLICT || unknown,
                    "{label} #{attempt}: {} {}",
                    reply.status,
                    reply.text()
                );
            }
            let limited = call(
                &harness,
                method.clone(),
                path,
                Some(&chief),
                Csrf::Valid,
                *body,
            )
            .await;
            assert_eq!(limited.status, StatusCode::TOO_MANY_REQUESTS, "{label}");
            assert!(limited.headers.contains_key("retry-after"), "{label}");
            assert_eq!(limited.error_code(), "too_many_requests", "{label}");
        }
        let unaffected = call(
            &harness,
            Method::GET,
            "/v1/web/resources",
            Some(&other),
            Csrf::Valid,
            None,
        )
        .await;
        assert_eq!(unaffected.status, StatusCode::OK);
    })
    .await;
}
