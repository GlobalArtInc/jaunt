use axum::http::{Method, StatusCode};
use jaunt_store::{NameScope, NewJoinToken};
use serde_json::{Value, json};

use crate::audit::{Captured, start_recording, take_recording};
use crate::support::{Harness, Reply, new_agent, sha256_hex};
use crate::web_resource_guard::{bounded, resource_harness};
use crate::web_signed::{issue, signed};
use crate::web_support::{Admin, admin, call, delete, get, plant_token, post, with_token};

const JOIN_TOKENS: &str = "/v1/admin/join-tokens";

fn named<'a>(events: &'a [Captured], name: &str) -> Vec<&'a Captured> {
    events
        .iter()
        .filter(|event| event["target"] == "jaunt::audit" && event["event"] == name)
        .collect()
}

async fn join(harness: &Harness, name: &str, secret: &str) -> Reply {
    let mut body = new_agent().enroll_body(name);
    body["join_token"] = json!(secret);
    body["labels"] = json!({"env": "prod"});
    body["replace"] = json!(false);
    harness.enroll_body(&body).await
}

async fn create(harness: &Harness, who: &Admin, body: &Value) -> Reply {
    post(harness, JOIN_TOKENS, who, body).await
}

#[tokio::test]
async fn a_join_token_secret_is_shown_once_and_revoking_it_is_immediate_and_idempotent() {
    bounded(async {
        let (harness, _, _) = resource_harness(&[]).await;
        let approver = admin(&harness, "approver").await;
        start_recording();

        let created = create(
            &harness,
            &approver,
            &json!({"scope": {"prefix": "web-"}, "labels": {"env": "prod"}, "uses": 2,
                "ttl_secs": 600}),
        )
        .await;
        assert_eq!(created.status, StatusCode::CREATED, "{}", created.text());
        let body = created.json();
        let secret = body["secret"].as_str().unwrap().to_owned();
        let id = body["id"].as_str().unwrap().to_owned();
        assert!(secret.starts_with("jt1.") && secret.len() == 47, "{secret}");
        assert_eq!(body["scope"], json!({"prefix": "web-"}));
        assert_eq!(body["state"], "active");
        assert_eq!(
            (body["max_uses"].clone(), body["uses_left"].clone()),
            (json!(2), json!(2))
        );
        assert_eq!(body["created_by"], approver.actor());
        assert_eq!(body["expires_at"], harness.clock.now_secs() + 600);

        let joined = join(&harness, "web-01", &secret).await;
        assert_eq!(joined.status, StatusCode::OK, "{}", joined.text());
        let detail = get(&harness, &format!("{JOIN_TOKENS}/{id}"), &approver).await;
        assert_eq!(detail.status, StatusCode::OK, "{}", detail.text());
        let detail = detail.json();
        assert_eq!(detail["uses_left"], 1);
        assert_eq!(detail["nodes"][0]["name"], "web-01");
        assert_eq!(detail["nodes"][0]["state"], "active");
        assert_eq!(detail["nodes_truncated"], false);
        let listed = get(&harness, &format!("{JOIN_TOKENS}?state=active"), &approver).await;
        assert_eq!(listed.json()["join_tokens"][0]["id"], id.as_str());

        let path = format!("{JOIN_TOKENS}/{id}");
        for attempt in 0..2 {
            let revoked = delete(&harness, &path, &approver, &json!({})).await;
            assert_eq!(revoked.status, StatusCode::NO_CONTENT, "{attempt}");
        }
        let refused = join(&harness, "web-02", &secret).await;
        assert_eq!(refused.status, StatusCode::FORBIDDEN);
        assert_eq!(refused.error_code(), "join_token_refused");
        let after = get(&harness, &path, &approver).await.json();
        assert_eq!(after["state"], "revoked");
        let revoked_list = get(&harness, &format!("{JOIN_TOKENS}?state=revoked"), &approver).await;
        assert_eq!(revoked_list.json()["join_tokens"][0]["id"], id.as_str());
        assert_eq!(
            get(&harness, &format!("{JOIN_TOKENS}?state=active"), &approver)
                .await
                .json()["join_tokens"],
            json!([])
        );
        let missing = delete(
            &harness,
            &format!("{JOIN_TOKENS}/67e55044-10b1-426f-9247-bb680e5fe0c8"),
            &approver,
            &json!({}),
        )
        .await;
        assert_eq!(missing.status, StatusCode::NOT_FOUND);

        let events = take_recording();
        let hash = sha256_hex(&secret);
        for reply in [&listed, &revoked_list] {
            assert!(!reply.text().contains(&secret) && !reply.text().contains(&hash));
        }
        assert!(!after.to_string().contains(&secret) && !after.to_string().contains(&hash));
        for event in &events {
            for value in event.values() {
                assert!(
                    !value.contains(&secret) && !value.contains(&hash),
                    "{event:?}"
                );
            }
        }
        let made = named(&events, "join_token.created");
        assert_eq!(made.len(), 1);
        assert_eq!(made[0]["created_by"], approver.actor());
        let revocations = named(&events, "join_token.revoked");
        assert_eq!(revocations.len(), 1);
        assert_eq!(revocations[0]["revoked_by"], approver.actor());
    })
    .await;
}

#[tokio::test]
async fn signed_requests_and_tokens_create_and_revoke_under_their_own_actor() {
    bounded(async {
        let (harness, _, _) = resource_harness(&[]).await;
        let approver = admin(&harness, "approver").await;
        let signer = issue(&harness, &approver.user_id).await;
        let token = plant_token(
            &harness,
            &approver.user_id,
            "makerAAAAAA",
            &["nodes.approve"],
        )
        .await;
        let scope = json!({"scope": {"exact": "db-01"}});
        start_recording();

        let by_signature = signed(&harness, &signer, Method::POST, JOIN_TOKENS, Some(&scope)).await;
        let by_token = with_token(&harness, Method::POST, JOIN_TOKENS, &token, Some(&scope)).await;
        assert_eq!(
            by_signature.status,
            StatusCode::CREATED,
            "{}",
            by_signature.text()
        );
        assert_eq!(by_token.status, StatusCode::CREATED, "{}", by_token.text());
        let signed_id = by_signature.json()["id"].as_str().unwrap().to_owned();
        let token_id = by_token.json()["id"].as_str().unwrap().to_owned();
        let revoked = signed(
            &harness,
            &signer,
            Method::DELETE,
            &format!("{JOIN_TOKENS}/{token_id}"),
            None,
        )
        .await;
        assert_eq!(revoked.status, StatusCode::NO_CONTENT);

        let events = take_recording();
        let signed_actor = format!("signed:{}", approver.user_id);
        let actors: Vec<(String, String)> = named(&events, "join_token.created")
            .iter()
            .map(|event| (event["join_id"].clone(), event["created_by"].clone()))
            .collect();
        assert!(
            actors.contains(&(signed_id, signed_actor.clone())),
            "{actors:?}"
        );
        assert!(
            actors.contains(&(token_id, "token:makerAAAAAA".to_owned())),
            "{actors:?}"
        );
        assert_eq!(
            named(&events, "join_token.revoked")[0]["revoked_by"],
            signed_actor
        );
    })
    .await;
}

#[tokio::test]
async fn creation_is_validated_like_the_cli_and_capped_per_principal_and_per_server() {
    bounded(async {
        let (harness, _, _) = resource_harness(&[]).await;
        let approver = admin(&harness, "approver").await;
        for (body, code) in [
            (json!({"scope": {"exact": "Web-01"}}), "invalid_name"),
            (json!({"scope": {"prefix": "-web"}}), "invalid_prefix"),
            (
                json!({"scope": {"exact": "web-01"}, "labels": {"name": "x"}}),
                "invalid_labels",
            ),
            (
                json!({"scope": {"exact": "web-01"}, "labels": {"Env": "x"}}),
                "invalid_labels",
            ),
            (
                json!({"scope": {"exact": "web-01"}, "uses": 0}),
                "invalid_uses",
            ),
            (
                json!({"scope": {"exact": "web-01"}, "uses": 1001}),
                "invalid_uses",
            ),
            (
                json!({"scope": {"exact": "web-01"}, "ttl_secs": 0}),
                "invalid_ttl",
            ),
            (
                json!({"scope": {"exact": "web-01"}, "ttl_secs": 604_801}),
                "invalid_ttl",
            ),
        ] {
            let reply = create(&harness, &approver, &body).await;
            assert_eq!(
                (reply.status, reply.error_code()),
                (StatusCode::UNPROCESSABLE_ENTITY, code.to_owned()),
                "{body}"
            );
        }
        for body in [
            json!({"scope": {"exact": "web-01"}, "allowances": []}),
            json!({"scope": {"exact": "web-01", "prefix": "web-"}}),
        ] {
            let reply = create(&harness, &approver, &body).await;
            assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{body}");
        }
        harness.clock.advance(60);
        let longest = create(
            &harness,
            &approver,
            &json!({"scope": {"exact": "web-01"}, "uses": 1000, "ttl_secs": 604_800}),
        )
        .await;
        assert_eq!(longest.status, StatusCode::CREATED, "{}", longest.text());

        for index in 1..50 {
            let reply = create(
                &harness,
                &approver,
                &json!({"scope": {"exact": format!("web-{index:02}")}}),
            )
            .await;
            assert_eq!(reply.status, StatusCode::CREATED, "{index}");
        }
        let over = create(&harness, &approver, &json!({"scope": {"exact": "web-99"}})).await;
        assert_eq!(
            (over.status, over.error_code().as_str()),
            (StatusCode::CONFLICT, "too_many_tokens")
        );
        let now = harness.clock.now_secs();
        for index in 0..450 {
            harness
                .store
                .join_tokens()
                .create(
                    &NewJoinToken {
                        hash: format!("planted-{index}"),
                        scope: NameScope::Prefix("db-".to_owned()),
                        labels: Default::default(),
                        services: Vec::new(),
                        max_uses: 1,
                        allow_replace: false,
                        created_by: "cli:tester".to_owned(),
                        ttl_secs: 600,
                    },
                    now,
                )
                .await
                .unwrap();
        }
        let signer = issue(&harness, &approver.user_id).await;
        let full = signed(
            &harness,
            &signer,
            Method::POST,
            JOIN_TOKENS,
            Some(&json!({"scope": {"exact": "db-01"}})),
        )
        .await;
        assert_eq!(
            (full.status, full.error_code().as_str()),
            (StatusCode::CONFLICT, "too_many_server_tokens")
        );
        let page = call(
            &harness,
            Method::GET,
            &format!("{JOIN_TOKENS}?limit=500"),
            Some(&approver),
            crate::web_support::Csrf::Valid,
            None,
        )
        .await
        .json();
        assert_eq!(page["join_tokens"].as_array().unwrap().len(), 500);
        assert_eq!(page["next"], Value::Null);
    })
    .await;
}
