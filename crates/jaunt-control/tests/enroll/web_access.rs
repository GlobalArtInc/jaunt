use std::time::SystemTime;

use axum::http::{Method, StatusCode};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use jaunt_ca::{CaKind, ClientCa, KeyRole, TrustedRoot};
use jaunt_proto::ServiceKind;
use jaunt_store::{Service, ServiceKind as StoredKind};
use serde_json::{Value, json};

use crate::issuance_support::DOMAIN;
use crate::service_support::{
    OPS_ROLE, Stand, announce, db_service, kube_service, open, pending_id, person, tcp_service,
    web_recording_stand,
};
use crate::session_support::role;
use crate::support::{Harness, PUBLIC_ORIGIN, sha256_hex_of_bytes};
use crate::web_resource_guard::bounded;
use crate::web_support::{ADMIN_ROLES, Admin, Csrf, admin, call, get, post, web_harness};

const ANALYSTS: &str = "apiVersion: jaunt/v1\nkind: Role\nmetadata: { name: analysts }\nspec:\n  \
     members: { users: [approver@example.com] }\n  admin: [sessions.read, policy.read]\n";
const CONTRACTORS: &str = "apiVersion: jaunt/v1\nkind: Role\nmetadata: { name: contractors }\nspec:\n  \
     members: { groups: [contractors] }\n  \
     deny:\n    databases: { servers: { env: [prod] }, users: [postgres] }\n    \
     ssh: { nodes: { env: [prod] }, logins: [root] }\n";

async fn stand() -> (Stand, Admin) {
    let stand = web_recording_stand(&[
        OPS_ROLE.to_owned(),
        ADMIN_ROLES.to_owned(),
        ANALYSTS.to_owned(),
        CONTRACTORS.to_owned(),
        role("shell", "shell", false, false),
    ])
    .await;
    let approver = admin(&stand.harness, "approver").await;
    (stand, approver)
}

async fn served(harness: &Harness, kind: StoredKind, name: &str) -> Service {
    harness
        .store
        .services()
        .serving(kind, name)
        .await
        .unwrap()
        .remove(0)
}

async fn preview(harness: &Harness, who: &Admin, body: &Value) -> crate::support::Reply {
    post(harness, "/v1/admin/access/preview", who, body).await
}

#[tokio::test]
async fn who_has_access_lists_allows_and_denies_for_services_nodes_and_previews() {
    bounded(async {
        let (stand, approver) = stand().await;
        let harness = &stand.harness;
        let lk = served(harness, StoredKind::Postgres, "lk").await;

        let access = get(
            harness,
            &format!("/v1/admin/services/{}/access", lk.id),
            &approver,
        )
        .await;
        assert_eq!(access.status, StatusCode::OK, "{}", access.text());
        let access = access.json();
        assert_eq!(access["kind"], "postgres");
        assert_eq!(access["labels"], json!({"env": "prod"}));
        assert_eq!(
            access["allows"],
            json!([{"role": "ops", "users": [], "groups": ["ops"], "admin": [],
                "db_users": ["app", "{username}"], "db_names": ["*"]}])
        );
        assert_eq!(
            access["denies"],
            json!([{"role": "contractors", "users": [], "groups": ["contractors"],
                "db_users": ["postgres"], "db_names": ["*"]}])
        );
        assert_eq!(access["policy_hash"].as_str().unwrap().len(), 64);

        let same = preview(
            harness,
            &approver,
            &json!({"kind": "postgres", "name": "lk", "labels": {"env": "prod"}}),
        )
        .await;
        assert_eq!(same.status, StatusCode::OK, "{}", same.text());
        assert_eq!(same.json()["allows"], access["allows"]);
        assert_eq!(same.json()["denies"], access["denies"]);
        let elsewhere = preview(
            harness,
            &approver,
            &json!({"kind": "postgres", "name": "lk", "labels": {"env": "dev"}}),
        )
        .await
        .json();
        assert_eq!(
            (elsewhere["allows"].clone(), elsewhere["denies"].clone()),
            (json!([]), json!([]))
        );
        let server = preview(
            harness,
            &approver,
            &json!({"kind": "server", "name": "web-01", "labels": {"env": "prod"}}),
        )
        .await
        .json();
        assert_eq!(server["allows"][0]["logins"], json!(["deploy"]));
        assert_eq!(server["denies"][0]["logins"], json!(["root"]));

        let node = get(
            harness,
            &format!("/v1/admin/nodes/{}/access", stand.node_id),
            &approver,
        )
        .await;
        assert_eq!(node.status, StatusCode::OK, "{}", node.text());
        assert_eq!(node.json()["roles"][0]["logins"], json!(["deploy"]));
        assert_eq!(
            node.json()["denies"],
            json!([{"role": "contractors", "users": [], "groups": ["contractors"],
                "logins": ["root"]}])
        );

        let many: serde_json::Map<String, Value> = (0..17)
            .map(|index| (format!("k{index}"), json!("v")))
            .collect();
        for (body, code) in [
            (json!({"kind": "node", "name": "web-01"}), "invalid_kind"),
            (json!({"kind": "tcp", "name": "Web 01"}), "invalid_name"),
            (
                json!({"kind": "tcp", "name": "web-01", "labels": {"name": "x"}}),
                "invalid_labels",
            ),
            (
                json!({"kind": "tcp", "name": "web-01", "labels": many}),
                "invalid_labels",
            ),
        ] {
            let reply = preview(harness, &approver, &body).await;
            assert_eq!(
                (reply.status, reply.error_code()),
                (StatusCode::UNPROCESSABLE_ENTITY, code.to_owned()),
                "{body}"
            );
        }
        let unknown = preview(
            harness,
            &approver,
            &json!({"kind": "tcp", "name": "a", "user": "x"}),
        )
        .await;
        assert_eq!(unknown.status, StatusCode::BAD_REQUEST);

        let removed = call(
            harness,
            Method::DELETE,
            &format!("/v1/admin/services/{}", lk.id),
            Some(&approver),
            Csrf::Valid,
            None,
        )
        .await;
        assert_eq!(removed.status, StatusCode::OK, "{}", removed.text());
        let gone = get(
            harness,
            &format!("/v1/admin/services/{}/access", lk.id),
            &approver,
        )
        .await;
        assert_eq!(gone.status, StatusCode::NOT_FOUND);
    })
    .await;
}

#[tokio::test]
async fn a_service_page_shows_its_revisions_its_sessions_and_the_pending_counts() {
    bounded(async {
        let (stand, approver) = stand().await;
        let harness = &stand.harness;
        let pending = get(harness, "/v1/admin/pending", &approver).await;
        assert_eq!(pending.json(), json!({"enrolments": 0, "services": 0}));

        let metrics = served(harness, StoredKind::Tcp, "metrics").await;
        let mut changed = tcp_service("metrics");
        changed["labels"]["tier"] = json!("gold");
        announce(
            harness,
            &stand.node_id,
            &[
                tcp_service("grafana"),
                changed,
                tcp_service("shared"),
                db_service("shared"),
                db_service("lk"),
                kube_service("prod-eu"),
            ],
        )
        .await;
        harness.enroll("web-09").await;
        assert_eq!(
            get(harness, "/v1/admin/pending", &approver).await.json(),
            json!({"enrolments": 1, "services": 1})
        );

        let waiting = pending_id(harness, &stand.node_id, "tcp", "metrics").await;
        let history = get(
            harness,
            &format!("/v1/admin/services/{}/revisions", metrics.id),
            &approver,
        )
        .await;
        assert_eq!(history.status, StatusCode::OK, "{}", history.text());
        let revisions = history.json()["revisions"].clone();
        assert_eq!(revisions[0]["id"], waiting.as_str());
        assert_eq!(
            (
                revisions[0]["revision"].clone(),
                revisions[0]["state"].clone()
            ),
            (json!(2), json!("pending"))
        );
        assert_eq!(
            revisions[0]["labels"],
            json!({"team": "ops", "tier": "gold"})
        );
        assert_eq!(revisions[0]["decided_by"], Value::Null);
        assert_eq!(revisions[1]["state"], "approved");
        assert_eq!(revisions[1]["decided_by"], "cli:tester");
        assert_eq!(revisions[1]["address_hint"], "10.0.0.5:3000");
        assert_eq!(revisions[1]["settings"], json!({"idle_timeout_secs": 3600}));

        let rejected = post(
            harness,
            &format!("/v1/admin/services/{waiting}/reject"),
            &approver,
            &json!({}),
        )
        .await;
        assert_eq!(rejected.status, StatusCode::OK, "{}", rejected.text());
        let after = get(
            harness,
            &format!("/v1/admin/services/{waiting}/revisions"),
            &approver,
        )
        .await
        .json();
        let states: Vec<&str> = after["revisions"]
            .as_array()
            .unwrap()
            .iter()
            .map(|revision| revision["state"].as_str().unwrap())
            .collect();
        assert_eq!(states, ["rejected", "approved"]);
        assert_eq!(after["revisions"][0]["decided_by"], Value::Null);
        assert_eq!(after["revisions"][0]["closed_by"], approver.actor());
        assert!(after["revisions"][0]["closed_at"].is_i64());
        assert_eq!(after["revisions"][0]["outcome"], "rejected");
        assert_eq!(after["revisions"][1]["decided_by"], "cli:tester");
        assert_eq!(after["revisions"][1]["closed_by"], Value::Null);
        assert_eq!(after["revisions"][1]["outcome"], Value::Null);

        let lk = served(harness, StoredKind::Postgres, "lk").await;
        let holder = person(harness, "dora", &["ops"]).await;
        let session_id = open(&stand, &holder, ServiceKind::Postgres, "lk").await;
        let detail = get(harness, &format!("/v1/admin/services/{}", lk.id), &approver).await;
        assert_eq!(detail.status, StatusCode::OK, "{}", detail.text());
        let detail = detail.json();
        assert_eq!(detail["kind"], "postgres");
        assert_eq!(detail["node"]["name"], "svc-01");
        assert_eq!(detail["address_hint"], "127.0.0.1:5432");
        assert_eq!(detail["sessions"], json!({"open": 1, "last_24h": 1}));

        let reader = admin(harness, "reader").await;
        let sessions = get(
            harness,
            &format!("/v1/admin/sessions?kind=db&service_id={}", lk.id),
            &reader,
        )
        .await
        .json();
        let listed = &sessions["sessions"];
        assert_eq!(listed.as_array().unwrap().len(), 1);
        assert_eq!(listed[0]["id"], session_id.as_str());
        assert_eq!(listed[0]["kind"], "db");
        assert_eq!(listed[0]["service"], "lk");
        assert_eq!(listed[0]["service_id"], lk.id.as_str());
        assert_eq!(
            (listed[0]["db_user"].clone(), listed[0]["db_name"].clone()),
            (json!("app"), json!("main"))
        );
        let none = get(
            harness,
            &format!("/v1/admin/sessions?kind=tcp&service_id={}", lk.id),
            &reader,
        )
        .await
        .json();
        assert_eq!(none["sessions"], json!([]));
        let bad = get(harness, "/v1/admin/sessions?kind=postgres", &reader).await;
        assert_eq!(bad.status, StatusCode::UNPROCESSABLE_ENTITY);
    })
    .await;
}

fn pem_blocks(text: &str) -> Vec<Vec<u8>> {
    text.split("-----END CERTIFICATE-----")
        .filter_map(|block| block.split("-----BEGIN CERTIFICATE-----\n").nth(1))
        .map(|body| STANDARD.decode(body.replace('\n', "")).unwrap())
        .collect()
}

#[tokio::test]
async fn the_add_config_pin_is_the_cli_one_and_the_db_client_roots_are_exported_as_pem() {
    bounded(async {
        let (stand, approver) = stand().await;
        let harness = &stand.harness;
        let bob = admin(harness, "bob").await;
        let config = get(harness, "/v1/web/add-config", &bob).await;
        assert_eq!(config.status, StatusCode::OK, "{}", config.text());
        assert_eq!(
            config.json(),
            json!({
                "server": PUBLIC_ORIGIN,
                "ca_pin": format!("sha256:{}", sha256_hex_of_bytes(&harness.root_der)),
                "services_domain": DOMAIN,
                "apt_repo": null,
            })
        );
        assert_eq!(
            harness.control.internal_root_der(),
            harness.root_der.as_slice()
        );

        let exported = get(harness, "/v1/admin/ca/db-client.pem", &approver).await;
        assert_eq!(exported.status, StatusCode::OK);
        assert_eq!(exported.headers["content-type"], "application/x-pem-file");
        let roots: Vec<Vec<u8>> = harness
            .control
            .db_client()
            .unwrap()
            .roots
            .iter()
            .map(|root| root.certificate_der.clone())
            .collect();
        assert!(!roots.is_empty());
        assert_eq!(pem_blocks(&exported.text()), roots);
        let refused = get(harness, "/v1/admin/ca/db-client.pem", &bob).await;
        assert_eq!(refused.status, StatusCode::FORBIDDEN);

        let plain = web_harness(&[]).await;
        let plain_admin = admin(&plain, "approver").await;
        let missing = get(&plain, "/v1/admin/ca/db-client.pem", &plain_admin).await;
        assert_eq!(missing.status, StatusCode::NOT_FOUND);
        let bare = get(&plain, "/v1/web/add-config", &plain_admin).await.json();
        assert_eq!(bare["services_domain"], Value::Null);
    })
    .await;
}

#[tokio::test]
async fn every_root_of_a_rotated_db_client_slot_is_exported() {
    bounded(async {
        let (stand, approver) = stand().await;
        let harness = &stand.harness;
        let mut slot =
            ClientCa::load(&harness.ca_root, CaKind::DbClient, &harness.identity).unwrap();
        let active = slot.roots[0].certificate_der.clone();
        for (role, der) in [
            (KeyRole::Next, harness.root_der.clone()),
            (KeyRole::Previous, vec![0x30, 0x03, 0x02, 0x01, 0x07]),
        ] {
            slot.roots.push(TrustedRoot {
                role,
                fingerprint: format!("{role:?}"),
                certificate_der: der,
                not_before: SystemTime::UNIX_EPOCH,
                not_after: SystemTime::UNIX_EPOCH,
            });
        }
        harness.control.replace_db_client(slot).unwrap();
        let exported = get(harness, "/v1/admin/ca/db-client.pem", &approver).await;
        assert_eq!(exported.status, StatusCode::OK);
        assert_eq!(
            pem_blocks(&exported.text()),
            [
                active,
                harness.root_der.clone(),
                vec![0x30, 0x03, 0x02, 0x01, 0x07]
            ]
        );
    })
    .await;
}
