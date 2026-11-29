use std::future::Future;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{Method, Request, StatusCode, header};
use jaunt_control::{
    GateLink, GateRefusal, GateRequest, KubeGateLink, KubeGateRefusal, KubeGateRequest,
    KubeTerminalGate, TerminalGate, WebTerminalSettings,
};
use jaunt_proto::{BoxFuture, LocateServiceRequest, ServiceKind};
use jaunt_store::{ServiceApproval, ServiceApproveOutcome};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::sync::Semaphore;
use tokio_rustls::TlsAcceptor;
use tokio_rustls::server::TlsStream;
use tokio_util::sync::CancellationToken;

use crate::audit::{Captured, start_recording, take_recording};
use crate::issuance_support::DOMAIN;
use crate::kube_agent_support::{AgentTls, agent_config, agent_tls, foreign_authority, kube_host};
use crate::service_support::{KUBE, OPS_ROLE, Stand, announce, pending_id, web_stand};
use crate::session_support::{plane, user};
use crate::support::{APPROVER, Harness, PUBLIC_ORIGIN, Reply as Answer, send};
use crate::web_support::{Admin, Csrf, call};

const CLUSTERS: &str = "/v1/web/kube/clusters";
const NAMESPACES: &str = "/v1/web/kube/namespaces";
const PODS: &str = "/v1/web/kube/pods";
const VERSION_PATH: &str = "/version";
const NAMESPACES_PATH: &str = "/api/v1/namespaces?limit=500";
const PODS_PATH: &str =
    "/api/v1/namespaces/team-a/pods?limit=200&fieldSelector=status.phase%3DRunning";
const MARKER: &str = "k8a3-marker-5d1f0c";
const VIEW_ROLE: &str = "apiVersion: jaunt/v1\nkind: Role\nmetadata: { name: view }\nspec:\n  \
    members: { groups: [view] }\n  kubernetes: { clusters: { env: [prod] }, recordExec: false }\n";
const DEV_ROLE: &str = "apiVersion: jaunt/v1\nkind: Role\nmetadata: { name: dev }\nspec:\n  \
    members: { groups: [dev] }\n  kubernetes: { clusters: { env: [dev] } }\n";
const DEPLOY_ROLE: &str = "apiVersion: jaunt/v1\nkind: Role\nmetadata: { name: deploy }\nspec:\n  \
    members: { groups: [deploy] }\n  kubernetes: { clusters: { env: [prod] }, users: [app, \"{username}\"] }\n";

#[derive(Clone)]
enum Reply {
    Json(u16, String),
    With(u16, &'static str, String),
    Chunked(usize),
    Declared(usize),
    Partial(&'static [u8]),
    Drop,
    Hang,
}

type Script = Arc<dyn Fn(&str) -> Reply + Send + Sync>;

#[derive(Debug, Clone)]
struct Asked {
    path: String,
    headers: Vec<(String, String)>,
}

impl Asked {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.as_str())
    }
}

struct Api {
    acceptor: TlsAcceptor,
    script: Script,
    held: Option<Arc<Semaphore>>,
    refusal: KubeGateRefusal,
    refusals: AtomicUsize,
    connects: AtomicUsize,
    asked: Arc<Mutex<Vec<Asked>>>,
    addresses: Mutex<Vec<SocketAddr>>,
    tokens: Mutex<Vec<CancellationToken>>,
    closings: Arc<Mutex<Vec<bool>>>,
    ended: Arc<AtomicUsize>,
}

struct Ended(Arc<AtomicUsize>);

impl Drop for Ended {
    fn drop(&mut self) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

impl Api {
    fn asked(&self) -> Vec<Asked> {
        self.asked.lock().unwrap().clone()
    }

    fn connects(&self) -> usize {
        self.connects.load(Ordering::SeqCst)
    }

    fn token(&self, index: usize) -> CancellationToken {
        self.tokens.lock().unwrap()[index].clone()
    }

    fn closings(&self) -> Vec<bool> {
        self.closings.lock().unwrap().clone()
    }

    fn ended(&self) -> usize {
        self.ended.load(Ordering::SeqCst)
    }
}

async fn eventually(what: &str, check: impl Fn() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(60);
    while !check() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

async fn read_head(tls: &mut TlsStream<DuplexStream>) -> Result<Asked, bool> {
    let mut head = Vec::new();
    let mut byte = [0_u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        match tls.read(&mut byte).await {
            Ok(0) => return Err(head.is_empty()),
            Ok(_) if head.len() < 64 * 1024 => head.push(byte[0]),
            _ => return Err(false),
        }
    }
    parse_head(head).ok_or(false)
}

fn parse_head(head: Vec<u8>) -> Option<Asked> {
    let text = String::from_utf8(head).ok()?;
    let mut lines = text.split("\r\n");
    let path = lines.next()?.split(' ').nth(1)?.to_owned();
    let headers = lines
        .filter_map(|line| line.split_once(':'))
        .map(|(key, value)| (key.trim().to_ascii_lowercase(), value.trim().to_owned()))
        .collect();
    Some(Asked { path, headers })
}

async fn until_closed(tls: &mut TlsStream<DuplexStream>) {
    let mut sink = [0_u8; 1024];
    while matches!(tls.read(&mut sink).await, Ok(read) if read > 0) {}
}

async fn closed_cleanly(tls: &mut TlsStream<DuplexStream>) -> bool {
    let mut sink = [0_u8; 1024];
    loop {
        match tls.read(&mut sink).await {
            Ok(0) => return true,
            Ok(_) => {}
            Err(_) => return false,
        }
    }
}

async fn respond(tls: &mut TlsStream<DuplexStream>, status: u16, extra: &str, body: &str) -> bool {
    let head = format!(
        "HTTP/1.1 {status} Answer\r\nContent-Type: application/json\r\n{extra}Content-Length: {}\r\n\r\n",
        body.len()
    );
    tls.write_all(head.as_bytes()).await.is_ok() && tls.write_all(body.as_bytes()).await.is_ok()
}

struct Observed {
    asked: Arc<Mutex<Vec<Asked>>>,
    closings: Arc<Mutex<Vec<bool>>>,
}

async fn answer(
    acceptor: TlsAcceptor,
    far: DuplexStream,
    script: Script,
    held: Option<Arc<Semaphore>>,
    observed: Observed,
) {
    let Ok(mut tls) = acceptor.accept(far).await else {
        return;
    };
    loop {
        let request = match read_head(&mut tls).await {
            Ok(request) => request,
            Err(clean) => {
                if clean {
                    observed.closings.lock().unwrap().push(true);
                }
                return;
            }
        };
        let mut close = request.header("connection") == Some("close");
        let reply = script(&request.path);
        observed.asked.lock().unwrap().push(request);
        if let Some(held) = &held {
            drop(held.acquire().await.unwrap());
        }
        match reply {
            Reply::Json(status, body) => {
                if !respond(&mut tls, status, "", &body).await {
                    return;
                }
            }
            Reply::With(status, extra, body) => {
                close |= extra.contains("Connection: close");
                if !respond(&mut tls, status, extra, &body).await {
                    return;
                }
            }
            Reply::Chunked(total) => {
                let chunk = vec![b' '; 64 * 1024];
                let mut sent = 0;
                let head = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n";
                if tls.write_all(head.as_bytes()).await.is_err() {
                    return;
                }
                while sent < total {
                    let framed = [
                        format!("{:x}\r\n", chunk.len()).as_bytes(),
                        chunk.as_slice(),
                        b"\r\n",
                    ]
                    .concat();
                    if tls.write_all(&framed).await.is_err() {
                        return;
                    }
                    sent += chunk.len();
                }
                drop(tls.write_all(b"0\r\n\r\n").await);
                until_closed(&mut tls).await;
                return;
            }
            Reply::Declared(length) => {
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {length}\r\n\r\n"
                );
                drop(tls.write_all(head.as_bytes()).await);
                until_closed(&mut tls).await;
                return;
            }
            Reply::Partial(bytes) => {
                drop(tls.write_all(bytes).await);
                drop(tls.flush().await);
                return;
            }
            Reply::Drop => return,
            Reply::Hang => std::future::pending::<()>().await,
        }
        if close {
            drop(tls.shutdown().await);
            let clean = closed_cleanly(&mut tls).await;
            observed.closings.lock().unwrap().push(clean);
            return;
        }
    }
}

impl KubeTerminalGate for Api {
    fn services_domain(&self) -> String {
        DOMAIN.to_owned()
    }

    fn connect(
        &self,
        request: KubeGateRequest,
    ) -> BoxFuture<'_, Result<KubeGateLink, KubeGateRefusal>> {
        let count = self.connects.fetch_add(1, Ordering::SeqCst);
        self.tokens.lock().unwrap().push(request.shutdown.clone());
        self.addresses.lock().unwrap().push(request.client_addr);
        let refused = self
            .refusals
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |left| {
                left.checked_sub(1)
            })
            .is_ok();
        if refused {
            let refusal = self.refusal;
            return Box::pin(async move { Err(refusal) });
        }
        let (near, far) = tokio::io::duplex(64 * 1024);
        let ended = Ended(Arc::clone(&self.ended));
        let serve = answer(
            self.acceptor.clone(),
            far,
            Arc::clone(&self.script),
            self.held.clone(),
            Observed {
                asked: Arc::clone(&self.asked),
                closings: Arc::clone(&self.closings),
            },
        );
        Box::pin(async move {
            Ok(KubeGateLink {
                stream: Box::new(near),
                session_id: format!("k-{:032x}", 0xbb00 + count),
                serve: Box::pin(async move {
                    let _ended = ended;
                    serve.await;
                }),
            })
        })
    }
}

struct NoNodes;

impl TerminalGate for NoNodes {
    fn host_name(&self) -> String {
        "gate.jaunt.test".to_owned()
    }

    fn connect(&self, _request: GateRequest) -> Result<GateLink, GateRefusal> {
        Err(GateRefusal::Busy)
    }
}

fn version(minor: &str) -> Reply {
    Reply::Json(
        200,
        json!({ "major": "1", "minor": minor, "gitVersion": "v1.31.0" }).to_string(),
    )
}

fn namespaces_body() -> String {
    json!({
        "kind": "NamespaceList",
        "metadata": { "resourceVersion": "7" },
        "items": [
            { "metadata": { "name": "team-a", "labels": { "owner": MARKER }, "annotations": { "note": MARKER } } },
            { "metadata": { "name": "default" } },
            { "metadata": { "name": "Bad\u{7}Name" } }
        ]
    })
    .to_string()
}

fn pods_body() -> String {
    json!({
        "kind": "PodList",
        "metadata": {},
        "items": [{
            "metadata": {
                "name": "api-7c9d8f-x2kq",
                "labels": { "app": MARKER },
                "annotations": { "secret": MARKER }
            },
            "spec": {
                "initContainers": [{ "name": "migrate", "env": [{ "name": "TOKEN", "value": MARKER }] }],
                "containers": [
                    { "name": "app", "image": "registry/app", "env": [{ "name": "TOKEN", "value": MARKER }] },
                    { "name": "sidecar" }
                ]
            },
            "status": { "phase": "Running", "message": MARKER, "containerStatuses": [
                { "name": "app", "state": { "running": { "startedAt": "2026-11-29T10:00:00Z" } } },
                { "name": "sidecar", "state": { "waiting": { "reason": MARKER } } }
            ] }
        }, {
            "metadata": { "name": "../../etc/passwd" },
            "spec": { "containers": [{ "name": "app" }] }
        }]
    })
    .to_string()
}

fn cluster_api(path: &str) -> Reply {
    match path {
        VERSION_PATH => version("31"),
        NAMESPACES_PATH => Reply::Json(200, namespaces_body()),
        PODS_PATH => Reply::Json(200, pods_body()),
        _ => Reply::Json(404, "{}".to_owned()),
    }
}

struct Picker {
    stand: Stand,
    alice: Admin,
}

impl Picker {
    fn harness(&self) -> &Harness {
        &self.stand.harness
    }
}

async fn person(harness: &Harness, subject: &str, groups: &[&str]) -> Admin {
    let user_id = user(harness, subject, groups).await;
    let opened = harness.control.open_web_session(&user_id).await.unwrap();
    Admin {
        user_id,
        cookie: opened.cookie,
        csrf: opened.csrf_token,
    }
}

async fn picker() -> Picker {
    let stand = web_stand(&[
        OPS_ROLE.to_owned(),
        DEPLOY_ROLE.to_owned(),
        VIEW_ROLE.to_owned(),
        DEV_ROLE.to_owned(),
    ])
    .await;
    stand
        .harness
        .control
        .install_web_terminal(Arc::new(NoNodes), WebTerminalSettings::default());
    let alice = person(&stand.harness, "alice", &["ops"]).await;
    Picker { stand, alice }
}

struct ApiSpec<'a> {
    tls: AgentTls<'a>,
    script: Script,
    held: Option<Arc<Semaphore>>,
    refusal: KubeGateRefusal,
    refusals: usize,
}

fn api_spec<'a>() -> ApiSpec<'a> {
    ApiSpec {
        tls: agent_tls(),
        script: Arc::new(cluster_api),
        held: None,
        refusal: KubeGateRefusal::NodeNotConnected,
        refusals: 0,
    }
}

fn install(harness: &Harness, spec: ApiSpec<'_>) -> Arc<Api> {
    let api = Arc::new(Api {
        acceptor: TlsAcceptor::from(Arc::new(agent_config(harness, spec.tls))),
        script: spec.script,
        held: spec.held,
        refusal: spec.refusal,
        refusals: AtomicUsize::new(spec.refusals),
        connects: AtomicUsize::new(0),
        asked: Arc::new(Mutex::new(Vec::new())),
        addresses: Mutex::new(Vec::new()),
        tokens: Mutex::new(Vec::new()),
        closings: Arc::new(Mutex::new(Vec::new())),
        ended: Arc::new(AtomicUsize::new(0)),
    });
    harness.control.install_kube_terminal_gate(api.clone());
    api
}

fn scripted(harness: &Harness, script: impl Fn(&str) -> Reply + Send + Sync + 'static) -> Arc<Api> {
    install(
        harness,
        ApiSpec {
            script: Arc::new(script),
            ..api_spec()
        },
    )
}

fn listing(person: &Admin, path: &str, body: &Value) -> Request<Body> {
    Request::builder()
        .method(Method::POST)
        .uri(path)
        .header(header::COOKIE, &person.cookie)
        .header("x-jaunt-csrf", &person.csrf)
        .header(header::ORIGIN, PUBLIC_ORIGIN)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(serde_json::to_vec(body).unwrap()))
        .unwrap()
}

async fn list(harness: &Harness, person: &Admin, path: &str, body: &Value) -> Answer {
    send(harness.router.clone(), listing(person, path, body)).await
}

fn spawn_list(
    harness: &Harness,
    person: &Admin,
    path: &str,
    body: &Value,
) -> tokio::task::JoinHandle<Answer> {
    tokio::spawn(send(harness.router.clone(), listing(person, path, body)))
}

fn audit_named<'a>(recorded: &'a [Captured], name: &str) -> Vec<&'a Captured> {
    recorded
        .iter()
        .filter(|event| event.get("event").is_some_and(|event| event == name))
        .collect()
}

async fn serials(harness: &Harness) -> i64 {
    harness
        .store
        .certificates()
        .allocate_serial()
        .await
        .unwrap()
}

async fn within<T>(future: impl Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(60), future)
        .await
        .expect("the listing ignored its bound")
}

#[tokio::test]
async fn the_picker_lists_the_clusters_policy_allows_with_users_and_recording() {
    let picker = picker().await;
    let harness = picker.harness();
    let api = install(harness, api_spec());
    let dave = person(harness, "dave", &["deploy"]).await;
    let carol = person(harness, "carol", &[]).await;
    let erin = person(harness, "erin", &["view"]).await;
    let mut seen = Vec::new();
    for who in [&picker.alice, &dave, &erin, &carol] {
        let reply = call(harness, Method::GET, CLUSTERS, Some(who), Csrf::Valid, None).await;
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.text());
        seen.push(reply.json());
    }
    let cluster = |users: Value, recording: &str| {
        json!([{ "cluster": KUBE, "labels": { "env": "prod" }, "connected": true,
                 "users": users, "recording": recording }])
    };
    assert_eq!(
        seen,
        [
            cluster(json!(["alice@example.com"]), "full"),
            cluster(json!(["app", "dave"]), "output"),
            cluster(json!(["erin@example.com"]), "off"),
            json!([]),
        ]
    );
    picker.stand.presence.disconnect(&picker.stand.node_id);
    let away = call(
        harness,
        Method::GET,
        CLUSTERS,
        Some(&picker.alice),
        Csrf::Valid,
        None,
    )
    .await;
    assert_eq!(away.json()[0]["connected"], false);
    assert_eq!(api.connects(), 0);
}

#[tokio::test]
async fn namespaces_are_read_as_the_user_with_the_version_on_one_connection() {
    let picker = picker().await;
    let harness = picker.harness();
    let api = install(harness, api_spec());
    let reply = list(
        harness,
        &picker.alice,
        NAMESPACES,
        &json!({ "cluster": KUBE }),
    )
    .await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.text());
    assert_eq!(
        reply.json(),
        json!({ "exec_supported": true, "namespaces": ["default", "team-a"], "truncated": false })
    );
    assert_eq!(api.connects(), 1);
    let asked = api.asked();
    assert_eq!(
        asked
            .iter()
            .map(|asked| asked.path.as_str())
            .collect::<Vec<_>>(),
        [NAMESPACES_PATH, VERSION_PATH]
    );
    for request in &asked {
        assert_eq!(request.header("host"), Some(kube_host().as_str()));
        assert!(
            request
                .header("user-agent")
                .is_some_and(|agent| agent.starts_with("jaunt-web/"))
        );
        for absent in [
            "authorization",
            "origin",
            "cookie",
            "impersonate-group",
            "impersonate-user",
        ] {
            assert_eq!(request.header(absent), None, "{absent}");
        }
    }
    assert_eq!(asked[0].header("connection"), None);
    assert_eq!(asked[1].header("connection"), Some("close"));
    eventually("the gate side to end", || api.ended() == 1).await;
    assert_eq!(api.closings(), [true]);
}

#[tokio::test]
async fn pods_show_only_names_and_container_states_and_nothing_else_leaves_the_server() {
    let picker = picker().await;
    let harness = picker.harness();
    let api = install(harness, api_spec());
    start_recording();
    let reply = list(
        harness,
        &picker.alice,
        PODS,
        &json!({ "cluster": KUBE, "namespace": "team-a" }),
    )
    .await;
    let namespaces = list(
        harness,
        &picker.alice,
        NAMESPACES,
        &json!({ "cluster": KUBE }),
    )
    .await;
    let recorded = take_recording();
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.text());
    assert_eq!(
        reply.json(),
        json!({ "pods": [{ "name": "api-7c9d8f-x2kq", "containers": [
            { "name": "app", "running": true }, { "name": "sidecar", "running": false }
        ] }], "truncated": false })
    );
    assert_eq!(api.asked()[0].path, PODS_PATH);
    assert_eq!(api.asked()[0].header("connection"), Some("close"));
    for text in [reply.text(), namespaces.text()] {
        assert!(!text.contains(MARKER), "{text}");
    }
    assert!(!audit_named(&recorded, "cert.x509.issued").is_empty());
    assert!(audit_named(&recorded, "terminal.kube.denied").is_empty());
    for event in &recorded {
        for value in event.values() {
            assert!(!value.contains(MARKER), "{event:?}");
        }
    }
}

#[tokio::test]
async fn a_policy_denial_answers_before_any_certificate_is_issued() {
    let picker = picker().await;
    let harness = picker.harness();
    let api = install(harness, api_spec());
    let carol = person(harness, "carol", &[]).await;
    let before = serials(harness).await;
    let issued = harness.control.web_terminal_certificates().len();
    start_recording();
    let namespaces = list(harness, &carol, NAMESPACES, &json!({ "cluster": KUBE })).await;
    let pods = list(
        harness,
        &carol,
        PODS,
        &json!({ "cluster": KUBE, "namespace": "team-a" }),
    )
    .await;
    let recorded = take_recording();
    for reply in [&namespaces, &pods] {
        assert_eq!(reply.status, StatusCode::FORBIDDEN, "{}", reply.text());
        assert_eq!(reply.error_code(), "denied");
        assert!(
            reply.json()["ref"]
                .as_str()
                .is_some_and(|reference| reference.starts_with("D-"))
        );
    }
    assert_eq!(serials(harness).await, before + 1);
    assert_eq!(harness.control.web_terminal_certificates().len(), issued);
    assert_eq!(api.connects(), 0);
    let denials = audit_named(&recorded, "terminal.kube.denied");
    assert_eq!(denials.len(), 2, "{recorded:?}");
    assert_eq!(denials[1]["reason"], "denied");
    assert_eq!(denials[1]["phase"], "list");
    assert_eq!(denials[1]["cluster"], KUBE);
    assert_eq!(denials[1]["namespace"], "team-a");
    assert_eq!(denials[0]["user_id"], carol.user_id);
    assert_eq!(pods.json()["ref"], denials[1]["ref"].as_str());
}

#[tokio::test]
async fn an_unknown_cluster_is_denied_like_a_forbidden_one_and_only_an_allowed_cluster_whose_agent_is_away_is_unavailable()
 {
    let picker = picker().await;
    let harness = picker.harness();
    let api = install(harness, api_spec());
    let carol = person(harness, "carol", &[]).await;
    start_recording();
    let unknown = list(
        harness,
        &picker.alice,
        NAMESPACES,
        &json!({ "cluster": "nope" }),
    )
    .await;
    let forbidden = list(harness, &carol, NAMESPACES, &json!({ "cluster": KUBE })).await;
    let recorded = take_recording();
    for reply in [&unknown, &forbidden] {
        assert_eq!(reply.status, StatusCode::FORBIDDEN, "{}", reply.text());
        assert_eq!(reply.error_code(), "denied");
        let mut keys: Vec<String> = reply.json().as_object().unwrap().keys().cloned().collect();
        keys.sort();
        assert_eq!(keys, ["error", "ref"]);
    }
    let reasons: Vec<&str> = audit_named(&recorded, "terminal.kube.denied")
        .iter()
        .map(|event| event["reason"].as_str())
        .collect();
    assert_eq!(reasons, ["denied", "denied"]);
    picker.stand.presence.disconnect(&picker.stand.node_id);
    let away = list(
        harness,
        &picker.alice,
        NAMESPACES,
        &json!({ "cluster": KUBE }),
    )
    .await;
    assert_eq!(
        away.status,
        StatusCode::SERVICE_UNAVAILABLE,
        "{}",
        away.text()
    );
    assert_eq!(away.json(), json!({ "error": "unavailable" }));
    let away_and_forbidden = list(harness, &carol, NAMESPACES, &json!({ "cluster": KUBE })).await;
    assert_eq!(away_and_forbidden.status, StatusCode::FORBIDDEN);
    assert_eq!(api.connects(), 0);
}

#[tokio::test]
async fn a_listing_the_cluster_forbids_is_null() {
    let picker = picker().await;
    let harness = picker.harness();
    scripted(harness, |path| match path {
        VERSION_PATH => version("29"),
        _ => Reply::Json(
            403,
            json!({ "kind": "Status", "message": MARKER }).to_string(),
        ),
    });
    let namespaces = list(
        harness,
        &picker.alice,
        NAMESPACES,
        &json!({ "cluster": KUBE }),
    )
    .await;
    let pods = list(
        harness,
        &picker.alice,
        PODS,
        &json!({ "cluster": KUBE, "namespace": "team-a" }),
    )
    .await;
    assert_eq!(
        namespaces.json(),
        json!({ "exec_supported": false, "namespaces": null, "truncated": false })
    );
    assert_eq!(pods.json(), json!({ "pods": null, "truncated": false }));
}

#[tokio::test]
async fn answers_over_the_byte_caps_are_too_large_and_a_continue_token_is_truncated() {
    let picker = picker().await;
    let harness = picker.harness();
    scripted(harness, |path| match path {
        VERSION_PATH => version("30+"),
        NAMESPACES_PATH => Reply::Chunked(2 * 1024 * 1024 + 64 * 1024),
        _ => Reply::Declared(4 * 1024 * 1024 + 1),
    });
    let namespaces = list(
        harness,
        &picker.alice,
        NAMESPACES,
        &json!({ "cluster": KUBE }),
    )
    .await;
    let pods = list(
        harness,
        &picker.alice,
        PODS,
        &json!({ "cluster": KUBE, "namespace": "team-a" }),
    )
    .await;
    assert_eq!(
        namespaces.json(),
        json!({ "exec_supported": false, "namespaces": null, "truncated": false, "too_large": true })
    );
    assert_eq!(
        pods.json(),
        json!({ "pods": null, "truncated": false, "too_large": true })
    );

    scripted(harness, |path| {
        match path {
        VERSION_PATH => version("31"),
        _ => Reply::Json(
            200,
            json!({ "metadata": { "continue": "next" }, "items": [{ "metadata": { "name": "default" } }] })
                .to_string(),
        ),
    }
    });
    let continued = list(
        harness,
        &picker.alice,
        NAMESPACES,
        &json!({ "cluster": KUBE }),
    )
    .await;
    assert_eq!(
        continued.json(),
        json!({ "exec_supported": true, "namespaces": ["default"], "truncated": true })
    );
}

#[tokio::test]
async fn a_listing_that_outlives_its_bound_is_unavailable_and_a_hung_agent_does_not_hold_the_answer()
 {
    let picker = picker().await;
    let harness = picker.harness();
    harness
        .control
        .set_web_kube_listing_timeout(Duration::from_millis(300));
    let api = scripted(harness, |_| Reply::Hang);
    let started = Instant::now();
    let reply = within(list(
        harness,
        &picker.alice,
        NAMESPACES,
        &json!({ "cluster": KUBE }),
    ))
    .await;
    assert_eq!(reply.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(reply.text(), r#"{"error":"unavailable"}"#);
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "{:?}",
        started.elapsed()
    );
    assert!(api.token(0).is_cancelled());
    eventually("the gate side to end", || api.ended() == 1).await;
    assert!(api.closings().is_empty());
}

#[tokio::test]
async fn a_dropped_request_or_a_shutdown_ends_the_connection_to_the_cluster() {
    let picker = picker().await;
    let harness = picker.harness();
    let api = scripted(harness, |_| Reply::Hang);
    let body = json!({ "cluster": KUBE });
    let dropped = spawn_list(harness, &picker.alice, NAMESPACES, &body);
    eventually("the first request", || api.asked().len() == 1).await;
    dropped.abort();
    eventually("the dropped listing to cancel the gate side", || {
        api.token(0).is_cancelled()
    })
    .await;
    eventually("the gate side to end", || api.ended() == 1).await;

    let running = spawn_list(harness, &picker.alice, NAMESPACES, &body);
    eventually("the second request", || api.asked().len() == 2).await;
    harness.control.close_web_terminals(Duration::ZERO).await;
    let reply = within(running).await.unwrap();
    assert_eq!(reply.status, StatusCode::SERVICE_UNAVAILABLE);
    assert!(api.token(1).is_cancelled());
}

#[tokio::test]
async fn two_listings_per_user_and_sixteen_in_all_run_at_once() {
    let picker = picker().await;
    let harness = picker.harness();
    let held = Arc::new(Semaphore::new(0));
    let api = install(
        harness,
        ApiSpec {
            held: Some(Arc::clone(&held)),
            ..api_spec()
        },
    );
    let body = json!({ "cluster": KUBE });
    let mut running = vec![
        spawn_list(harness, &picker.alice, NAMESPACES, &body),
        spawn_list(harness, &picker.alice, NAMESPACES, &body),
    ];
    eventually("two listings of alice", || api.asked().len() == 2).await;
    let third = list(harness, &picker.alice, NAMESPACES, &body).await;
    assert_eq!(third.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(third.error_code(), "limit");
    for index in 0..7 {
        let other = person(harness, &format!("ops-{index}"), &["ops"]).await;
        running.push(spawn_list(harness, &other, NAMESPACES, &body));
        running.push(spawn_list(harness, &other, NAMESPACES, &body));
    }
    eventually("sixteen listings", || api.asked().len() == 16).await;
    let late = person(harness, "late", &["ops"]).await;
    let refused = list(harness, &late, NAMESPACES, &body).await;
    assert_eq!(refused.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(refused.error_code(), "limit");
    assert_eq!(api.connects(), 16);
    held.add_permits(1024);
    for handle in running {
        let reply = within(handle).await.unwrap();
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.text());
    }
    let after = list(harness, &late, NAMESPACES, &body).await;
    assert_eq!(after.status, StatusCode::OK);
}

#[tokio::test]
async fn a_kubernetes_user_is_chosen_only_among_the_users_policy_gives() {
    let picker = picker().await;
    let harness = picker.harness();
    let api = install(harness, api_spec());
    let dave = person(harness, "dave", &["deploy"]).await;
    let unchosen = list(harness, &dave, NAMESPACES, &json!({ "cluster": KUBE })).await;
    assert_eq!(unchosen.status, StatusCode::BAD_REQUEST);
    assert_eq!(unchosen.error_code(), "invalid_request");
    let stranger = list(
        harness,
        &dave,
        PODS,
        &json!({ "cluster": KUBE, "namespace": "team-a", "user": "root" }),
    )
    .await;
    assert_eq!(stranger.status, StatusCode::FORBIDDEN);
    assert_eq!(stranger.error_code(), "denied");
    assert_eq!(api.connects(), 0);
    let chosen = list(
        harness,
        &dave,
        PODS,
        &json!({ "cluster": KUBE, "namespace": "team-a", "user": "app" }),
    )
    .await;
    assert_eq!(chosen.status, StatusCode::OK, "{}", chosen.text());
    assert_eq!(api.asked()[0].header("impersonate-user"), Some("app"));
    assert_eq!(api.asked()[0].header("impersonate-group"), None);
}

#[tokio::test]
async fn a_refusal_by_the_agent_is_denied_and_an_answer_cut_short_is_unavailable() {
    let picker = picker().await;
    let harness = picker.harness();
    let strangers = foreign_authority(harness);
    install(
        harness,
        ApiSpec {
            tls: AgentTls {
                client_ca: Some(&strangers),
                ..agent_tls()
            },
            ..api_spec()
        },
    );
    start_recording();
    let refused = list(
        harness,
        &picker.alice,
        NAMESPACES,
        &json!({ "cluster": KUBE }),
    )
    .await;
    let recorded = take_recording();
    assert_eq!(refused.status, StatusCode::FORBIDDEN, "{}", refused.text());
    assert_eq!(refused.error_code(), "denied");
    assert_eq!(
        audit_named(&recorded, "terminal.kube.denied")[0]["reason"],
        "denied_by_agent"
    );

    scripted(harness, |_| Reply::Drop);
    let closed = list(
        harness,
        &picker.alice,
        NAMESPACES,
        &json!({ "cluster": KUBE }),
    )
    .await;
    assert_eq!(closed.status, StatusCode::FORBIDDEN, "{}", closed.text());
    assert_eq!(closed.error_code(), "denied");

    scripted(harness, |path| match path {
        VERSION_PATH => version("31"),
        _ => Reply::Partial(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n{\"items\":["),
    });
    let cut = list(
        harness,
        &picker.alice,
        NAMESPACES,
        &json!({ "cluster": KUBE }),
    )
    .await;
    assert_eq!(
        cut.status,
        StatusCode::SERVICE_UNAVAILABLE,
        "{}",
        cut.text()
    );
    assert_eq!(cut.json(), json!({ "error": "unavailable" }));
}

#[tokio::test]
async fn the_x509_limit_shared_with_the_cli_answers_too_many_requests() {
    let picker = picker().await;
    let harness = picker.harness();
    install(harness, api_spec());
    for _ in 0..10 {
        let reply = list(
            harness,
            &picker.alice,
            NAMESPACES,
            &json!({ "cluster": KUBE }),
        )
        .await;
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.text());
    }
    let limited = list(
        harness,
        &picker.alice,
        NAMESPACES,
        &json!({ "cluster": KUBE }),
    )
    .await;
    assert_eq!(limited.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(limited.error_code(), "too_many_requests");
    let retry_after = limited.json()["retry_after"].as_u64().unwrap();
    assert!(retry_after >= 1);
    assert_eq!(
        limited.headers[header::RETRY_AFTER],
        retry_after.to_string().as_str()
    );
}

async fn statuses(harness: &Harness, person: &Admin) -> Vec<StatusCode> {
    let clusters = call(
        harness,
        Method::GET,
        CLUSTERS,
        Some(person),
        Csrf::Valid,
        None,
    )
    .await;
    let namespaces = list(harness, person, NAMESPACES, &json!({ "cluster": KUBE })).await;
    let pods = list(
        harness,
        person,
        PODS,
        &json!({ "cluster": KUBE, "namespace": "team-a" }),
    )
    .await;
    vec![clusters.status, namespaces.status, pods.status]
}

#[tokio::test]
async fn every_kube_route_is_not_found_while_the_feature_is_off() {
    let picker = picker().await;
    let harness = picker.harness();
    let api = install(harness, api_spec());
    assert_eq!(statuses(harness, &picker.alice).await, [StatusCode::OK; 3]);
    harness.control.set_web_kube_enabled(false);
    assert_eq!(
        statuses(harness, &picker.alice).await,
        [StatusCode::NOT_FOUND; 3]
    );
    assert_eq!(api.connects(), 2);

    let bare = web_stand(&[OPS_ROLE.to_owned()]).await;
    let unused = install(&bare.harness, api_spec());
    let alice = person(&bare.harness, "alice", &["ops"]).await;
    assert_eq!(
        statuses(&bare.harness, &alice).await,
        [StatusCode::NOT_FOUND; 3]
    );
    assert_eq!(unused.connects(), 0);
}

#[tokio::test]
async fn the_routes_need_a_web_session_and_the_listings_a_csrf_token() {
    let picker = picker().await;
    let harness = picker.harness();
    let api = install(harness, api_spec());
    let anonymous = call(harness, Method::GET, CLUSTERS, None, Csrf::Valid, None).await;
    assert_eq!(anonymous.status, StatusCode::UNAUTHORIZED);
    for path in [NAMESPACES, PODS] {
        let body = json!({ "cluster": KUBE, "namespace": "team-a" });
        let anonymous = call(harness, Method::POST, path, None, Csrf::Valid, Some(&body)).await;
        assert_eq!(anonymous.status, StatusCode::UNAUTHORIZED, "{path}");
        for csrf in [Csrf::Missing, Csrf::ForeignOrigin] {
            let reply = call(
                harness,
                Method::POST,
                path,
                Some(&picker.alice),
                csrf,
                Some(&body),
            )
            .await;
            assert_eq!(reply.status, StatusCode::FORBIDDEN, "{path} {csrf:?}");
        }
    }
    for invalid in [
        json!({ "cluster": "Prod-EU" }),
        json!({ "cluster": KUBE, "extra": true }),
        json!({ "cluster": KUBE, "namespace": "../kube-system" }),
    ] {
        let path = if invalid.get("namespace").is_some() {
            PODS
        } else {
            NAMESPACES
        };
        let reply = list(harness, &picker.alice, path, &invalid).await;
        assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{invalid}");
    }
    assert_eq!(api.connects(), 0);
}

fn failing_first(failures: usize) -> impl Fn(&str) -> Reply + Send + Sync + 'static {
    let seen = AtomicUsize::new(0);
    move |path| {
        if path == NAMESPACES_PATH && seen.fetch_add(1, Ordering::SeqCst) < failures {
            return Reply::Drop;
        }
        cluster_api(path)
    }
}

#[tokio::test]
async fn failed_listings_give_their_slot_back() {
    let picker = picker().await;
    let harness = picker.harness();
    let body = json!({ "cluster": KUBE });
    let refusing = install(
        harness,
        ApiSpec {
            refusals: 3,
            ..api_spec()
        },
    );
    for _ in 0..3 {
        let reply = list(harness, &picker.alice, NAMESPACES, &body).await;
        assert_eq!(
            reply.status,
            StatusCode::SERVICE_UNAVAILABLE,
            "{}",
            reply.text()
        );
    }
    let after_refusals = list(harness, &picker.alice, NAMESPACES, &body).await;
    assert_eq!(
        after_refusals.status,
        StatusCode::OK,
        "{}",
        after_refusals.text()
    );
    assert_eq!(refusing.connects(), 4);
    let dropping = scripted(harness, failing_first(3));
    for _ in 0..3 {
        let reply = list(harness, &picker.alice, NAMESPACES, &body).await;
        assert_eq!(reply.status, StatusCode::FORBIDDEN, "{}", reply.text());
    }
    let after_drops = list(harness, &picker.alice, NAMESPACES, &body).await;
    assert_eq!(after_drops.status, StatusCode::OK, "{}", after_drops.text());
    assert_eq!(dropping.connects(), 4);
}

#[tokio::test]
async fn gate_stream_limits_are_too_many_requests_without_a_retry_time() {
    let picker = picker().await;
    let harness = picker.harness();
    let body = json!({ "cluster": KUBE });
    for (refusal, status, answer) in [
        (
            KubeGateRefusal::AddressLimit,
            StatusCode::TOO_MANY_REQUESTS,
            "too_many_requests",
        ),
        (
            KubeGateRefusal::ClusterLimit,
            StatusCode::TOO_MANY_REQUESTS,
            "too_many_requests",
        ),
        (
            KubeGateRefusal::NodeNotConnected,
            StatusCode::SERVICE_UNAVAILABLE,
            "unavailable",
        ),
    ] {
        install(
            harness,
            ApiSpec {
                refusal,
                refusals: 1,
                ..api_spec()
            },
        );
        let reply = list(harness, &picker.alice, NAMESPACES, &body).await;
        assert_eq!(reply.status, status, "{refusal:?}");
        assert_eq!(reply.error_code(), answer, "{refusal:?}");
        assert!(reply.json().get("retry_after").is_none(), "{refusal:?}");
        assert!(
            reply.headers.get(header::RETRY_AFTER).is_none(),
            "{refusal:?}"
        );
    }
}

#[tokio::test]
async fn the_gate_is_given_the_address_the_browser_connected_from() {
    let picker = picker().await;
    let harness = picker.harness();
    let api = install(harness, api_spec());
    for (peer, expected) in [
        ("198.51.100.7:51234", "198.51.100.7:51234"),
        ("[::ffff:198.51.100.8]:51235", "198.51.100.8:51235"),
    ] {
        let mut request = listing(&picker.alice, NAMESPACES, &json!({ "cluster": KUBE }));
        let peer: SocketAddr = peer.parse().unwrap();
        request.extensions_mut().insert(ConnectInfo(peer));
        let reply = send(harness.router.clone(), request).await;
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.text());
        let expected: SocketAddr = expected.parse().unwrap();
        assert_eq!(api.addresses.lock().unwrap().last(), Some(&expected));
    }
}

#[tokio::test]
async fn a_failed_listing_drops_the_connection_and_only_a_successful_one_closes_it_cleanly() {
    let picker = picker().await;
    let harness = picker.harness();
    let api = scripted(harness, |path| match path {
        NAMESPACES_PATH => Reply::Json(500, "{}".to_owned()),
        _ => cluster_api(path),
    });
    let failed = list(
        harness,
        &picker.alice,
        NAMESPACES,
        &json!({ "cluster": KUBE }),
    )
    .await;
    assert_eq!(failed.status, StatusCode::SERVICE_UNAVAILABLE);
    eventually("the failed gate side to end", || api.ended() == 1).await;
    assert!(api.token(0).is_cancelled());
    let pods = list(
        harness,
        &picker.alice,
        PODS,
        &json!({ "cluster": KUBE, "namespace": "team-a" }),
    )
    .await;
    assert_eq!(pods.status, StatusCode::OK, "{}", pods.text());
    eventually("the closed gate side to end", || api.ended() == 2).await;
    assert_eq!(api.closings(), [true]);
}

#[tokio::test]
async fn a_version_that_cannot_be_read_says_no_exec_and_keeps_the_namespaces() {
    let picker = picker().await;
    let harness = picker.harness();
    let big = format!(
        r#"{{"major":"1","minor":"31","pad":"{}"}}"#,
        " ".repeat(64 * 1024)
    );
    for (case, script) in [
        (
            "a 500 with a supported version in the body",
            Arc::new(|path: &str| match path {
                VERSION_PATH => {
                    Reply::Json(500, json!({ "major": "1", "minor": "31" }).to_string())
                }
                _ => cluster_api(path),
            }) as Script,
        ),
        (
            "a version body over 64 KiB",
            Arc::new(move |path: &str| match path {
                VERSION_PATH => Reply::Json(200, big.clone()),
                _ => cluster_api(path),
            }) as Script,
        ),
        (
            "a namespaces answer that closes the connection",
            Arc::new(|path: &str| match path {
                NAMESPACES_PATH => Reply::With(200, "Connection: close\r\n", namespaces_body()),
                _ => cluster_api(path),
            }) as Script,
        ),
    ] {
        install(
            harness,
            ApiSpec {
                script,
                ..api_spec()
            },
        );
        let reply = list(
            harness,
            &picker.alice,
            NAMESPACES,
            &json!({ "cluster": KUBE }),
        )
        .await;
        assert_eq!(reply.status, StatusCode::OK, "{case}: {}", reply.text());
        assert_eq!(
            reply.json(),
            json!({ "exec_supported": false, "namespaces": ["default", "team-a"], "truncated": false }),
            "{case}"
        );
    }
}

async fn routed(harness: &Harness) -> String {
    plane(harness)
        .locate_service(LocateServiceRequest {
            kind: ServiceKind::Kubernetes,
            name: KUBE.to_owned(),
        })
        .await
        .unwrap()
        .unwrap()
        .node_id
}

#[tokio::test]
async fn a_cluster_name_has_one_approved_service_so_the_policy_check_and_the_gate_meet_the_same_one()
 {
    let picker = picker().await;
    let harness = picker.harness();
    let api = install(harness, api_spec());
    let carol = person(harness, "carol", &["dev"]).await;
    let other = picker.stand.other_node_id.clone();
    harness.clock.advance(1);
    announce(
        harness,
        &other,
        &[json!({"kind": "kubernetes", "name": KUBE, "labels": {"env": "dev"}})],
    )
    .await;
    let second = pending_id(harness, &other, "kubernetes", KUBE).await;
    let outcome = harness
        .store
        .services()
        .approve(&ServiceApproval {
            id: &second,
            approver: APPROVER,
            labels_override: None,
            now: harness.clock.now_secs(),
        })
        .await
        .unwrap();
    assert!(
        matches!(outcome, ServiceApproveOutcome::NameTaken { ref node_id, .. } if *node_id == picker.stand.node_id),
        "{outcome:?}"
    );
    let body = json!({ "cluster": KUBE });
    assert_eq!(routed(harness).await, picker.stand.node_id);
    let refused = list(harness, &carol, NAMESPACES, &body).await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN, "{}", refused.text());
    let allowed = list(harness, &picker.alice, NAMESPACES, &body).await;
    assert_eq!(allowed.status, StatusCode::OK, "{}", allowed.text());

    picker.stand.presence.disconnect(&picker.stand.node_id);
    let away = list(harness, &picker.alice, NAMESPACES, &body).await;
    assert_eq!(
        away.status,
        StatusCode::SERVICE_UNAVAILABLE,
        "{}",
        away.text()
    );
    let still_refused = list(harness, &carol, NAMESPACES, &body).await;
    assert_eq!(still_refused.status, StatusCode::FORBIDDEN);
    let shown = call(
        harness,
        Method::GET,
        CLUSTERS,
        Some(&carol),
        Csrf::Valid,
        None,
    )
    .await;
    assert_eq!(shown.json(), json!([]));
    assert_eq!(api.connects(), 1);
}

#[tokio::test]
async fn nothing_from_a_failed_or_refused_answer_leaves_the_server() {
    let picker = picker().await;
    let harness = picker.harness();
    let status = || {
        json!({ "kind": "Status", "message": MARKER, "details": { "name": MARKER } }).to_string()
    };
    let broken = format!(r#"{{"items":[{{"metadata":{{"name":"{MARKER}"#);
    let partial: &'static [u8] = Box::leak(
        format!("HTTP/1.1 200 OK\r\nContent-Length: 4096\r\n\r\n{{\"items\":[{{\"metadata\":{{\"name\":\"{MARKER}")
            .into_bytes()
            .into_boxed_slice(),
    );
    let cases: Vec<(&str, Reply, StatusCode)> = vec![
        ("forbidden", Reply::Json(403, status()), StatusCode::OK),
        (
            "server error",
            Reply::Json(500, status()),
            StatusCode::SERVICE_UNAVAILABLE,
        ),
        (
            "broken json",
            Reply::Json(200, broken.clone()),
            StatusCode::SERVICE_UNAVAILABLE,
        ),
        (
            "compressed",
            Reply::With(200, "Content-Encoding: gzip\r\n", namespaces_body()),
            StatusCode::SERVICE_UNAVAILABLE,
        ),
        (
            "cut short",
            Reply::Partial(partial),
            StatusCode::SERVICE_UNAVAILABLE,
        ),
    ];
    for (case, reply, expected) in cases {
        let api = scripted(harness, move |path| match path {
            VERSION_PATH => version("31"),
            _ => reply.clone(),
        });
        start_recording();
        let namespaces = list(
            harness,
            &picker.alice,
            NAMESPACES,
            &json!({ "cluster": KUBE }),
        )
        .await;
        let pods = list(
            harness,
            &picker.alice,
            PODS,
            &json!({ "cluster": KUBE, "namespace": "team-a" }),
        )
        .await;
        eventually("both gate sides to end", || api.ended() == 2).await;
        let recorded = take_recording();
        for answer in [&namespaces, &pods] {
            assert_eq!(answer.status, expected, "{case}: {}", answer.text());
            assert!(!answer.text().contains(MARKER), "{case}: {}", answer.text());
        }
        for event in &recorded {
            for value in event.values() {
                assert!(!value.contains(MARKER), "{case}: {event:?}");
            }
        }
    }
}
