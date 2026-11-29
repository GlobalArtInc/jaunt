use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use axum::http::StatusCode;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use jaunt_ca::ssh_key::rand_core::OsRng;
use jaunt_ca::ssh_key::{Algorithm, Certificate as SshCertificate, PrivateKey};
use jaunt_ca::{
    CaKind, FileBackend, InternalCa, ServerCertParams, SubjectPublicKey, fingerprint_hex,
};
use jaunt_control::{
    KUBE_ALPN, KUBE_DIAL_TIMEOUT, KubeDialRefusal, KubeGateLink, KubeGateRefusal, KubeGateRequest,
    KubeTerminalGate,
};
use jaunt_proto::{BoxFuture, ServiceKind};
use jaunt_store::{NewRevocation, RevocationKind, SessionOrigin};
use rustls::RootCertStore;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::WebPkiClientVerifier;
use rustls::version::TLS13;
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio_rustls::TlsAcceptor;
use tokio_util::sync::CancellationToken;
use x509_parser::parse_x509_certificate;

use crate::audit::{start_recording, take_recording};
use crate::issuance_support::{DOMAIN, parsed, post_json, session};
use crate::service_support::{
    KUBE, X509, active_issuer, authorize_request, authorize_service, denied, person, row, stand,
};
use crate::session_support::{audit_events, user};
use crate::support::Harness;

const SPKI_PREFIX: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];
const PKCS8_PREFIX: [u8; 16] = [
    0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
];
const BROWSER: &str = "198.51.100.23:0";

fn browser() -> SocketAddr {
    BROWSER.parse().unwrap()
}

fn kube_host() -> String {
    format!("{KUBE}.kube.{DOMAIN}")
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Handshake {
    server_name: Option<String>,
    alpn: Option<Vec<u8>>,
    client_der: Option<Vec<u8>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Saw {
    Handshake(Handshake),
    HandshakeFailed,
    Closed { notified: bool },
    Ended,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Behaviour {
    Answers,
    Silent,
    Hangs,
    Refuses(KubeGateRefusal),
}

struct Agent<'a> {
    name: String,
    server_ca: Option<&'a InternalCa>,
    client_ca: Option<&'a InternalCa>,
    alpn: Vec<Vec<u8>>,
    behaviour: Behaviour,
}

fn agent_spec<'a>() -> Agent<'a> {
    Agent {
        name: kube_host(),
        server_ca: None,
        client_ca: None,
        alpn: vec![b"h2".to_vec(), b"http/1.1".to_vec()],
        behaviour: Behaviour::Answers,
    }
}

type Seen = Arc<Mutex<Vec<Saw>>>;

struct EndObserver(Seen);

impl Drop for EndObserver {
    fn drop(&mut self) {
        self.0.lock().unwrap().push(Saw::Ended);
    }
}

struct AgentGate {
    acceptor: TlsAcceptor,
    behaviour: Behaviour,
    connects: AtomicUsize,
    requests: Mutex<Vec<(String, SocketAddr, CancellationToken)>>,
    seen: Seen,
}

impl AgentGate {
    fn token(&self, index: usize) -> CancellationToken {
        self.requests.lock().unwrap()[index].2.clone()
    }

    async fn saw(&self, what: &str, matches: impl Fn(&Saw) -> bool) -> Saw {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let found = {
                let seen = self.seen.lock().unwrap();
                seen.iter().find(|saw| matches(saw)).cloned()
            };
            if let Some(found) = found {
                return found;
            }
            assert!(Instant::now() < deadline, "timed out waiting for {what}");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    async fn handshake(&self) -> Handshake {
        match self
            .saw("the handshake", |saw| matches!(saw, Saw::Handshake(_)))
            .await
        {
            Saw::Handshake(handshake) => handshake,
            other => panic!("{other:?}"),
        }
    }
}

async fn answer(acceptor: TlsAcceptor, far: DuplexStream, seen: Seen) {
    let mut tls = match acceptor.accept(far).await {
        Ok(tls) => tls,
        Err(_) => {
            seen.lock().unwrap().push(Saw::HandshakeFailed);
            return;
        }
    };
    let connection = tls.get_ref().1;
    let handshake = Handshake {
        server_name: connection.server_name().map(str::to_owned),
        alpn: connection.alpn_protocol().map(<[u8]>::to_vec),
        client_der: connection
            .peer_certificates()
            .and_then(|chain| chain.first())
            .map(|der| der.to_vec()),
    };
    seen.lock().unwrap().push(Saw::Handshake(handshake));
    let mut ping = [0_u8; 4];
    if tls.read_exact(&mut ping).await.is_ok() && &ping == b"ping" {
        drop(tls.write_all(b"pong").await);
    }
    let mut rest = Vec::new();
    let notified = tls.read_to_end(&mut rest).await.is_ok();
    seen.lock().unwrap().push(Saw::Closed { notified });
}

impl KubeTerminalGate for AgentGate {
    fn services_domain(&self) -> String {
        DOMAIN.to_owned()
    }

    fn connect(
        &self,
        request: KubeGateRequest,
    ) -> BoxFuture<'_, Result<KubeGateLink, KubeGateRefusal>> {
        let count = self.connects.fetch_add(1, Ordering::SeqCst);
        self.requests.lock().unwrap().push((
            request.cluster.clone(),
            request.client_addr,
            request.shutdown.clone(),
        ));
        let behaviour = self.behaviour;
        let acceptor = self.acceptor.clone();
        let seen = Arc::clone(&self.seen);
        Box::pin(async move {
            match behaviour {
                Behaviour::Refuses(refusal) => return Err(refusal),
                Behaviour::Hangs => std::future::pending::<()>().await,
                Behaviour::Answers | Behaviour::Silent => {}
            }
            let (near, far) = tokio::io::duplex(64 * 1024);
            let observer = EndObserver(Arc::clone(&seen));
            let serve = async move {
                let _observer = observer;
                match behaviour {
                    Behaviour::Silent => {
                        let _held = far;
                        std::future::pending::<()>().await;
                    }
                    _ => answer(acceptor, far, seen).await,
                }
            };
            Ok(KubeGateLink {
                stream: Box::new(near),
                session_id: format!("k-{:032x}", 0xab00 + count),
                serve: Box::pin(serve),
            })
        })
    }
}

fn server_key() -> (SubjectPublicKey, PrivateKeyDer<'static>) {
    let private = PrivateKey::random(&mut OsRng, Algorithm::Ed25519).unwrap();
    let pair = private.key_data().ed25519().unwrap();
    let spki = [SPKI_PREFIX.as_slice(), pair.public.0.as_slice()].concat();
    let pkcs8 = [PKCS8_PREFIX.as_slice(), pair.private.to_bytes().as_slice()].concat();
    (
        SubjectPublicKey::from_spki_der(&spki).unwrap(),
        PrivateKeyDer::Pkcs8(pkcs8.into()),
    )
}

fn foreign_authority(harness: &Harness) -> InternalCa {
    let dir = tempfile::tempdir().unwrap();
    FileBackend::init(dir.path(), CaKind::Internal, &harness.identity.recipient()).unwrap();
    let (_, signer) = FileBackend::load(dir.path(), CaKind::Internal, &harness.identity).unwrap();
    let root = InternalCa::create_root(&signer, SystemTime::now()).unwrap();
    InternalCa::new(Arc::new(signer), root.certificate_der).unwrap()
}

fn install_agent(harness: &Harness, agent: Agent<'_>) -> Arc<AgentGate> {
    let (subject, private) = server_key();
    let params = ServerCertParams {
        subject_public_key: subject,
        dns_names: vec![agent.name.clone()],
        validity: Duration::from_secs(3600),
    };
    let issued = match agent.server_ca {
        Some(foreign) => foreign.issue_server_certificate(params, SystemTime::now()),
        None => harness
            .control
            .issue_server_certificate(params, SystemTime::now()),
    }
    .unwrap();
    let mut people = RootCertStore::empty();
    let roots: Vec<Vec<u8>> = match agent.client_ca {
        Some(foreign) => vec![foreign.root_der().to_vec()],
        None => harness
            .control
            .user_x509()
            .unwrap()
            .roots
            .iter()
            .map(|root| root.certificate_der.clone())
            .collect(),
    };
    for root in roots {
        people.add(CertificateDer::from(root)).unwrap();
    }
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(people), provider.clone())
        .build()
        .unwrap();
    let mut config = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&TLS13])
        .unwrap()
        .with_client_cert_verifier(verifier)
        .with_single_cert(vec![CertificateDer::from(issued.certificate_der)], private)
        .unwrap();
    config.alpn_protocols = agent.alpn;
    let gate = Arc::new(AgentGate {
        acceptor: TlsAcceptor::from(Arc::new(config)),
        behaviour: agent.behaviour,
        connects: AtomicUsize::new(0),
        requests: Mutex::new(Vec::new()),
        seen: Arc::new(Mutex::new(Vec::new())),
    });
    harness.control.install_kube_terminal_gate(gate.clone());
    gate
}

async fn row_of(harness: &Harness, serial: i64) -> jaunt_store::Certificate {
    harness
        .store
        .certificates()
        .get(serial)
        .await
        .unwrap()
        .unwrap()
}

#[tokio::test]
async fn a_dial_issues_a_web_parent_and_a_child_bound_to_one_key_and_reaches_the_agent() {
    let stand = stand().await;
    let harness = &stand.harness;
    let alice = user(harness, "alice", &["ops"]).await;
    let agent = install_agent(harness, agent_spec());
    let now = harness.clock.now_secs();
    start_recording();

    let mut dial = harness
        .control
        .dial_web_kube(&alice, KUBE, browser())
        .await
        .unwrap();

    let events = audit_events(take_recording());
    let parent = row_of(harness, dial.parent_serial()).await;
    let child = row_of(harness, dial.serial()).await;
    assert_eq!(
        (parent.kind.as_str(), child.kind.as_str()),
        ("user", "x509")
    );
    assert_eq!(parent.valid_before, now + 120);
    assert_eq!(child.parent_serial, Some(dial.parent_serial()));
    assert!(child.valid_before <= parent.valid_before);
    assert_eq!(dial.valid_before(), child.valid_before);
    let lines = harness.control.web_terminal_certificates();
    let line = SshCertificate::from_openssh(lines.last().unwrap()).unwrap();
    assert_eq!(line.serial(), u64::try_from(dial.parent_serial()).unwrap());
    assert_eq!(line.valid_before() - line.valid_after(), 240);
    assert_eq!(
        line.extensions()
            .get(jaunt_ca::ORIGIN_EXTENSION)
            .map(String::as_str),
        Some(jaunt_ca::WEB_ORIGIN)
    );

    let mut pong = [0_u8; 4];
    dial.write_all(b"ping").await.unwrap();
    dial.read_exact(&mut pong).await.unwrap();
    assert_eq!(&pong, b"pong");
    let handshake = agent.handshake().await;
    assert_eq!(handshake.server_name.as_deref(), Some(kube_host().as_str()));
    assert_eq!(handshake.alpn.as_deref(), Some(KUBE_ALPN.as_bytes()));
    assert_eq!(dial.host(), kube_host());
    assert_eq!(dial.session_id(), format!("k-{:032x}", 0xab00));
    assert_eq!(
        agent
            .requests
            .lock()
            .unwrap()
            .iter()
            .map(|(cluster, client_addr, _)| (cluster.clone(), *client_addr))
            .collect::<Vec<_>>(),
        vec![(KUBE.to_owned(), browser())]
    );
    let der = handshake.client_der.unwrap();
    let leaf = parsed(&der);
    assert_eq!(leaf.serial, u128::try_from(dial.serial()).unwrap());
    assert!(leaf.client_auth && !leaf.server_auth);
    assert!(leaf.not_after <= parent.valid_before);
    let (_, certificate) = parse_x509_certificate(&der).unwrap();
    let spki = SubjectPublicKey::from_spki_der(certificate.public_key().raw).unwrap();
    let fingerprint = fingerprint_hex(&spki.to_ssh_key());
    assert_eq!(
        child.subject_fingerprint.as_deref(),
        Some(fingerprint.as_str())
    );
    assert_eq!(
        parent.subject_fingerprint.as_deref(),
        Some(fingerprint.as_str())
    );
    assert_eq!(line.public_key(), spki.to_ssh_key().key_data());

    let issued: Vec<_> = events
        .iter()
        .filter(|event| event["event"] == "cert.x509.issued")
        .collect();
    assert_eq!(issued.len(), 1, "{events:?}");
    assert_eq!(issued[0]["origin"], "web");
    assert_eq!(issued[0]["client_addr"], "198.51.100.23");
    assert_eq!(issued[0]["serial"], dial.serial().to_string());
    assert_eq!(issued[0]["parent_serial"], dial.parent_serial().to_string());
    dial.close().await;
}

#[tokio::test]
async fn only_a_serial_this_server_issued_for_the_browser_opens_a_web_kube_session() {
    let stand = stand().await;
    let harness = &stand.harness;
    let alice = user(harness, "alice", &["ops"]).await;
    install_agent(harness, agent_spec());
    let dial = harness
        .control
        .dial_web_kube(&alice, KUBE, browser())
        .await
        .unwrap();
    let child = row_of(harness, dial.serial()).await;
    let web = X509 {
        user_id: alice.clone(),
        parent: dial.parent_serial(),
        serial: dial.serial(),
        subject: child.subject_fingerprint.clone().unwrap(),
        issuer: active_issuer(harness),
    };
    let cli = person(harness, "bob", &["ops"]).await;
    for (holder, session_id, origin) in [
        (&web, dial.session_id().to_owned(), SessionOrigin::Web),
        (&cli, format!("k-{:032x}", 0xcd01), SessionOrigin::Ssh),
    ] {
        let decision = authorize_service(
            harness,
            &stand.node_id,
            authorize_request(holder, &session_id, ServiceKind::Kubernetes, KUBE),
        )
        .await;
        assert_eq!(denied(&decision), None, "{origin:?}");
        assert_eq!(row(harness, &session_id).await.origin, origin);
    }
}

#[tokio::test]
async fn the_cli_and_the_browser_share_ten_x509_certificates_a_minute() {
    let stand = stand().await;
    let harness = &stand.harness;
    let now = harness.clock.now_secs();
    let alice = session(harness, "alice", (now - 60, now + 3600), now + 3600).await;
    install_agent(harness, agent_spec());
    let (key, _) = crate::issuance_support::spki();
    for _ in 0..5 {
        let reply = post_json(
            &harness.router,
            "/v1/certificates/x509",
            Some(&alice.token),
            &json!({ "public_key": key }),
        )
        .await;
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.text());
    }
    for _ in 0..5 {
        let dial = harness
            .control
            .dial_web_kube(&alice.user_id, KUBE, browser())
            .await
            .unwrap();
        dial.close().await;
    }
    assert!(matches!(
        harness
            .control
            .dial_web_kube(&alice.user_id, KUBE, browser())
            .await,
        Err(KubeDialRefusal::Limit { .. })
    ));
    let cli = post_json(
        &harness.router,
        "/v1/certificates/x509",
        Some(&alice.token),
        &json!({ "public_key": key }),
    )
    .await;
    assert_eq!(cli.status, StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn a_revoked_user_is_refused_before_anything_is_issued_or_counted() {
    let stand = stand().await;
    let harness = &stand.harness;
    let alice = user(harness, "alice", &["ops"]).await;
    let agent = install_agent(harness, agent_spec());
    harness
        .store
        .revocations()
        .insert(
            &NewRevocation {
                kind: RevocationKind::User,
                subject: alice.clone(),
                reason: "left the company".to_owned(),
                created_by: "cli:root".to_owned(),
            },
            harness.clock.now_secs(),
        )
        .await
        .unwrap();
    let before = harness
        .store
        .certificates()
        .allocate_serial()
        .await
        .unwrap();
    start_recording();
    for _ in 0..11 {
        assert_eq!(
            harness
                .control
                .dial_web_kube(&alice, KUBE, browser())
                .await
                .err(),
            Some(KubeDialRefusal::Revoked)
        );
    }
    let events = audit_events(take_recording());
    let after = harness
        .store
        .certificates()
        .allocate_serial()
        .await
        .unwrap();
    assert_eq!(after, before + 1);
    assert_eq!(agent.connects.load(Ordering::SeqCst), 0);
    assert!(
        events
            .iter()
            .all(|event| event["event"] != "cert.x509.issued"),
        "{events:?}"
    );
}

#[tokio::test]
async fn an_agent_with_a_foreign_root_or_another_name_fails_the_handshake() {
    let stand = stand().await;
    let harness = &stand.harness;
    let alice = user(harness, "alice", &["ops"]).await;
    let foreign = foreign_authority(harness);
    for (name, authority) in [
        (kube_host(), Some(&foreign)),
        (format!("other.kube.{DOMAIN}"), None),
    ] {
        let agent = install_agent(
            harness,
            Agent {
                name: name.clone(),
                server_ca: authority,
                ..agent_spec()
            },
        );
        assert_eq!(
            harness
                .control
                .dial_web_kube(&alice, KUBE, browser())
                .await
                .err(),
            Some(KubeDialRefusal::Tls),
            "{name}"
        );
        assert_eq!(agent.connects.load(Ordering::SeqCst), 1, "{name}");
    }
}

#[tokio::test]
async fn refusals_before_the_handshake_are_typed() {
    let stand = stand().await;
    let harness = &stand.harness;
    let alice = user(harness, "alice", &["ops"]).await;
    assert_eq!(
        harness
            .control
            .dial_web_kube(&alice, KUBE, browser())
            .await
            .err(),
        Some(KubeDialRefusal::NotConfigured)
    );
    let agent = install_agent(harness, agent_spec());
    for invalid in ["Prod-EU", "a.b", "", "x_y"] {
        assert_eq!(
            harness
                .control
                .dial_web_kube(&alice, invalid, browser())
                .await
                .err(),
            Some(KubeDialRefusal::InvalidCluster),
            "{invalid:?}"
        );
    }
    assert_eq!(agent.connects.load(Ordering::SeqCst), 0);
    install_agent(
        harness,
        Agent {
            behaviour: Behaviour::Refuses(KubeGateRefusal::ClusterLimit),
            ..agent_spec()
        },
    );
    assert_eq!(
        harness
            .control
            .dial_web_kube(&alice, KUBE, browser())
            .await
            .err(),
        Some(KubeDialRefusal::Gate(KubeGateRefusal::ClusterLimit))
    );
}

fn markers(bytes: &[u8]) -> Vec<String> {
    let hex: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
    let tail = &bytes[bytes.len() - 24..];
    let listed = format!("{tail:?}");
    vec![
        hex,
        STANDARD.encode(bytes),
        listed.trim_matches(['[', ']']).to_owned(),
    ]
}

#[tokio::test]
async fn the_key_and_the_certificate_never_reach_a_log_line_or_a_debug_string() {
    let stand = stand().await;
    let harness = &stand.harness;
    let alice = user(harness, "alice", &["ops"]).await;
    let agent = install_agent(harness, agent_spec());
    let seed: [u8; 32] = std::array::from_fn(|index| 0x9b ^ (u8::try_from(index).unwrap() * 7));
    harness.control.use_web_kube_seeds(move || seed);
    start_recording();
    let dial = harness
        .control
        .dial_web_kube(&alice, KUBE, browser())
        .await
        .unwrap();
    let refused = harness
        .control
        .dial_web_kube(&alice, "x_y", browser())
        .await
        .unwrap_err();
    let shown = format!("{dial:?} {refused:?} {refused}");
    dial.close().await;
    let recorded = take_recording();
    let der = agent.handshake().await.client_der.unwrap();
    let pkcs8 = [PKCS8_PREFIX.as_slice(), seed.as_slice()].concat();
    let mut secrets = markers(&seed);
    secrets.extend(markers(&pkcs8));
    secrets.extend(markers(&der));
    assert!(recorded.iter().any(|event| {
        event
            .get("event")
            .is_some_and(|name| name == "cert.x509.issued")
    }));
    for secret in &secrets {
        assert!(!shown.contains(secret.as_str()), "{shown}");
        for event in &recorded {
            for value in event.values() {
                assert!(!value.contains(secret.as_str()), "{event:?}");
            }
        }
    }
}

async fn ping(dial: &mut jaunt_control::KubeDial) {
    let mut pong = [0_u8; 4];
    dial.write_all(b"ping").await.unwrap();
    dial.read_exact(&mut pong).await.unwrap();
    assert_eq!(&pong, b"pong");
}

#[tokio::test]
async fn only_an_agent_that_chooses_http_1_1_completes_the_dial() {
    let stand = stand().await;
    let harness = &stand.harness;
    let alice = user(harness, "alice", &["ops"]).await;
    for alpn in [Vec::new(), vec![b"h2".to_vec()]] {
        install_agent(
            harness,
            Agent {
                alpn: alpn.clone(),
                ..agent_spec()
            },
        );
        assert_eq!(
            harness
                .control
                .dial_web_kube(&alice, KUBE, browser())
                .await
                .err(),
            Some(KubeDialRefusal::Tls),
            "{alpn:?}"
        );
    }
}

#[tokio::test]
async fn closing_a_dial_tells_the_agent_with_close_notify() {
    let stand = stand().await;
    let harness = &stand.harness;
    let alice = user(harness, "alice", &["ops"]).await;
    let agent = install_agent(harness, agent_spec());
    let mut dial = harness
        .control
        .dial_web_kube(&alice, KUBE, browser())
        .await
        .unwrap();
    ping(&mut dial).await;
    dial.close().await;
    assert_eq!(
        agent
            .saw("the end of the stream", |saw| matches!(
                saw,
                Saw::Closed { .. }
            ))
            .await,
        Saw::Closed { notified: true }
    );
}

#[tokio::test]
async fn dropping_a_dial_or_failing_one_cancels_the_gate_side() {
    let stand = stand().await;
    let harness = &stand.harness;
    let alice = user(harness, "alice", &["ops"]).await;
    let agent = install_agent(harness, agent_spec());
    let mut dial = harness
        .control
        .dial_web_kube(&alice, KUBE, browser())
        .await
        .unwrap();
    ping(&mut dial).await;
    assert!(!agent.token(0).is_cancelled());
    drop(dial);
    assert!(agent.token(0).is_cancelled());
    agent
        .saw("the gate side to end", |saw| *saw == Saw::Ended)
        .await;

    let misnamed = install_agent(
        harness,
        Agent {
            name: format!("other.kube.{DOMAIN}"),
            ..agent_spec()
        },
    );
    assert_eq!(
        harness
            .control
            .dial_web_kube(&alice, KUBE, browser())
            .await
            .err(),
        Some(KubeDialRefusal::Tls)
    );
    assert!(misnamed.token(0).is_cancelled());
    misnamed
        .saw("the failed gate side to end", |saw| *saw == Saw::Ended)
        .await;
}

#[tokio::test]
async fn every_dial_makes_a_fresh_key() {
    let stand = stand().await;
    let harness = &stand.harness;
    let alice = user(harness, "alice", &["ops"]).await;
    install_agent(harness, agent_spec());
    let mut fingerprints = Vec::new();
    for _ in 0..2 {
        let dial = harness
            .control
            .dial_web_kube(&alice, KUBE, browser())
            .await
            .unwrap();
        for serial in [dial.serial(), dial.parent_serial()] {
            fingerprints.push(row_of(harness, serial).await.subject_fingerprint.unwrap());
        }
        dial.close().await;
    }
    assert_eq!(fingerprints[0], fingerprints[1]);
    assert_eq!(fingerprints[2], fingerprints[3]);
    assert_ne!(fingerprints[0], fingerprints[2]);
}

#[tokio::test]
async fn a_cluster_agent_that_never_answers_ends_the_dial_at_its_bound_and_cancels_the_gate() {
    assert_eq!(KUBE_DIAL_TIMEOUT, Duration::from_secs(10));
    let stand = stand().await;
    let harness = &stand.harness;
    let alice = user(harness, "alice", &["ops"]).await;
    harness
        .control
        .set_web_kube_dial_timeout(Duration::from_millis(300));
    for behaviour in [Behaviour::Silent, Behaviour::Hangs] {
        let agent = install_agent(
            harness,
            Agent {
                behaviour,
                ..agent_spec()
            },
        );
        let started = Instant::now();
        let dialled = tokio::time::timeout(
            Duration::from_secs(5),
            harness.control.dial_web_kube(&alice, KUBE, browser()),
        )
        .await
        .expect("the dial ignored its bound");
        assert_eq!(
            dialled.err(),
            Some(KubeDialRefusal::Timeout),
            "{behaviour:?}"
        );
        assert!(started.elapsed() < KUBE_DIAL_TIMEOUT, "{behaviour:?}");
        assert!(agent.token(0).is_cancelled(), "{behaviour:?}");
        if behaviour == Behaviour::Silent {
            agent
                .saw("the silent gate side to end", |saw| *saw == Saw::Ended)
                .await;
        }
    }
}

#[tokio::test]
async fn a_refusal_by_the_agent_arrives_after_dial_returns() {
    let stand = stand().await;
    let harness = &stand.harness;
    let alice = user(harness, "alice", &["ops"]).await;
    let strangers = foreign_authority(harness);
    let agent = install_agent(
        harness,
        Agent {
            client_ca: Some(&strangers),
            ..agent_spec()
        },
    );
    let mut dial = harness
        .control
        .dial_web_kube(&alice, KUBE, browser())
        .await
        .unwrap();
    let mut answer = [0_u8; 4];
    let first = async {
        dial.write_all(b"ping").await?;
        dial.read(&mut answer).await
    }
    .await;
    let error = first.unwrap_err();
    assert!(
        matches!(
            error
                .get_ref()
                .and_then(|inner| inner.downcast_ref::<rustls::Error>()),
            Some(rustls::Error::AlertReceived(_))
        ),
        "{error:?}"
    );
    agent
        .saw("the refused handshake", |saw| *saw == Saw::HandshakeFailed)
        .await;
}

#[tokio::test]
async fn an_expired_web_serial_no_longer_marks_a_kube_session_web() {
    let stand = stand().await;
    let harness = &stand.harness;
    let carol = person(harness, "carol", &["ops"]).await;
    harness
        .control
        .hold_web_kube_serial(&carol.user_id, carol.serial);
    for (index, origin) in [(1, SessionOrigin::Web), (2, SessionOrigin::Ssh)] {
        let session_id = format!("k-{:032x}", 0xef00 + index);
        let decision = authorize_service(
            harness,
            &stand.node_id,
            authorize_request(&carol, &session_id, ServiceKind::Kubernetes, KUBE),
        )
        .await;
        assert_eq!(denied(&decision), None, "{origin:?}");
        assert_eq!(row(harness, &session_id).await.origin, origin);
        harness.clock.advance(151);
    }
}
