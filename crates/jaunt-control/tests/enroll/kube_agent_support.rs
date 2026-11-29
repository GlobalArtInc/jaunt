use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use jaunt_ca::ssh_key::rand_core::OsRng;
use jaunt_ca::ssh_key::{Algorithm, PrivateKey};
use jaunt_ca::{CaKind, FileBackend, InternalCa, ServerCertParams, SubjectPublicKey};
use rustls::RootCertStore;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::WebPkiClientVerifier;
use rustls::version::TLS13;

use crate::issuance_support::DOMAIN;
use crate::service_support::KUBE;
use crate::support::Harness;

pub const SPKI_PREFIX: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];
pub const PKCS8_PREFIX: [u8; 16] = [
    0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
];
const BROWSER: &str = "198.51.100.23:0";

pub fn browser() -> SocketAddr {
    BROWSER.parse().unwrap()
}

pub fn kube_host() -> String {
    format!("{KUBE}.kube.{DOMAIN}")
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

pub fn foreign_authority(harness: &Harness) -> InternalCa {
    let dir = tempfile::tempdir().unwrap();
    FileBackend::init(dir.path(), CaKind::Internal, &harness.identity.recipient()).unwrap();
    let (_, signer) = FileBackend::load(dir.path(), CaKind::Internal, &harness.identity).unwrap();
    let root = InternalCa::create_root(&signer, SystemTime::now()).unwrap();
    InternalCa::new(Arc::new(signer), root.certificate_der).unwrap()
}

pub struct AgentTls<'a> {
    pub name: String,
    pub server_ca: Option<&'a InternalCa>,
    pub client_ca: Option<&'a InternalCa>,
    pub alpn: Vec<Vec<u8>>,
}

pub fn agent_tls<'a>() -> AgentTls<'a> {
    AgentTls {
        name: kube_host(),
        server_ca: None,
        client_ca: None,
        alpn: vec![b"h2".to_vec(), b"http/1.1".to_vec()],
    }
}

pub fn agent_config(harness: &Harness, agent: AgentTls<'_>) -> rustls::ServerConfig {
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
    config
}
