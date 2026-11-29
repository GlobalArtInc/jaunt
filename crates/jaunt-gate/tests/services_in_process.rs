mod support;

#[allow(dead_code)]
#[path = "services/fixture.rs"]
mod fixture;

use std::net::SocketAddr;
use std::sync::Arc;

use fixture::{
    AgentEvent, CLUSTER, Fixture, NODE, Options, Reply, closed_without_bytes, hello, noise,
    read_all,
};
use jaunt_gate::{InProcessKube, InProcessKubeConnection, StreamRefusal};
use jaunt_proto::is_kube_session_id;
use jaunt_tunnel::StreamKind;
use support::{audit_events, audited, field, within};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_util::sync::CancellationToken;

fn browser(text: &str) -> SocketAddr {
    text.parse().unwrap()
}

async fn connect(
    fixture: &Fixture,
    cluster: &str,
    client_addr: SocketAddr,
    shutdown: &CancellationToken,
) -> Result<InProcessKubeConnection, StreamRefusal> {
    fixture
        .gate
        .connect_kube_in_process(InProcessKube {
            cluster: cluster.to_owned(),
            client_addr,
            shutdown: shutdown.clone(),
        })
        .await
}

fn kube_name(cluster: &str) -> String {
    format!("{cluster}.kube.{}", fixture::DOMAIN)
}

#[tokio::test]
async fn an_in_process_stream_reaches_the_agent_with_the_browser_address_and_unchanged_bytes() {
    let reply = noise(5, 150_000);
    let mut fixture = Fixture::start(Options {
        reply: Reply::AfterEnd(Arc::new(reply.clone())),
        ..Options::default()
    })
    .await;
    let client_addr = browser("198.51.100.7:51000");
    let token = CancellationToken::new();
    let connection = connect(&fixture, CLUSTER, client_addr, &token)
        .await
        .unwrap();
    assert!(is_kube_session_id(&connection.session_id));
    let AgentEvent::Opened(meta) = fixture.next_event().await else {
        panic!("the stream did not open before the entry returned");
    };
    assert_eq!(meta.kind(), StreamKind::Kube);
    assert_eq!(meta.service().map(|name| name.as_str()), Some(CLUSTER));
    assert_eq!(meta.session().as_str(), connection.session_id);
    assert_eq!(meta.client(), client_addr.to_string());

    let served = tokio::spawn(connection.serve);
    let mut stream = connection.stream;
    let sent = noise(9, 200_000);
    stream.write_all(&sent).await.unwrap();
    stream.shutdown().await.unwrap();
    let AgentEvent::Received(received) = fixture.next_event().await else {
        panic!("the agent did not report the bytes");
    };
    assert!(received == sent, "{} bytes arrived", received.len());
    let back = read_all(&mut stream).await.unwrap();
    assert!(back == reply, "{} bytes came back", back.len());
    within("the in-process splice", served).await.unwrap();

    let connected = audited("the in-process connect", |event| {
        field(event, "event") == "gate.kube.connect"
            && field(event, "client_addr") == client_addr.to_string()
    })
    .await;
    assert_eq!(field(&connected, "peer_addr"), "in-process");
    assert_eq!(field(&connected, "service"), CLUSTER);
    assert_eq!(field(&connected, "node_id"), NODE);
    assert_eq!(field(&connected, "session_id"), connection.session_id);
    let closed = audited("the in-process stream end", |event| {
        field(event, "event") == "gate.kube.stream"
            && field(event, "session_id") == connection.session_id
    })
    .await;
    assert_eq!(field(&closed, "outcome"), "closed");
    assert_eq!(field(&closed, "reason"), "closed");
    assert_eq!(field(&closed, "client_addr"), client_addr.to_string());
    assert_eq!(field(&closed, "node_id"), NODE);
    assert_eq!(field(&closed, "bytes_up"), sent.len().to_string());
    assert_eq!(field(&closed, "bytes_down"), reply.len().to_string());
    fixture.idle().await;
    fixture.stop().await;
}

#[tokio::test]
async fn an_in_process_refusal_comes_back_typed_before_any_byte() {
    let fixture = Fixture::start(Options {
        served: vec![StreamKind::Db],
        ..Options::default()
    })
    .await;
    let client_addr = browser("198.51.100.8:0");
    let token = CancellationToken::new();
    for (cluster, reason) in [
        ("ghost", StreamRefusal::UnknownCluster),
        ("orphan", StreamRefusal::NodeNotConnected),
        (CLUSTER, StreamRefusal::KindNotServed),
    ] {
        let refused = connect(&fixture, cluster, client_addr, &token).await;
        assert_eq!(refused.err(), Some(reason), "{cluster}");
        assert_eq!(fixture.gate.kube_refused(reason), 1, "{cluster}");
    }
    for unnamed in ["Prod", "a.b", "", "x_y", "prod.kube.svc.test"] {
        let refused = connect(&fixture, unnamed, client_addr, &token).await;
        assert_eq!(
            refused.err(),
            Some(StreamRefusal::UnknownCluster),
            "{unnamed:?}"
        );
        assert_eq!(fixture.control.locates_of(unnamed), 0, "{unnamed:?}");
    }
    assert_eq!(fixture.gate.kube_refused(StreamRefusal::UnknownCluster), 6);
    let cancelled = CancellationToken::new();
    cancelled.cancel();
    let locates = fixture.control.locates();
    assert_eq!(
        connect(&fixture, "fresh", client_addr, &cancelled)
            .await
            .err(),
        Some(StreamRefusal::AgentUnavailable)
    );
    assert_eq!(fixture.control.locates(), locates);
    let connects: Vec<_> = audit_events()
        .into_iter()
        .filter(|event| {
            field(event, "event") == "gate.kube.connect"
                && field(event, "client_addr") == client_addr.to_string()
        })
        .collect();
    assert!(connects.is_empty(), "{connects:?}");
    fixture.idle().await;
    fixture.stop().await;
}

#[tokio::test]
async fn an_address_over_its_limit_is_refused_before_control_is_asked_where_the_cluster_is() {
    let mut fixture = Fixture::start(Options {
        configure: |config| config.kube_streams_per_address = 1,
        ..Options::default()
    })
    .await;
    let token = CancellationToken::new();
    let held = connect(&fixture, CLUSTER, browser("192.0.2.9:40001"), &token)
        .await
        .unwrap();
    let AgentEvent::Opened(_) = fixture.next_event().await else {
        panic!("the first stream did not open");
    };
    assert_eq!(
        connect(&fixture, "never-asked", browser("192.0.2.9:40002"), &token)
            .await
            .err(),
        Some(StreamRefusal::AddressLimit)
    );
    assert_eq!(fixture.control.locates_of("never-asked"), 0);
    drop(held);
    fixture.idle().await;
    fixture.stop().await;
}

#[tokio::test]
async fn in_process_streams_count_against_the_browser_address_and_the_cluster() {
    let mut fixture = Fixture::start(Options {
        proxied: true,
        configure: |config| {
            config.kube_streams_per_address = 1;
            config.kube_streams_per_cluster = 2;
        },
        ..Options::default()
    })
    .await;
    let token = CancellationToken::new();
    let first = connect(&fixture, CLUSTER, browser("192.0.2.1:40001"), &token)
        .await
        .unwrap();
    let AgentEvent::Opened(_) = fixture.next_event().await else {
        panic!("the first stream did not open");
    };
    assert_eq!(
        connect(&fixture, CLUSTER, browser("192.0.2.1:40002"), &token)
            .await
            .err(),
        Some(StreamRefusal::AddressLimit)
    );
    let mut network = fixture.tcp([192, 0, 2, 1]).await;
    network
        .write_all(&hello(Some(&kube_name(CLUSTER))))
        .await
        .unwrap();
    assert!(closed_without_bytes(&mut network).await);
    assert_eq!(fixture.gate.kube_refused(StreamRefusal::AddressLimit), 2);
    let second = connect(&fixture, CLUSTER, browser("192.0.2.2:40003"), &token)
        .await
        .unwrap();
    let AgentEvent::Opened(_) = fixture.next_event().await else {
        panic!("the second stream did not open");
    };
    assert_eq!(
        connect(&fixture, CLUSTER, browser("192.0.2.3:40004"), &token)
            .await
            .err(),
        Some(StreamRefusal::ClusterLimit)
    );
    let stats = fixture.gate.stats();
    assert_eq!(
        (
            stats.kube_streams,
            stats.kube_addresses,
            stats.kube_clusters
        ),
        (2, 2, 1)
    );
    drop((first, second));
    fixture.idle().await;
    fixture.stop().await;
}

#[tokio::test]
async fn cancelling_an_in_process_stream_ends_the_splice_and_frees_its_slots() {
    let burst = noise(3, 4096);
    let mut fixture = Fixture::start(Options {
        reply: Reply::Burst(Arc::new(burst.clone())),
        ..Options::default()
    })
    .await;
    let token = CancellationToken::new();
    let connection = connect(&fixture, CLUSTER, browser("203.0.113.5:0"), &token)
        .await
        .unwrap();
    let AgentEvent::Opened(_) = fixture.next_event().await else {
        panic!("the stream did not open");
    };
    let served = tokio::spawn(connection.serve);
    let mut stream = connection.stream;
    let mut first = vec![0_u8; burst.len()];
    within("the agent burst", stream.read_exact(&mut first))
        .await
        .unwrap();
    assert!(first == burst);
    token.cancel();
    within("the cancelled splice", served).await.unwrap();
    assert_eq!(read_all(&mut stream).await.unwrap(), Vec::<u8>::new());
    let closed = audited("the cancelled stream end", |event| {
        field(event, "event") == "gate.kube.stream"
            && field(event, "session_id") == connection.session_id
    })
    .await;
    assert_eq!(field(&closed, "reason"), "shutdown");
    fixture.idle().await;
    fixture.stop().await;
}
