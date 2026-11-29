use std::net::SocketAddr;
use std::time::Duration;

use jaunt_audit::new_denial_reference;

use crate::web::terminal::audit::DenialLog;

pub(crate) struct KubeDenial<'a> {
    pub(crate) user_id: &'a str,
    pub(crate) session_id: Option<&'a str>,
    pub(crate) reason: &'a str,
    pub(crate) reference: Option<&'a str>,
    pub(crate) cluster: &'a str,
    pub(crate) namespace: Option<&'a str>,
    pub(crate) pod: Option<&'a str>,
    pub(crate) container: Option<&'a str>,
    pub(crate) client_addr: Option<SocketAddr>,
    pub(crate) phase: Option<&'a str>,
}

pub(crate) fn denied(log: &DenialLog, denial: &KubeDenial<'_>, now: Duration) -> Option<String> {
    let Some(suppressed) = log.admit(denial.user_id, now) else {
        return denial.reference.map(str::to_owned);
    };
    let reference = denial
        .reference
        .map_or_else(new_denial_reference, str::to_owned);
    let client_addr = denial
        .client_addr
        .map(|addr| addr.to_string())
        .unwrap_or_default();
    tracing::info!(
        target: "jaunt::audit",
        event = "terminal.kube.denied",
        user_id = denial.user_id,
        session_id = denial.session_id,
        reason = denial.reason,
        "ref" = reference.as_str(),
        cluster = denial.cluster,
        namespace = denial.namespace,
        pod = denial.pod,
        container = denial.container,
        phase = denial.phase,
        client_addr = client_addr.as_str(),
        suppressed
    );
    Some(reference)
}

pub(crate) struct KubeOpened<'a> {
    pub(crate) user_id: &'a str,
    pub(crate) session_id: &'a str,
    pub(crate) node_id: &'a str,
    pub(crate) cluster: &'a str,
    pub(crate) namespace: &'a str,
    pub(crate) pod: &'a str,
    pub(crate) container: Option<&'a str>,
    pub(crate) kube_user: Option<&'a str>,
    pub(crate) serial: u64,
    pub(crate) client_addr: SocketAddr,
}

pub(crate) fn opened(opened: &KubeOpened<'_>) {
    tracing::info!(
        target: "jaunt::audit",
        event = "terminal.kube.opened",
        user_id = opened.user_id,
        session_id = opened.session_id,
        node_id = opened.node_id,
        cluster = opened.cluster,
        namespace = opened.namespace,
        pod = opened.pod,
        container = opened.container,
        kube_user = opened.kube_user,
        serial = opened.serial,
        client_addr = %opened.client_addr
    );
}

pub(crate) struct KubeClosed<'a> {
    pub(crate) user_id: &'a str,
    pub(crate) session_id: &'a str,
    pub(crate) reason: &'a str,
    pub(crate) exit_status: Option<u8>,
    pub(crate) bytes_in: u64,
    pub(crate) bytes_out: u64,
    pub(crate) duration: Duration,
    pub(crate) serial: u64,
    pub(crate) reference: Option<&'a str>,
}

pub(crate) fn closed(closed: &KubeClosed<'_>) {
    tracing::info!(
        target: "jaunt::audit",
        event = "terminal.kube.closed",
        user_id = closed.user_id,
        session_id = closed.session_id,
        reason = closed.reason,
        exit_status = closed.exit_status.map(u64::from),
        bytes_in = closed.bytes_in,
        bytes_out = closed.bytes_out,
        duration_ms = u64::try_from(closed.duration.as_millis()).unwrap_or(u64::MAX),
        serial = closed.serial,
        "ref" = closed.reference
    );
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::fmt::Debug;
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use tracing::field::{Field, Visit};
    use tracing::span::{Attributes, Id, Record};
    use tracing::{Event, Metadata, Subscriber};

    use super::{KubeDenial, denied};
    use crate::web::terminal::audit::DenialLog;

    type Line = BTreeMap<String, String>;

    #[derive(Clone, Default)]
    struct Lines(Arc<Mutex<Vec<Line>>>);

    struct Fields<'a>(&'a mut Line);

    impl Visit for Fields<'_> {
        fn record_debug(&mut self, field: &Field, value: &dyn Debug) {
            self.0.insert(field.name().to_owned(), format!("{value:?}"));
        }

        fn record_str(&mut self, field: &Field, value: &str) {
            self.0.insert(field.name().to_owned(), value.to_owned());
        }
    }

    impl Subscriber for Lines {
        fn enabled(&self, _: &Metadata<'_>) -> bool {
            true
        }

        fn new_span(&self, _: &Attributes<'_>) -> Id {
            Id::from_u64(1)
        }

        fn record(&self, _: &Id, _: &Record<'_>) {}

        fn record_follows_from(&self, _: &Id, _: &Id) {}

        fn event(&self, event: &Event<'_>) {
            let mut line = Line::new();
            event.record(&mut Fields(&mut line));
            self.0.lock().unwrap().push(line);
        }

        fn enter(&self, _: &Id) {}

        fn exit(&self, _: &Id) {}
    }

    fn denial<'a>(user_id: &'a str, phase: Option<&'a str>) -> KubeDenial<'a> {
        KubeDenial {
            user_id,
            session_id: None,
            reason: "denied",
            reference: None,
            cluster: "prod-eu",
            namespace: Some("shop"),
            pod: None,
            container: None,
            client_addr: None,
            phase,
        }
    }

    #[test]
    fn kube_denials_are_logged_a_few_times_per_user_then_counted_into_the_next_line() {
        let log = DenialLog::default();
        let lines = Lines::default();
        let at = Duration::from_secs(100);
        let references: Vec<Option<String>> =
            tracing::subscriber::with_default(lines.clone(), || {
                let mut references: Vec<Option<String>> = (0..7)
                    .map(|_| denied(&log, &denial("alice", None), at))
                    .collect();
                references.push(denied(&log, &denial("bob", Some("list")), at));
                references
            });
        assert!(references[..5].iter().all(|reference| {
            reference
                .as_deref()
                .is_some_and(jaunt_proto::is_denial_reference)
        }));
        assert!(references[5..7].iter().all(Option::is_none));
        let lines = lines.0.lock().unwrap().clone();
        assert_eq!(lines.len(), 6);
        assert!(
            lines
                .iter()
                .all(|line| line["event"] == "terminal.kube.denied")
        );
        assert_eq!(lines[0]["suppressed"], "0");
        assert!(!lines[0].contains_key("phase") && !lines[0].contains_key("pod"));
        assert_eq!(
            (
                lines[5]["user_id"].as_str(),
                lines[5]["phase"].as_str(),
                lines[5]["suppressed"].as_str(),
                lines[5]["namespace"].as_str()
            ),
            ("bob", "list", "2", "shop")
        );
    }
}
