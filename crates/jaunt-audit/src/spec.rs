#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FieldKind {
    Text(usize),
    Int,
    Bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FieldSpec {
    pub name: &'static str,
    pub kind: FieldKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActorRule {
    Anonymous,
    System,
    User(&'static str),
    Node(&'static str),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Class {
    Critical,
    Noisy,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EventSpec {
    pub name: &'static str,
    pub class: Class,
    pub emitted: &'static str,
    pub actor: ActorRule,
    pub node: Option<&'static str>,
    pub session: Option<&'static str>,
    pub policy_hash: Option<&'static str>,
    pub fields: &'static [FieldSpec],
}

pub const ENVELOPE_TEXT_MAX: usize = 128;

pub const DISCARDED_FIELDS: &[&str] = &["event", "message", "email"];

const ID: FieldKind = FieldKind::Text(64);
const SHORT: FieldKind = FieldKind::Text(32);
const NAME: FieldKind = FieldKind::Text(128);
const ADDR: FieldKind = FieldKind::Text(64);
const HOST: FieldKind = FieldKind::Text(255);
const LIST: FieldKind = FieldKind::Text(512);
const ACCOUNT_GROUPS: FieldKind = FieldKind::Text(1100);
const NETWORKS: FieldKind = FieldKind::Text(720);
const ALLOWANCES: FieldKind = FieldKind::Text(jaunt_proto::MAX_JOIN_TOKEN_SERVICES_TEXT);
const SERVICE_ADDRESS: FieldKind = FieldKind::Text(272);
const SERVICE_SETTINGS: FieldKind = FieldKind::Text(4096);
const ERROR: FieldKind = FieldKind::Text(256);
const QUERY: FieldKind = FieldKind::Text(jaunt_proto::MAX_QUERY_BYTES as usize);
const DIGEST: FieldKind = FieldKind::Text(64);
const DB_MESSAGE: FieldKind = FieldKind::Text(512);
const INT: FieldKind = FieldKind::Int;
const BOOL: FieldKind = FieldKind::Bool;

const NODE: Option<&str> = Some("node_id");
const SESSION: Option<&str> = Some("session_id");
const HASH: Option<&str> = Some("policy_hash");

macro_rules! class_or_critical {
    () => {
        Class::Critical
    };
    ($class:expr) => {
        $class
    };
}

macro_rules! events {
    ($(
        $variant:ident => (
            $name:literal,
            $emitted:literal,
            $actor:expr,
            $node:expr,
            $session:expr,
            $hash:expr,
            [$(($field:literal, $kind:expr)),* $(,)?]
            $(, $class:expr)?
        )
    ),* $(,)?) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        pub enum EventType {
            $($variant),*
        }

        impl EventType {
            pub const ALL: &'static [EventType] = &[$(EventType::$variant),*];

            pub fn class(self) -> Class {
                self.spec().class
            }

            pub fn spec(self) -> &'static EventSpec {
                match self {
                    $(EventType::$variant => &EventSpec {
                        name: $name,
                        class: class_or_critical!($($class)?),
                        emitted: $emitted,
                        actor: $actor,
                        node: $node,
                        session: $session,
                        policy_hash: $hash,
                        fields: &[$(FieldSpec { name: $field, kind: $kind }),*],
                    }),*
                }
            }
        }
    };
}

events! {
    LoginStarted => ("login.started", "login.started", ActorRule::Anonymous, None, None, None,
        [("login_id", ID)]),
    LoginApproved => ("login.approved", "login.approved", ActorRule::User("user_id"), None, None, None,
        [("login_id", ID), ("kind", SHORT)]),
    LoginDenied => ("login.denied", "login.denied", ActorRule::Anonymous, None, None, None,
        [("login_id", ID), ("reason", NAME)]),
    LoginFinishFailed => ("login.finish_failed", "login.finish_failed", ActorRule::User("user_id"), None, None, None,
        [("login_id", ID), ("reason", NAME)]),
    LoginDeviceStarted => ("login.device.started", "login.device.started", ActorRule::Anonymous, None, None, None,
        [("login_id", ID), ("ip", ADDR)]),
    LoginDeviceCodeFailed => ("login.device.code_failed", "login.device.code_failed", ActorRule::Anonymous, None, None, None,
        [("ip", ADDR)], Class::Noisy),
    LoginDeviceLockedOut => ("login.device.locked_out", "login.device.locked_out", ActorRule::Anonymous, None, None, None,
        [("ip", ADDR), ("reason", NAME)]),
    LoginDeviceContinued => ("login.device.continued", "login.device.continued", ActorRule::Anonymous, None, None, None,
        [("login_id", ID)]),
    LoginWebStarted => ("login.web.started", "web.login.started", ActorRule::Anonymous, None, None, None,
        [("login_id", ID)]),
    LoginWebSessionCreated => ("login.web.session_created", "web.session.created", ActorRule::User("user_id"), None, None, None,
        [("login_id", ID), ("ip", ADDR), ("expires_at", INT)]),
    LoginWebSessionEnded => ("login.web.session_ended", "web.session.ended", ActorRule::User("user_id"), None, None, None,
        [("reason", NAME)]),
    CertIssued => ("cert.issued", "cert.issued", ActorRule::User("user_id"), None, None, None,
        [("login_id", ID), ("serial", INT)]),
    CertRotated => ("cert.rotated", "agent.cert.rotated", ActorRule::System, None, None, None,
        [("not_after", INT)]),
    CertX509Issued => ("cert.x509.issued", "cert.x509.issued", ActorRule::User("user_id"), None, None, None,
        [("serial", INT), ("parent_serial", INT), ("valid_before", INT), ("client_addr", ADDR),
         ("origin", SHORT)]),
    CertServiceIssued => ("cert.service.issued", "cert.service.issued", ActorRule::Node("node_id"), NODE, None, None,
        [("service_id", ID), ("kind", SHORT), ("name", NAME), ("serial", INT), ("valid_before", INT)]),
    CertServiceRefused => ("cert.service.refused", "cert.service.refused", ActorRule::Node("node_id"), NODE, None, None,
        [("service_id", ID), ("reason", SHORT)]),
    CertGateIssued => ("cert.gate.issued", "cert.gate.issued", ActorRule::System, None, None, None,
        [("serial", INT), ("valid_before", INT)]),
    CertDbClientIssued => ("cert.db_client.issued", "cert.db_client.issued", ActorRule::User("user_id"), NODE, SESSION, None,
        [("serial", INT), ("db_user", NAME), ("valid_before", INT)]),
    AdminCsrfDenied => ("admin.csrf_denied", "web.csrf.denied", ActorRule::User("user_id"), None, None, None,
        [("reason", NAME)]),
    AdminEnrolmentLookedUp => ("admin.enrolment.looked_up", "admin.enrolment.looked_up", ActorRule::User("looked_up_by"), None, None, None,
        [("outcome", SHORT), ("enrollment_id", ID)]),
    AdminSignedRequest => ("admin.signed_request", "admin.signed_request", ActorRule::User("user_id"), None, None, None,
        [("decision", SHORT), ("reason", NAME), ("serial", INT), ("method", SHORT), ("path", NAME),
         ("client_addr", ADDR)]),
    AdminSignedRequestRefused => ("admin.signed_request_refused", "admin.signed_request_refused", ActorRule::Anonymous, None, None, None,
        [("reason", NAME), ("client_addr", ADDR), ("suppressed", INT)], Class::Noisy),
    TokenCreated => ("token.created", "token.created", ActorRule::User("created_by"), None, None, None,
        [("jat_id", ID), ("name", NAME), ("scope", LIST), ("cidrs", NETWORKS), ("expires_at", INT)]),
    TokenRevoked => ("token.revoked", "token.revoked", ActorRule::User("revoked_by"), None, None, None,
        [("jat_id", ID), ("name", NAME), ("creator", ID)]),
    TokenUsed => ("token.used", "token.used", ActorRule::User("user_id"), None, None, None,
        [("jat_id", ID), ("permission", NAME), ("decision", SHORT), ("reason", NAME), ("client_addr", ADDR),
         ("suppressed", INT)], Class::Noisy),
    TokenRefused => ("token.refused", "token.refused", ActorRule::Anonymous, None, None, None,
        [("reason", NAME), ("client_addr", ADDR), ("suppressed", INT)], Class::Noisy),
    AuthzDeny => ("authz.deny", "authz.deny", ActorRule::User("user_id"), NODE, SESSION, HASH,
        [("phase", SHORT), ("reason", NAME), ("permission", NAME), ("serial", INT), ("node_name", NAME),
         ("login", NAME), ("client_addr", ADDR)]),
    SessionRouted => ("session.routed", "session.routed", ActorRule::User("user_id"), NODE, SESSION, HASH,
        [("serial", INT), ("node_name", NAME), ("client_addr", ADDR)]),
    SessionStart => ("session.start", "session.start", ActorRule::User("user_id"), NODE, SESSION, HASH,
        [("serial", INT), ("login", NAME), ("pty", BOOL), ("port_forwarding", BOOL), ("record_input", BOOL),
         ("max_duration_secs", INT), ("roles", LIST), ("client_addr", ADDR)]),
    SessionEnd => ("session.end", "session.end", ActorRule::User("user_id"), NODE, SESSION, None,
        [("serial", INT), ("login", NAME), ("exit_status", INT), ("bytes_in", INT), ("bytes_out", INT),
         ("recording_incomplete", BOOL), ("outcome", SHORT), ("late", BOOL), ("state_before", SHORT),
         ("kind", SHORT), ("service", NAME)]),
    SessionEndRejected => ("session.end_rejected", "session.end.rejected", ActorRule::Node("node_id"), NODE, SESSION, None,
        [("reason", NAME)]),
    SessionTerminated => ("session.terminated", "session.terminated", ActorRule::User("user_id"), NODE, SESSION, None,
        [("serial", INT), ("reason", ERROR), ("by", ID)]),
    AuthzServiceDeny => ("authz.service.deny", "authz.service.deny", ActorRule::User("user_id"), NODE, SESSION, HASH,
        [("phase", SHORT), ("kind", SHORT), ("service", NAME), ("reason", NAME), ("serial", INT), ("login", NAME),
         ("db_name", NAME), ("client_addr", ADDR)], Class::Noisy),
    SessionServiceRouted => ("session.service.routed", "session.service.routed", ActorRule::User("user_id"), NODE, SESSION, HASH,
        [("kind", SHORT), ("service", NAME), ("serial", INT), ("client_addr", ADDR)]),
    SessionServiceStart => ("session.service.start", "session.service.start", ActorRule::User("user_id"), NODE, SESSION, HASH,
        [("kind", SHORT), ("service", NAME), ("serial", INT), ("roles", LIST), ("login", NAME), ("db_name", NAME),
         ("users", LIST), ("groups", LIST), ("record_exec", BOOL), ("record_input", BOOL), ("max_duration_secs", INT),
         ("db_client_serial", INT), ("client_addr", ADDR)]),
    SessionServiceEnd => ("session.service.end", "session.service.end", ActorRule::User("user_id"), NODE, SESSION, None,
        [("serial", INT), ("kind", SHORT), ("outcome", SHORT), ("bytes_in", INT), ("bytes_out", INT),
         ("late", BOOL)]),
    RevokeCreated => ("revoke.created", "revoke.created", ActorRule::User("created_by"), None, None, None,
        [("revocation_id", ID), ("kind", SHORT), ("subject", ID), ("reason", ERROR),
         ("web_sessions_ended", INT), ("api_access_removed", INT)]),
    RevokeRemoved => ("revoke.removed", "revoke.removed", ActorRule::User("removed_by"), None, None, None,
        [("revocation_id", ID), ("kind", SHORT), ("subject", ID)]),
    GateConnect => ("gate.connect", "gate.ssh.connect", ActorRule::Anonymous, None, None, None,
        [("client_addr", ADDR), ("peer_addr", ADDR), ("proxied", BOOL)], Class::Noisy),
    GateAuth => ("gate.auth", "gate.ssh.auth", ActorRule::User("user_id"), None, None, None,
        [("outcome", SHORT), ("reason", NAME), ("client_addr", ADDR), ("serial", INT), ("login", NAME)]),
    GateSessionRefused => ("gate.session_refused", "gate.ssh.session_refused", ActorRule::Anonymous, None, None, None,
        [("client_addr", ADDR)], Class::Noisy),
    GateForward => ("gate.forward", "gate.ssh.forward", ActorRule::Anonymous, None, SESSION, None,
        [("outcome", NAME), ("node", NAME), ("client_addr", ADDR)]),
    GateStreamEnd => ("gate.stream_end", "gate.ssh.stream_end", ActorRule::Anonymous, None, SESSION, None,
        [("node", NAME), ("client_addr", ADDR), ("bytes_up", INT), ("bytes_down", INT), ("duration_ms", INT), ("reason", NAME)]),
    GateDisconnect => ("gate.disconnect", "gate.ssh.disconnect", ActorRule::Anonymous, None, None, None,
        [("client_addr", ADDR), ("reason", NAME)], Class::Noisy),
    GateTerminated => ("gate.terminated", "gate.ssh.terminated", ActorRule::User("user_id"), None, None, None,
        [("serial", INT), ("reason", NAME), ("connections", INT)]),
    AgentConnected => ("agent.connected", "agent.connected", ActorRule::Node("node_id"), NODE, None, None,
        [("remote_addr", ADDR), ("alpn", SHORT), ("replaced", BOOL)]),
    AgentDisconnected => ("agent.disconnected", "agent.disconnected", ActorRule::Node("node_id"), NODE, None, None,
        [("reason", NAME), ("alpn", SHORT)]),
    AgentRejected => ("agent.rejected", "agent.rejected", ActorRule::Anonymous, NODE, None, None,
        [("reason", NAME), ("remote_addr", ADDR)], Class::Noisy),
    AgentTrustServed => ("agent.trust.served", "agent.trust.served", ActorRule::Node("node_id"), NODE, None, None,
        [("keys", INT), ("trust_id", ID)]),
    NodeEnrollRequested => ("node.enroll.requested", "node.enroll.requested", ActorRule::Anonymous, None, None, None,
        [("enrollment_id", ID), ("name", NAME), ("hostname", HOST), ("source_ip", ADDR),
         ("source_network", ADDR), ("agent_version", SHORT), ("replace", BOOL)]),
    NodeEnrollApproved => ("node.enroll.approved", "node.enroll.approved", ActorRule::User("approved_by"), NODE, None, None,
        [("enrollment_id", ID), ("name", NAME), ("replaced_node_id", ID)]),
    NodeEnrollRejected => ("node.enroll.rejected", "node.enroll.rejected", ActorRule::User("rejected_by"), None, None, None,
        [("enrollment_id", ID), ("name", NAME)]),
    NodeEnrollExpired => ("node.enroll.expired", "node.enroll.expired", ActorRule::System, None, None, None,
        [("enrollment_id", ID), ("name", NAME)]),
    NodeEnrollDelivered => ("node.enroll.delivered", "node.enroll.delivered", ActorRule::Node("node_id"), NODE, None, None,
        [("enrollment_id", ID), ("name", NAME), ("x509_serial", ID), ("ssh_serial", ID)]),
    NodeRemoved => ("node.removed", "node.removed", ActorRule::User("removed_by"), NODE, None, None,
        [("name", NAME), ("reason", NAME)]),
    NodeCertRenewed => ("node.cert.renewed", "node.cert.renewed", ActorRule::Node("node_id"), NODE, None, None,
        [("name", NAME), ("x509_serial", ID), ("ssh_serial", ID), ("rotated", BOOL)]),
    JoinTokenCreated => ("join_token.created", "join_token.created", ActorRule::User("created_by"), None, None, None,
        [("join_id", ID), ("name", NAME), ("name_prefix", NAME), ("labels", LIST), ("services", ALLOWANCES),
         ("max_uses", INT), ("expires_at", INT), ("allow_replace", BOOL)]),
    JoinTokenUsed => ("join_token.used", "join_token.used", ActorRule::Anonymous, NODE, None, None,
        [("join_id", ID), ("enrollment_id", ID), ("name", NAME), ("uses_left", INT),
         ("replaced_node_id", ID), ("source_ip", ADDR), ("source_network", ADDR)]),
    JoinTokenRefused => ("join_token.refused", "join_token.refused", ActorRule::Anonymous, None, None, None,
        [("reason", SHORT), ("join_id", ID), ("name", NAME), ("source_ip", ADDR), ("source_network", ADDR)],
        Class::Noisy),
    JoinTokenRevoked => ("join_token.revoked", "join_token.revoked", ActorRule::User("revoked_by"), None, None, None,
        [("join_id", ID), ("uses_left", INT)]),
    NodeSshChanged => ("node.ssh_changed", "node.ssh_changed", ActorRule::Node("node_id"), NODE, None, None,
        [("ssh_enabled", BOOL)]),
    ServiceAnnounceRefused => ("service.announce_refused", "service.announce_refused", ActorRule::Node("node_id"), NODE, None, None,
        [("reason", SHORT)], Class::Noisy),
    ServiceRequested => ("service.requested", "service.requested", ActorRule::Node("node_id"), NODE, None, None,
        [("service_id", ID), ("kind", SHORT), ("name", NAME), ("revision", INT), ("labels", LIST),
         ("change", SHORT)]),
    ServiceSuperseded => ("service.superseded", "service.superseded", ActorRule::Node("node_id"), NODE, None, None,
        [("service_id", ID), ("kind", SHORT), ("name", NAME), ("revision", INT)]),
    ServiceWithdrawn => ("service.withdrawn", "service.withdrawn", ActorRule::Node("node_id"), NODE, None, None,
        [("service_id", ID), ("kind", SHORT), ("name", NAME), ("revision", INT), ("state", SHORT)]),
    ServiceReannounced => ("service.reannounced", "service.reannounced", ActorRule::Node("node_id"), NODE, None, None,
        [("service_id", ID), ("kind", SHORT), ("name", NAME), ("revision", INT), ("state", SHORT)]),
    ServiceOutOfSync => ("service.out_of_sync", "service.out_of_sync", ActorRule::Node("node_id"), NODE, None, None,
        [("service_id", ID), ("kind", SHORT), ("name", NAME), ("revision", INT)]),
    ServiceInSync => ("service.in_sync", "service.in_sync", ActorRule::Node("node_id"), NODE, None, None,
        [("service_id", ID), ("kind", SHORT), ("name", NAME), ("revision", INT)]),
    ServiceApproved => ("service.approved", "service.approved", ActorRule::User("approved_by"), NODE, None, None,
        [("service_id", ID), ("kind", SHORT), ("name", NAME), ("revision", INT), ("labels", LIST),
         ("labels_overridden", BOOL), ("replaced_id", ID), ("address", SERVICE_ADDRESS),
         ("settings", SERVICE_SETTINGS)]),
    ServiceRejected => ("service.rejected", "service.rejected", ActorRule::User("rejected_by"), NODE, None, None,
        [("service_id", ID), ("kind", SHORT), ("name", NAME), ("revision", INT),
         ("address", SERVICE_ADDRESS), ("settings", SERVICE_SETTINGS), ("rejection_id", ID),
         ("fingerprint", DIGEST)]),
    ServiceRemoved => ("service.removed", "service.removed", ActorRule::User("removed_by"), NODE, None, None,
        [("service_id", ID), ("kind", SHORT), ("name", NAME), ("revision", INT)]),
    ServiceRejectionForgotten => ("service.rejection_forgotten", "service.rejection_forgotten", ActorRule::User("forgotten_by"), NODE, None, None,
        [("rejection_id", ID), ("kind", SHORT), ("name", NAME), ("fingerprint", DIGEST),
         ("requested", ID)]),
    ServiceRejectionEvicted => ("service.rejection_evicted", "service.rejection_evicted", ActorRule::User("evicted_by"), NODE, None, None,
        [("rejection_id", ID), ("kind", SHORT), ("name", NAME), ("fingerprint", DIGEST),
         ("rejected_at", INT)]),
    RecordingCompleted => ("recording.completed", "recording.completed", ActorRule::Node("node_id"), NODE, SESSION, None,
        [("chunks", INT), ("raw_bytes", INT), ("incomplete", BOOL), ("input_recorded", BOOL)]),
    RecordingRejected => ("recording.rejected", "recording.rejected", ActorRule::Node("node_id"), NODE, SESSION, None,
        [("reason", NAME), ("suppressed", INT)], Class::Noisy),
    RecordingViewed => ("recording.viewed", "recording.viewed", ActorRule::User("user_id"), None, SESSION, None,
        [("kind", SHORT), ("jat_id", ID)]),
    RecordingMismatch => ("recording.mismatch", "recording.mismatch", ActorRule::Node("node_id"), NODE, SESSION, None,
        [("manifest_incomplete", BOOL), ("session_incomplete", BOOL)]),
    PolicyReload => ("policy.reload", "policy.reload", ActorRule::System, None, None, Some("hash"),
        [("applied", BOOL), ("error_count", INT), ("error_1", ERROR), ("error_2", ERROR), ("error_3", ERROR)]),
    LoginCallbackRefused => ("login.callback_refused", "login.callback_refused", ActorRule::Anonymous, None, None, None,
        [("reason", SHORT), ("client", ADDR), ("suppressed", INT)], Class::Noisy),
    HttpRateLimited => ("http.rate_limited", "http.rate_limited", ActorRule::Anonymous, None, None, None,
        [("endpoint", SHORT), ("client", ADDR), ("retry_after", INT), ("suppressed", INT)], Class::Noisy),
    HttpConnectionLimited => ("http.connection_limited", "http.connection_limited", ActorRule::Anonymous, None, None, None,
        [("peer_addr", ADDR), ("reason", SHORT), ("suppressed", INT)], Class::Noisy),
    HttpClientIpHeaderIgnored => ("http.client_ip_header_ignored", "http.client_ip_header_ignored", ActorRule::Anonymous, None, None, None,
        [("peer_addr", ADDR), ("total", INT), ("suppressed", INT)], Class::Noisy),
    GateLimited => ("gate.limited", "gate.ssh.limited", ActorRule::Anonymous, None, None, None,
        [("client", ADDR), ("reason", SHORT), ("suppressed", INT)], Class::Noisy),
    AgentLimited => ("agent.limited", "agent.limited", ActorRule::Anonymous, None, None, None,
        [("client", ADDR), ("reason", SHORT), ("suppressed", INT)], Class::Noisy),
    GateTlsRefused => ("gate.tls.refused", "gate.tls.refused", ActorRule::Anonymous, None, None, None,
        [("client", ADDR), ("reason", SHORT), ("suppressed", INT)], Class::Noisy),
    GateKubeStream => ("gate.kube.stream", "gate.kube.stream", ActorRule::Anonymous, NODE, SESSION, None,
        [("outcome", SHORT), ("reason", SHORT), ("service", NAME), ("client_addr", ADDR), ("bytes_up", INT),
         ("bytes_down", INT), ("duration_ms", INT), ("suppressed", INT)], Class::Noisy),
    GateKubeConnect => ("gate.kube.connect", "gate.kube.connect", ActorRule::Anonymous, NODE, SESSION, None,
        [("client_addr", ADDR), ("peer_addr", ADDR), ("service", NAME)], Class::Noisy),
    GateSvcStream => ("gate.svc.stream", "gate.svc.stream", ActorRule::User("user_id"), NODE, SESSION, None,
        [("outcome", SHORT), ("reason", SHORT), ("kind", SHORT), ("service", NAME), ("serial", INT),
         ("client_addr", ADDR), ("bytes_up", INT), ("bytes_down", INT), ("duration_ms", INT),
         ("suppressed", INT)], Class::Noisy),
    CaKeyAdded => ("ca.key.added", "ca.key.added", ActorRule::User("changed_by"), None, None, None,
        [("kind", SHORT), ("fp", ID)]),
    CaKeyPromoted => ("ca.key.promoted", "ca.key.promoted", ActorRule::User("changed_by"), None, None, None,
        [("kind", SHORT), ("fp", ID), ("forced", BOOL), ("blocked", BOOL), ("nodes_behind", INT),
         ("old_unexpired", INT)]),
    CaKeyRetired => ("ca.key.retired", "ca.key.retired", ActorRule::User("changed_by"), None, None, None,
        [("kind", SHORT), ("fp", ID), ("forced", BOOL), ("blocked", BOOL), ("old_unexpired", INT),
         ("nodes_old", INT)]),
    CaReloaded => ("ca.reloaded", "ca.reloaded", ActorRule::System, None, None, None,
        [("kind", SHORT), ("trust_id", ID), ("active_fp", ID)]),
    CaReloadFailed => ("ca.reload.failed", "ca.reload.failed", ActorRule::System, None, None, None,
        [("reason", ERROR)]),
    TerminalOpened => ("terminal.opened", "terminal.opened", ActorRule::User("user_id"), NODE, SESSION, None,
        [("node", NAME), ("login", NAME), ("serial", INT), ("client_addr", ADDR)]),
    TerminalClosed => ("terminal.closed", "terminal.closed", ActorRule::User("user_id"), NODE, SESSION, None,
        [("reason", NAME), ("bytes_in", INT), ("bytes_out", INT), ("duration_ms", INT), ("serial", INT),
         ("ref", SHORT)]),
    TerminalDenied => ("terminal.denied", "terminal.denied", ActorRule::User("user_id"), None, None, None,
        [("reason", NAME), ("node", NAME), ("login", NAME), ("client_addr", ADDR), ("suppressed", INT),
         ("ref", SHORT)],
        Class::Noisy),
    TerminalKubeOpened => ("terminal.kube.opened", "terminal.kube.opened", ActorRule::User("user_id"), NODE, SESSION, None,
        [("cluster", NAME), ("namespace", NAME), ("pod", HOST), ("container", NAME), ("kube_user", HOST),
         ("serial", INT), ("client_addr", ADDR)]),
    TerminalKubeClosed => ("terminal.kube.closed", "terminal.kube.closed", ActorRule::User("user_id"), None, SESSION, None,
        [("reason", NAME), ("exit_status", INT), ("bytes_in", INT), ("bytes_out", INT), ("duration_ms", INT),
         ("serial", INT), ("ref", SHORT)]),
    TerminalKubeDenied => ("terminal.kube.denied", "terminal.kube.denied", ActorRule::User("user_id"), None, SESSION, None,
        [("reason", NAME), ("phase", SHORT), ("cluster", NAME), ("namespace", NAME), ("pod", HOST),
         ("container", NAME), ("client_addr", ADDR), ("suppressed", INT), ("ref", SHORT)],
        Class::Noisy),
    HostUserCreated => ("host_user.created", "host_user.created", ActorRule::User("user_id"), NODE, SESSION, None,
        [("login", NAME), ("uid", INT), ("home", NAME), ("groups", ACCOUNT_GROUPS), ("ref", SHORT)]),
    HostUserRefused => ("host_user.refused", "host_user.refused", ActorRule::User("user_id"), NODE, SESSION, None,
        [("login", NAME), ("reason", SHORT), ("ref", SHORT), ("suppressed", INT)], Class::Noisy),
    HostUserHelperFailed => ("host_user.helper_failed", "host_user.helper_failed", ActorRule::User("user_id"), NODE, SESSION, None,
        [("login", NAME), ("stage", SHORT), ("exit_status", INT), ("ref", SHORT)], Class::Noisy),
    KubeSessionStart => ("kube.session.start", "kube.session.start", ActorRule::User("user_id"), NODE, SESSION, None,
        [("service", NAME), ("user", HOST), ("groups", LIST), ("client_addr", ADDR), ("observed_at", INT)]),
    KubeSessionEnd => ("kube.session.end", "kube.session.end", ActorRule::User("user_id"), NODE, SESSION, None,
        [("service", NAME), ("requests_read", INT), ("requests_write", INT), ("requests_watch", INT),
         ("requests_exec", INT), ("bytes_up", INT), ("bytes_down", INT), ("reason", SHORT), ("observed_at", INT)]),
    KubeRequest => ("kube.request", "kube.request", ActorRule::User("user_id"), NODE, SESSION, None,
        [("verb", SHORT), ("api_group", NAME), ("api_version", SHORT), ("resource", NAME), ("subresource", NAME),
         ("namespace", NAME), ("name", HOST), ("status", INT), ("duration_ms", INT), ("observed_at", INT)],
        Class::Noisy),
    KubeExecStart => ("kube.exec.start", "kube.exec.start", ActorRule::User("user_id"), NODE, SESSION, None,
        [("namespace", NAME), ("pod", HOST), ("container", NAME), ("tty", BOOL), ("exit_status", INT),
         ("bytes", INT), ("observed_at", INT)]),
    KubeExecEnd => ("kube.exec.end", "kube.exec.end", ActorRule::User("user_id"), NODE, SESSION, None,
        [("namespace", NAME), ("pod", HOST), ("container", NAME), ("tty", BOOL), ("exit_status", INT),
         ("bytes", INT), ("recording_incomplete", BOOL), ("observed_at", INT)]),
    DbSessionStart => ("db.session.start", "db.session.start", ActorRule::User("user_id"), NODE, SESSION, None,
        [("service", NAME), ("db_user", NAME), ("db_name", NAME), ("application_name", NAME), ("server", HOST),
         ("observed_at", INT)]),
    DbQuery => ("db.query", "db.query", ActorRule::User("user_id"), NODE, SESSION, None,
        [("text", QUERY), ("truncated", BOOL), ("sha256", DIGEST), ("length", INT), ("protocol", SHORT),
         ("command", SHORT), ("observed_at", INT)], Class::Noisy),
    DbError => ("db.error", "db.error", ActorRule::User("user_id"), NODE, SESSION, None,
        [("sqlstate", SHORT), ("error_message", DB_MESSAGE), ("observed_at", INT)], Class::Noisy),
    DbSessionEnd => ("db.session.end", "db.session.end", ActorRule::User("user_id"), NODE, SESSION, None,
        [("service", NAME), ("queries", INT), ("errors", INT), ("bytes", INT), ("duration_ms", INT),
         ("observed_at", INT)]),
    DbProtocolError => ("db.protocol_error", "db.protocol_error", ActorRule::User("user_id"), NODE, SESSION, None,
        [("reason", NAME), ("observed_at", INT)]),
    TcpSessionStart => ("tcp.session.start", "tcp.session.start", ActorRule::User("user_id"), NODE, SESSION, None,
        [("service", NAME), ("client_addr", ADDR), ("observed_at", INT)]),
    TcpSessionEnd => ("tcp.session.end", "tcp.session.end", ActorRule::User("user_id"), NODE, SESSION, None,
        [("service", NAME), ("bytes_up", INT), ("bytes_down", INT), ("duration_ms", INT), ("reason", SHORT),
         ("observed_at", INT)]),
    AgentEventsDropped => ("agent.events.dropped", "agent.events.dropped", ActorRule::Node("node_id"), NODE, SESSION, None,
        [("count", INT), ("reason", SHORT), ("suppressed", INT)], Class::Noisy),
    AgentEventsRefused => ("agent.events.refused", "agent.events.refused", ActorRule::Node("node_id"), NODE, None, None,
        [("reason", SHORT), ("events", INT), ("sessions", INT), ("suppressed", INT)]),
    SessionAuditIncomplete => ("session.audit_incomplete", "session.audit_incomplete", ActorRule::User("user_id"), NODE, SESSION, None,
        [("dropped_total", INT), ("reason", SHORT)]),
    SessionChildCreated => ("session.child.created", "session.child.created", ActorRule::User("user_id"), NODE, SESSION, None,
        [("parent_session_id", ID), ("kind", SHORT), ("service", NAME), ("namespace", NAME), ("pod", HOST),
         ("container", NAME), ("tty", BOOL), ("record", BOOL), ("record_input", BOOL), ("serial", INT)]),
    SessionChildRefused => ("session.child.refused", "session.child.refused", ActorRule::Node("node_id"), NODE, None, None,
        [("reason", SHORT), ("parent_session_id", ID), ("suppressed", INT)]),
}

pub const IGNORED_PREFIXES: &[&str] = &[
    "agent.ssh.",
    "agent.host_user.",
    "kube.tls.refused",
    "db.tls.refused",
    "tcp.tls.refused",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Classified {
    Mapped(EventType),
    Ignored,
    Unknown,
}

impl EventType {
    pub fn from_name(name: &str) -> Option<EventType> {
        EventType::ALL
            .iter()
            .copied()
            .find(|kind| kind.spec().name == name)
    }

    pub fn from_emitted(emitted: &str) -> Option<EventType> {
        EventType::ALL
            .iter()
            .copied()
            .find(|kind| kind.spec().emitted == emitted)
    }

    pub fn name(self) -> &'static str {
        self.spec().name
    }

    pub fn classify(emitted: &str) -> Classified {
        if let Some(kind) = EventType::from_emitted(emitted) {
            Classified::Mapped(kind)
        } else if IGNORED_PREFIXES
            .iter()
            .any(|prefix| emitted.starts_with(prefix))
        {
            Classified::Ignored
        } else {
            Classified::Unknown
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::{Classified, EventType, FieldKind};
    use crate::event::{AuditEvent, FieldValue, RawValue};
    use crate::time::Timestamp;

    #[test]
    fn names_and_emitted_names_are_unique_and_fields_never_repeat_envelope_sources() {
        let mut names = HashSet::new();
        let mut emitted = HashSet::new();
        for kind in EventType::ALL {
            let spec = kind.spec();
            assert!(names.insert(spec.name), "{}", spec.name);
            assert!(emitted.insert(spec.emitted), "{}", spec.emitted);
            let mut fields = HashSet::new();
            for field in spec.fields {
                assert!(fields.insert(field.name), "{} {}", spec.name, field.name);
                assert!(
                    !matches!(field.kind, FieldKind::Text(0)),
                    "{} {}",
                    spec.name,
                    field.name
                );
                assert!(
                    !["event", "message", "target", "id", "time", "v"].contains(&field.name),
                    "{} {}",
                    spec.name,
                    field.name
                );
            }
            let mut sources: Vec<&str> = [spec.node, spec.session, spec.policy_hash]
                .into_iter()
                .flatten()
                .collect();
            if let super::ActorRule::User(field) | super::ActorRule::Node(field) = spec.actor {
                sources.push(field);
            }
            for source in sources {
                assert!(
                    !spec.fields.iter().any(|field| field.name == source),
                    "{} {source}",
                    spec.name
                );
            }
        }
    }

    #[test]
    fn no_field_name_can_carry_a_secret_by_its_name() {
        let forbidden = [
            "token",
            "secret",
            "password",
            "key",
            "code",
            "certificate",
            "cert",
            "email",
            "verifier",
            "handle",
            "authorization",
            "cookie",
        ];
        for kind in EventType::ALL {
            for field in kind.spec().fields {
                let name = field.name;
                for word in forbidden {
                    let allowed = name == "keys" || name == "kind";
                    assert!(allowed || !name.contains(word), "{} {name}", kind.name());
                }
            }
        }
    }

    #[test]
    fn exactly_the_connection_level_noise_and_the_flood_refusals_are_in_the_noisy_class() {
        let noisy: Vec<&str> = EventType::ALL
            .iter()
            .filter(|kind| kind.class() == super::Class::Noisy)
            .map(|kind| kind.name())
            .collect();

        assert_eq!(
            noisy,
            [
                "login.device.code_failed",
                "admin.signed_request_refused",
                "token.used",
                "token.refused",
                "authz.service.deny",
                "gate.connect",
                "gate.session_refused",
                "gate.disconnect",
                "agent.rejected",
                "join_token.refused",
                "service.announce_refused",
                "recording.rejected",
                "login.callback_refused",
                "http.rate_limited",
                "http.connection_limited",
                "http.client_ip_header_ignored",
                "gate.limited",
                "agent.limited",
                "gate.tls.refused",
                "gate.kube.stream",
                "gate.kube.connect",
                "gate.svc.stream",
                "terminal.denied",
                "terminal.kube.denied",
                "host_user.refused",
                "host_user.helper_failed",
                "kube.request",
                "db.query",
                "db.error",
                "agent.events.dropped"
            ]
        );
    }

    #[test]
    fn classification_distinguishes_mapped_ignored_and_unknown_events() {
        assert_eq!(
            EventType::classify("gate.ssh.auth"),
            Classified::Mapped(EventType::GateAuth)
        );
        assert_eq!(EventType::classify("agent.ssh.end"), Classified::Ignored);
        assert_eq!(
            EventType::classify("agent.host_user.created"),
            Classified::Ignored
        );
        for agent_side in ["kube.tls.refused", "db.tls.refused", "tcp.tls.refused"] {
            assert_eq!(
                EventType::classify(agent_side),
                Classified::Ignored,
                "{agent_side}"
            );
        }
        assert_eq!(
            EventType::classify("kube.session.start"),
            Classified::Mapped(EventType::KubeSessionStart)
        );
        assert_eq!(
            EventType::classify("kube.session.begin"),
            Classified::Unknown
        );
        assert_eq!(
            EventType::classify("host_user.created"),
            Classified::Mapped(EventType::HostUserCreated)
        );
        assert_eq!(EventType::classify("revoke.thing"), Classified::Unknown);
        assert_eq!(EventType::classify(""), Classified::Unknown);
        assert_eq!(
            EventType::from_name("login.web.started"),
            Some(EventType::LoginWebStarted)
        );
        assert_eq!(EventType::from_name("web.login.started"), None);
    }

    #[test]
    fn the_events_an_agent_may_send_are_exactly_the_kube_db_and_tcp_events_of_the_spec() {
        let agent: HashSet<&str> = jaunt_proto::AGENT_EVENT_NAMES
            .iter()
            .map(|known| known.name)
            .collect();
        let spec: HashSet<&str> = EventType::ALL
            .iter()
            .map(|kind| kind.name())
            .filter(|name| {
                ["kube.", "db.", "tcp."]
                    .iter()
                    .any(|kind| name.starts_with(kind))
            })
            .collect();
        assert_eq!(agent, spec);
        for known in jaunt_proto::AGENT_EVENT_NAMES {
            let kind = EventType::from_name(known.name).unwrap();
            let spec = kind.spec();
            let expected = if known.lifecycle {
                super::Class::Critical
            } else {
                super::Class::Noisy
            };
            assert_eq!(spec.class, expected, "{}", known.name);
            assert_eq!(
                spec.actor,
                super::ActorRule::User("user_id"),
                "{}",
                known.name
            );
            assert_eq!(
                (spec.node, spec.session),
                (Some("node_id"), Some("session_id"))
            );
            assert_eq!(spec.policy_hash, None, "{}", known.name);
            assert_eq!(spec.emitted, spec.name);
            assert!(
                spec.fields
                    .iter()
                    .any(|field| field.name == "observed_at" && field.kind == FieldKind::Int),
                "{}",
                known.name
            );
        }
    }

    #[test]
    fn the_groups_of_a_created_account_fit_whole_at_the_largest_list_the_agent_may_report() {
        let names: Vec<String> = (0..jaunt_proto::MAX_ACCOUNT_GROUPS)
            .map(|index| format!("g{index:0>31}"))
            .collect();
        assert!(names.iter().all(|name| name.len() == 32));
        let joined = names.join(",");
        let (event, report) = AuditEvent::from_raw(
            EventType::HostUserCreated,
            &[("groups", RawValue::Text(joined.clone()))],
            "id-1".to_owned(),
            Timestamp::from_millis(0).unwrap(),
        );
        assert_eq!(report.fields_dropped, 0);
        assert_eq!(
            event.fields().get("groups"),
            Some(&FieldValue::Text(joined))
        );
        let Some(FieldValue::Text(stored)) = event.fields().get("groups") else {
            panic!("the groups were not stored");
        };
        assert!(stored.ends_with(names.last().unwrap().as_str()));
    }

    #[test]
    fn the_networks_of_a_created_token_fit_whole_at_the_largest_list_a_token_may_hold() {
        let widest = "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128";
        let joined = vec![widest; jaunt_proto::ADMIN_TOKEN_MAX_CIDRS].join(",");
        let (event, report) = AuditEvent::from_raw(
            EventType::TokenCreated,
            &[("cidrs", RawValue::Text(joined.clone()))],
            "id-1".to_owned(),
            Timestamp::from_millis(0).unwrap(),
        );
        assert_eq!(report.fields_dropped, 0);
        assert_eq!(event.fields().get("cidrs"), Some(&FieldValue::Text(joined)));
    }

    #[test]
    fn the_largest_announced_service_address_and_settings_fit_whole() {
        let host = vec!["a".repeat(63); 4].join(".");
        let host = &host[..253];
        let address = format!("{host}:65535");
        let ca_file = format!("/{}", "\\".repeat(jaunt_proto::MAX_SERVICE_PATH_BYTES - 1));
        let settings = jaunt_proto::PostgresSettings {
            tls: jaunt_proto::PostgresTls {
                ca_file: Some(ca_file),
                server_name: Some(host.to_owned()),
            },
            audit: jaunt_proto::PostgresAudit {
                queries: jaunt_proto::QueryAudit::Digest,
                max_query_bytes: jaunt_proto::MAX_QUERY_BYTES,
            },
        };
        let settings = serde_json::to_string(&settings).unwrap();
        for (kind, field, value) in [
            (EventType::ServiceApproved, "address", address.clone()),
            (EventType::ServiceApproved, "settings", settings.clone()),
            (EventType::ServiceRejected, "address", address),
            (EventType::ServiceRejected, "settings", settings),
        ] {
            let (event, report) = AuditEvent::from_raw(
                kind,
                &[(field, RawValue::Text(value.clone()))],
                "id-1".to_owned(),
                Timestamp::from_millis(0).unwrap(),
            );
            assert_eq!(report.fields_dropped, 0, "{field}");
            assert_eq!(
                event.fields().get(field),
                Some(&FieldValue::Text(value)),
                "{field}"
            );
        }
    }
}
