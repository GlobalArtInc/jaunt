mod admin_signature;
mod admin_token;
mod agent_events;
mod agent_trust;
mod audit_ref;
mod client;
mod db_principal;
mod device;
mod enroll;
mod error;
mod host_account;
mod issuance;
mod join_token;
mod kube_principal;
mod login;
mod plane;
mod recording;
mod service;
mod service_allowance;
mod service_rejection;
mod service_session;
mod session;
mod session_child;
mod ssh_login;
mod whoami;

pub use admin_signature::{
    ADMIN_CERTIFICATE_HEADER, ADMIN_NONCE_MAX_LEN, ADMIN_NONCE_MIN_LEN, ADMIN_SIGNATURE_COMPONENTS,
    ADMIN_SIGNATURE_LABEL, ADMIN_SIGNATURE_MAX_SKEW_SECS, ADMIN_SIGNATURE_NAMESPACE,
    ADMIN_WHOAMI_PATH, CONTENT_DIGEST_HEADER, SIGNATURE_HEADER, SIGNATURE_INPUT_HEADER,
    admin_signature_base, admin_signature_params, is_admin_nonce,
};
pub use admin_token::{
    ADMIN_TOKEN_DEFAULT_TTL_SECS, ADMIN_TOKEN_ENV, ADMIN_TOKEN_ID_BYTES, ADMIN_TOKEN_ID_LEN,
    ADMIN_TOKEN_LEN, ADMIN_TOKEN_MAX_CIDRS, ADMIN_TOKEN_MAX_CREATED_PER_HOUR,
    ADMIN_TOKEN_MAX_DEAD_PER_CREATOR, ADMIN_TOKEN_MAX_LIVE_PER_CREATOR, ADMIN_TOKEN_MAX_TTL_SECS,
    ADMIN_TOKEN_MIN_TTL_SECS, ADMIN_TOKEN_NAME_MAX_LEN, ADMIN_TOKEN_PREFIX,
    ADMIN_TOKEN_SECRET_BYTES, ADMIN_TOKEN_SECRET_LEN, ADMIN_TOKENS_PATH, admin_token_id,
    admin_token_path, is_admin_token_id, is_admin_token_name,
};
pub use agent_events::{
    AGENT_EVENT_CONTROL_FIELDS, AGENT_EVENT_NAMES, AGENT_EVENTS_INVALID_SESSION,
    AGENT_EVENTS_MAX_BATCH, AGENT_EVENTS_MAX_BODY_BYTES, AGENT_EVENTS_MAX_DROPPED,
    AGENT_EVENTS_MAX_INCOMPLETE, AGENT_EVENTS_MAX_REFUSED_SESSIONS, AGENT_EVENTS_PATH, AgentEvent,
    AgentEventBatch, AgentEventKind, AgentEventName, AgentEventValue, AgentEventsAccepted,
    AgentEventsRefusal, DroppedEvents, IncompleteMark, IncompleteReason, agent_event_name,
};
pub use agent_trust::{
    AGENT_TRUST_V3_PATH, AgentTrust, AgentTrustV2, AgentTrustV3, TrustRole, TrustedX509Root,
};
pub use audit_ref::{
    ACCOUNT_REFERENCE_PREFIX, AUDIT_REFERENCE_DIGITS, DENIAL_REFERENCE_PREFIX, is_audit_reference,
    is_denial_reference,
};
pub use client::{
    CLIENT_CONFIG_V2_PATH, ClientConfig, ClientConfigV2, ClientTransport, GateEndpoint, NodeList,
    NodeSummary, PinnedRoot, ServicesClient, SshGateClient,
};
pub use db_principal::{
    is_db_name, is_db_user, is_valid_substituted_db_name, is_valid_substituted_db_user,
};
pub use device::{DevicePollRequest, DeviceStartRequest, DeviceStartResponse};
pub use enroll::{
    EnrollRequest, EnrollResponse, EnrollmentApproved, NodeCertificates, PollRequest, PollResponse,
    RenewRequest, RenewResponse,
};
pub use error::ErrorBody;
pub use host_account::{
    AGENT_CAPABILITIES_PATH, AGENT_SESSION_ACCOUNT_PATH, AccountEvent, AccountEventKind,
    AccountReference, AccountRefusal, AccountReport, AccountStage, AgentCapabilities,
    InvalidAccountReference, InvalidAccountReport, MAX_ACCOUNT_GROUPS, MAX_ACCOUNT_HOME_BYTES,
};
pub use issuance::{
    AGENT_SERVICE_CERTIFICATE_PATH, GATE_ALPN_SSH, GATE_ALPN_SVC, GateTlsCertificate,
    GateTlsIssueError, GateTlsIssuer, ServiceCertificateRequest, ServiceCertificateResponse,
    X509_CERTIFICATES_PATH, X509CertificateRequest, X509CertificateResponse,
};
pub use join_token::{
    JOIN_TOKEN_DEFAULT_TTL_SECS, JOIN_TOKEN_DEFAULT_USES, JOIN_TOKEN_MAX_LIVE,
    JOIN_TOKEN_MAX_LIVE_PER_CREATOR, JOIN_TOKENS_PATH, JoinTokenCreateRequest, JoinTokenCreated,
    JoinTokenDetail, JoinTokenList, JoinTokenNode, JoinTokenScope, JoinTokenState, JoinTokenView,
    join_token_path,
};
pub use kube_principal::{is_kube_principal, is_valid_substituted_kube_principal};
pub use login::{FinishRequest, FinishResponse, StartRequest, StartResponse};
pub use plane::{BoxFuture, ControlError, ControlPlane};
pub use recording::{
    RECORDING_CHUNKS_SUFFIX, RECORDING_COMPLETE_SUFFIX, RECORDINGS_PATH_PREFIX, RecordingAck,
    RecordingChunk, RecordingComplete, RecordingKind, RecordingManifest, RecordingReceipt,
    RecordingRefusal, RecordingState, recording_chunks_path, recording_complete_path,
};
pub use service::{
    AGENT_SERVICES_PATH, AGENT_SERVICES_V2_PATH, AnnouncedService, DEFAULT_MAX_QUERY_BYTES,
    DEFAULT_TCP_IDLE_TIMEOUT_SECS, KubernetesApi, KubernetesAudit, KubernetesSettings,
    MAX_QUERY_BYTES, MAX_SERVICE_PATH_BYTES, MAX_SERVICES_PER_AGENT, MAX_TCP_IDLE_TIMEOUT_SECS,
    NodeService, NodeServiceV2, NodeServices, NodeServicesV2, PostgresAudit, PostgresSettings,
    PostgresTls, QueryAudit, SERVICES_PATH, ServiceAnnouncement, ServiceKind, ServiceList,
    ServiceProblem, ServiceSettings, ServiceSummary, TcpSettings,
};
pub use service_allowance::{
    MAX_JOIN_TOKEN_SERVICES, MAX_JOIN_TOKEN_SERVICES_TEXT, ServiceAllowance,
    service_allowances_text,
};
pub use service_rejection::{
    SERVICE_REJECTIONS_PATH, ServiceRejectionForgotten, ServiceRejectionList, ServiceRejectionView,
    service_rejection_path,
};
pub use service_session::{
    AGENT_SERVICE_AUTHORIZE_PATH, AGENT_SERVICE_END_PATH, DbAccess, DbAccessRequest,
    KUBE_SESSION_ID_HEX_LEN, KUBE_SESSION_ID_PREFIX, KubeAccess, LocateServiceRequest,
    SERVICE_LOCATION_CACHE_SECS, ServiceAccess, ServiceAuthorizeDecision, ServiceAuthorizeRequest,
    ServiceAuthorizeResponse, ServiceEnd, ServiceGrant, ServiceIdentity, ServiceLocation,
    ServiceOutcome, ServiceRouteRequest, is_kube_session_id,
};
pub use session::{
    AuthorizeDecision, AuthorizeRequest, AuthorizeResponse, DenyReason, NodeCaller, RouteDecision,
    RouteRequest, SessionEnd, SessionEndOutcome, SessionPermissions,
};
pub use session_child::{
    AGENT_SESSION_CHILD_PATH, ChildSessionGrant, ChildSessionKind, ChildSessionRefusal,
    ChildSessionRequest, KUBE_CHILD_SESSION_ID_HEX_LEN, KUBE_CHILD_SESSION_ID_PREFIX,
    MAX_KUBE_CONTAINER_LEN, MAX_KUBE_NAMESPACE_LEN, MAX_KUBE_POD_LEN, is_kube_child_session_id,
    is_kube_container_name, is_kube_namespace, is_kube_pod_name,
};
pub use ssh_login::{is_portable_login, is_valid_substituted_login};
pub use whoami::WhoamiResponse;

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::{ErrorBody, FinishRequest, FinishResponse, StartRequest, StartResponse};

    #[test]
    fn requests_reject_unknown_fields_and_the_completion_code_may_be_absent() {
        let start = json!({
            "code_challenge": "c",
            "code_challenge_method": "S256",
            "redirect_port": 4000,
        });
        let parsed: StartRequest = serde_json::from_value(start.clone()).unwrap();
        assert_eq!(parsed.client_label, None);
        let mut extra = start;
        extra["extra"] = json!(1);
        assert!(serde_json::from_value::<StartRequest>(extra).is_err());

        let finish = json!({"login_id": "l", "code_verifier": "v", "public_key": "k"});
        let parsed: FinishRequest = serde_json::from_value(finish.clone()).unwrap();
        assert_eq!(parsed.completion_code, None);
        let mut extra = finish;
        extra["extra"] = json!(1);
        assert!(serde_json::from_value::<FinishRequest>(extra).is_err());
    }

    #[test]
    fn responses_round_trip_and_the_error_body_has_one_field() {
        let response = FinishResponse {
            certificate: "cert".to_owned(),
            serial: 7,
            key_id: "jaunt:a@b:7".to_owned(),
            valid_after: 1,
            valid_before: 2,
            api_token: "jt_token".to_owned(),
            token_expires_at: 2,
            user_id: "u".to_owned(),
            email: "a@b".to_owned(),
            host_ca_keys: vec!["ssh-ed25519 AAAA".to_owned()],
        };
        let wire = serde_json::to_value(&response).unwrap();
        let back: FinishResponse = serde_json::from_value(wire).unwrap();
        assert_eq!(back.host_ca_keys, ["ssh-ed25519 AAAA"]);
        assert_eq!(back.serial, 7);

        let error = serde_json::to_value(ErrorBody {
            error: "invalid_grant".to_owned(),
        })
        .unwrap();
        assert_eq!(error, json!({"error": "invalid_grant"}));
    }

    #[test]
    fn debug_output_hides_every_secret_bearing_field() {
        let request = FinishRequest {
            login_id: "login-1".to_owned(),
            code_verifier: "verifier-secret".to_owned(),
            completion_code: Some("completion-secret".to_owned()),
            public_key: "key-material".to_owned(),
        };
        let response = FinishResponse {
            certificate: "certificate-line".to_owned(),
            serial: 7,
            key_id: "jaunt:a@b:7".to_owned(),
            valid_after: 1,
            valid_before: 2,
            api_token: "token-secret".to_owned(),
            token_expires_at: 2,
            user_id: "user-1".to_owned(),
            email: "a@b".to_owned(),
            host_ca_keys: Vec::new(),
        };
        let start = StartResponse {
            login_id: "login-1".to_owned(),
            authorize_url: "https://idp.example/authorize?state=state-secret".to_owned(),
        };
        let shown = format!("{request:?} {response:?} {start:?}");
        for secret in [
            "verifier-secret",
            "completion-secret",
            "key-material",
            "certificate-line",
            "token-secret",
            "state-secret",
        ] {
            assert!(!shown.contains(secret), "{secret} leaked: {shown}");
        }
        assert!(shown.contains("login-1") && shown.contains("user-1"));
    }

    #[test]
    fn client_responses_are_strict_and_round_trip() {
        use super::{ClientConfig, NodeList};

        let config = json!({
            "ssh_suffix": "jaunt.test",
            "gate": {"host": "gate.example.com", "port": 22},
            "host_ca_keys": ["ssh-ed25519 AAAA"],
        });
        let parsed: ClientConfig = serde_json::from_value(config.clone()).unwrap();
        assert_eq!(serde_json::to_value(&parsed).unwrap(), config);
        let mut extra = config.clone();
        extra["extra"] = json!(1);
        assert!(serde_json::from_value::<ClientConfig>(extra).is_err());
        let mut nested = config;
        nested["gate"]["extra"] = json!(1);
        assert!(serde_json::from_value::<ClientConfig>(nested).is_err());

        let list = json!({
            "nodes": [{
                "name": "web-01",
                "labels": {"env": "prod"},
                "hostname": "web-01.internal",
                "connected": false,
            }],
            "truncated": false,
        });
        let parsed: NodeList = serde_json::from_value(list.clone()).unwrap();
        assert_eq!(serde_json::to_value(&parsed).unwrap(), list);
        let mut extra = list.clone();
        extra["nodes"][0]["extra"] = json!(1);
        assert!(serde_json::from_value::<NodeList>(extra).is_err());
        let mut top_level = list.clone();
        top_level["extra"] = json!(1);
        assert!(serde_json::from_value::<NodeList>(top_level).is_err());
        let mut missing = list;
        missing.as_object_mut().unwrap().remove("truncated");
        assert!(serde_json::from_value::<NodeList>(missing).is_err());
    }
}
