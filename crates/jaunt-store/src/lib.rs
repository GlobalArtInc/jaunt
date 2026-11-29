mod admin_tokens;
mod api_tokens;
mod audit_events;
mod ca_counters;
mod certificates;
mod enrollments;
mod error;
mod join_tokens;
mod login_requests;
mod nodes;
mod recordings;
mod revocations;
mod service_certificates;
mod service_rejections;
mod service_sessions;
mod services;
mod sessions;
mod user_pins;
mod users;
mod web_sessions;

use std::path::Path;
use std::time::Duration;

use sqlx::SqlitePool;
use sqlx::migrate::Migrator;
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions, SqliteSynchronous};

pub use admin_tokens::{
    AdminToken, AdminTokenCaps, AdminTokenCreated, AdminTokenPage, AdminTokenRevoked, AdminTokens,
    NewAdminToken, SecretHash, StoredAdminToken,
};
pub use api_tokens::{ApiToken, ApiTokens, NewApiToken, ValidApiToken};
pub use audit_events::{
    AuditCursor, AuditEvents, AuditQuery, AuditRecord, MAX_AUDIT_PAGE, MAX_AUDIT_PAYLOAD_BYTES,
};
pub use ca_counters::{CaCounters, NodeHostCertificate, NodeTrustServed, UnexpiredGroup};
pub use certificates::{Certificate, Certificates, NewCertificate, Parent};
pub use enrollments::{
    ApproveEnrollment, ApproveOutcome, Approved, CodeFailure, CreateOutcome, Enrollment,
    EnrollmentLimits, EnrollmentState, Enrollments, NewEnrollment, PurgedEnrollment, RejectOutcome,
};
pub use error::StoreError;
pub use join_tokens::{
    JoinEnrollment, JoinOutcome, JoinToken, JoinTokenCaps, JoinTokenCreation, JoinTokenCursor,
    JoinTokenFilter, JoinTokenPage, JoinTokenQuery, JoinTokens, Joined, MAX_JOIN_TOKEN_PAGE,
    NameScope, NewJoinToken, TokenFailure, TokenRevokeOutcome, Unusable,
};
pub use login_requests::{
    LoginRequest, LoginRequestState, LoginRequests, NewDeviceLoginRequest, NewLoginRequest,
};
pub use nodes::{
    CertificateExpiry, CertificateState, Labels, MAX_NODE_PAGE, NewNodeCertificate, Node,
    NodeCertificate, NodeCertificateKind, NodeCursor, NodeKeys, NodePage, NodeQuery, NodeState,
    Nodes,
};
pub use recordings::{
    MAX_RECORDING_PAGE, Reconciled, Recording, RecordingCursor, RecordingState, Recordings,
    SESSION_ID_LEN, StoredRecording, UploadTarget, is_recording_id, is_session_id,
};
pub use revocations::{
    MAX_REVOCATION_PAGE, NewRevocation, Revocation, RevocationCursor, RevocationKind,
    RevocationPage, Revocations, RevokeOutcome, Subjects,
};
pub use service_certificates::{NewServiceCertificate, ServiceCertificate, ServiceCertificates};
pub use service_rejections::{
    ForgetOutcome, ForgottenRejection, MAX_REJECTION_PAGE, MAX_REJECTIONS_PER_NODE,
    RejectedService, RejectionCursor, RejectionPage, RejectionQuery, RequestedRevision,
    ServiceRejectOutcome, ServiceRejection, service_fingerprint,
};
pub use service_sessions::{
    ABANDONED_OUTCOME, ActivateService, ChildOpened, CurrentService, EndService, KubeOpened,
    LiveEntry, LiveServiceSession, LiveSshSession, MAX_AUDIT_LOOKUP, MAX_SESSION_LIST_BYTES,
    MAX_SESSION_OUTCOME_LEN, MAX_SESSION_ROLES, MAX_SESSION_TARGET_LEN, NewServiceRoute,
    OpenChildSession, OpenKubeSession, ServiceEnding, ServiceRouted, ServiceSessions,
};
pub use services::{
    AnnounceOutcome, Announced, AnnouncedService, Announcement, ApprovedHolder, ApprovedService,
    MAX_LIVE_SERVICES_PER_NODE, MAX_PENDING_SERVICES_PER_NODE, MAX_SERVICE_HISTORY,
    MAX_SERVICE_PAGE, RevisionChange, RevisionOutcome, Service, ServiceApproval,
    ServiceApproveOutcome, ServiceChange, ServiceCursor, ServiceDecision, ServiceDecisionOutcome,
    ServiceKind, ServicePage, ServiceQuery, ServiceState, Services, same_settings,
};
pub use sessions::{
    ActivateSession, EndOutcome, EndRejection, EndSession, MAX_RECENT_PAIRS, MAX_SESSION_PAGE,
    NewSession, NodeSessionCounts, OpenSessions, RecentPair, Session, SessionCursor,
    SessionEndReason, SessionKind, SessionListing, SessionOrigin, SessionPage, SessionQuery,
    SessionRecording, SessionState, Sessions,
};
pub use user_pins::{PinOutcome, UserPins};
pub use users::{NewUser, User, Users};
pub use web_sessions::{NewWebSession, ValidWebSession, WebSession, WebSessions};

pub(crate) const BEGIN_WRITE: &str = "BEGIN IMMEDIATE";

static MIGRATOR: Migrator = sqlx::migrate!("./migrations");

const MAX_CONNECTIONS: u32 = 8;
const BUSY_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Clone)]
pub struct Store {
    pool: SqlitePool,
}

impl Store {
    pub async fn open(path: &Path) -> Result<Store, StoreError> {
        let options = SqliteConnectOptions::new()
            .filename(path)
            .create_if_missing(true)
            .journal_mode(SqliteJournalMode::Wal)
            .synchronous(SqliteSynchronous::Normal)
            .foreign_keys(true)
            .busy_timeout(BUSY_TIMEOUT);
        let pool = SqlitePoolOptions::new()
            .max_connections(MAX_CONNECTIONS)
            .connect_with(options)
            .await?;
        Ok(Store { pool })
    }

    pub async fn migrate(&self) -> Result<(), StoreError> {
        MIGRATOR.run(&self.pool).await?;
        Ok(())
    }

    pub fn admin_tokens(&self) -> AdminTokens {
        AdminTokens::new(self.pool.clone())
    }

    pub fn api_tokens(&self) -> ApiTokens {
        ApiTokens::new(self.pool.clone())
    }

    pub fn audit_events(&self) -> AuditEvents {
        AuditEvents::new(self.pool.clone())
    }

    pub fn users(&self) -> Users {
        Users::new(self.pool.clone())
    }

    pub fn login_requests(&self) -> LoginRequests {
        LoginRequests::new(self.pool.clone())
    }

    pub fn ca_counters(&self) -> CaCounters {
        CaCounters::new(self.pool.clone())
    }

    pub fn certificates(&self) -> Certificates {
        Certificates::new(self.pool.clone())
    }

    pub fn nodes(&self) -> Nodes {
        Nodes::new(self.pool.clone())
    }

    pub fn enrollments(&self) -> Enrollments {
        Enrollments::new(self.pool.clone())
    }

    pub fn join_tokens(&self) -> JoinTokens {
        JoinTokens::new(self.pool.clone())
    }

    pub fn recordings(&self) -> Recordings {
        Recordings::new(self.pool.clone())
    }

    pub fn services(&self) -> Services {
        Services::new(self.pool.clone())
    }

    pub fn service_certificates(&self) -> ServiceCertificates {
        ServiceCertificates::new(self.pool.clone())
    }

    pub fn sessions(&self) -> Sessions {
        Sessions::new(self.pool.clone())
    }

    pub fn user_pins(&self) -> UserPins {
        UserPins::new(self.pool.clone())
    }

    pub fn service_sessions(&self) -> ServiceSessions {
        ServiceSessions::new(self.pool.clone())
    }

    pub fn revocations(&self) -> Revocations {
        Revocations::new(self.pool.clone())
    }

    pub fn web_sessions(&self) -> WebSessions {
        WebSessions::new(self.pool.clone())
    }
}
