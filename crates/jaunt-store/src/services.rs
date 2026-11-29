use std::collections::{BTreeMap, BTreeSet};

use jaunt_proto::{KubernetesSettings, PostgresSettings, TcpSettings};
use sqlx::sqlite::SqliteRow;
use sqlx::{QueryBuilder, Row, Sqlite, SqlitePool, Transaction};
use uuid::Uuid;

use crate::nodes::{Labels, labels_to_text};
use crate::{BEGIN_WRITE, StoreError};

pub const MAX_SERVICE_PAGE: u32 = 200;
pub const MAX_SERVICE_HISTORY: i64 = 8;
pub const MAX_LIVE_SERVICES_PER_NODE: i64 = 128;
pub const MAX_PENDING_SERVICES_PER_NODE: i64 = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum ServiceKind {
    Kubernetes,
    Postgres,
    Tcp,
}

impl ServiceKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            ServiceKind::Kubernetes => "kubernetes",
            ServiceKind::Postgres => "postgres",
            ServiceKind::Tcp => "tcp",
        }
    }

    pub const fn pre_approvable(self) -> bool {
        matches!(self, ServiceKind::Kubernetes)
    }

    pub(crate) fn parse(value: &str) -> Result<ServiceKind, StoreError> {
        match value {
            "kubernetes" => Ok(ServiceKind::Kubernetes),
            "postgres" => Ok(ServiceKind::Postgres),
            "tcp" => Ok(ServiceKind::Tcp),
            other => Err(StoreError::Corrupt(format!("services.kind: {other}"))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceState {
    Pending,
    Approved,
    Removed,
}

impl ServiceState {
    pub const fn as_str(self) -> &'static str {
        match self {
            ServiceState::Pending => "pending",
            ServiceState::Approved => "approved",
            ServiceState::Removed => "removed",
        }
    }

    fn parse(value: &str) -> Result<ServiceState, StoreError> {
        match value {
            "pending" => Ok(ServiceState::Pending),
            "approved" => Ok(ServiceState::Approved),
            "removed" => Ok(ServiceState::Removed),
            other => Err(StoreError::Corrupt(format!("services.state: {other}"))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RevisionOutcome {
    Rejected,
    Removed,
    Replaced,
}

impl RevisionOutcome {
    pub const fn as_str(self) -> &'static str {
        match self {
            RevisionOutcome::Rejected => "rejected",
            RevisionOutcome::Removed => "removed",
            RevisionOutcome::Replaced => "replaced",
        }
    }

    fn parse(value: &str) -> Result<RevisionOutcome, StoreError> {
        match value {
            "rejected" => Ok(RevisionOutcome::Rejected),
            "removed" => Ok(RevisionOutcome::Removed),
            "replaced" => Ok(RevisionOutcome::Replaced),
            other => Err(StoreError::Corrupt(format!("services.outcome: {other}"))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RevisionChange {
    New,
    Labels,
    Settings,
    LabelsSettings,
}

impl RevisionChange {
    pub const fn as_str(self) -> &'static str {
        match self {
            RevisionChange::New => "new",
            RevisionChange::Labels => "labels",
            RevisionChange::Settings => "settings",
            RevisionChange::LabelsSettings => "labels_settings",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Service {
    pub id: String,
    pub node_id: String,
    pub kind: ServiceKind,
    pub name: String,
    pub labels: Labels,
    pub announced_labels: Labels,
    pub settings: String,
    pub address_hint: Option<String>,
    pub state: ServiceState,
    pub revision: i64,
    pub announced: bool,
    pub approved_by: Option<String>,
    pub approved_at: Option<i64>,
    pub created_at: i64,
    pub last_seen_at: i64,
    pub in_sync: bool,
    pub outcome: Option<RevisionOutcome>,
    pub decided_by: Option<String>,
    pub decided_at: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnnouncedService {
    pub kind: ServiceKind,
    pub name: String,
    pub labels: Labels,
    pub settings: String,
    pub address_hint: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Announcement<'a> {
    pub node_id: &'a str,
    pub ssh_enabled: bool,
    pub services: &'a [AnnouncedService],
    pub now: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServiceChange {
    Requested {
        service: Service,
        change: RevisionChange,
    },
    PreApproved {
        service: Service,
        approved_by: String,
    },
    Superseded(Service),
    Withdrawn(Service),
    Reannounced(Service),
    OutOfSync(Service),
    InSync(Service),
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Announced {
    pub ssh_changed: Option<bool>,
    pub changes: Vec<ServiceChange>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AnnounceOutcome {
    Applied(Announced),
    NodeNotActive,
    TooMany,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceApproval<'a> {
    pub id: &'a str,
    pub approver: &'a str,
    pub labels_override: Option<&'a Labels>,
    pub now: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceDecision<'a> {
    pub id: &'a str,
    pub decided_by: &'a str,
    pub now: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovedService {
    pub service: Service,
    pub replaced: Option<Service>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServiceApproveOutcome {
    Approved(Box<ApprovedService>),
    NotFound,
    NotPending(ServiceState),
    NodeNotActive,
    NameTaken { node_id: String, node_name: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServiceDecisionOutcome {
    Done(Box<Service>),
    NotFound,
    WrongState(ServiceState),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceCursor {
    pub created_at: i64,
    pub id: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceQuery {
    pub state: Option<ServiceState>,
    pub node_id: Option<String>,
    pub after: Option<ServiceCursor>,
    pub limit: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServicePage {
    pub services: Vec<Service>,
    pub next: Option<ServiceCursor>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovedHolder {
    pub service_id: String,
    pub node_id: String,
    pub node_name: String,
    pub kind: ServiceKind,
    pub name: String,
    pub revision: i64,
    pub labels: Labels,
}

macro_rules! service_columns {
    () => {
        "id, node_id, kind, name, labels, announced_labels, settings, address_hint, state, \
         revision, announced, approved_by, approved_at, created_at, last_seen_at, in_sync, \
         outcome, decided_by, decided_at"
    };
}

const GET: &str = concat!("SELECT ", service_columns!(), " FROM services WHERE id = ?");

const NODE_SSH: &str = "SELECT ssh_enabled FROM nodes WHERE id = ? AND state = 'active'";

const SET_NODE_SSH: &str = "UPDATE nodes SET ssh_enabled = ? WHERE id = ? AND state = 'active'";

const LIVE_FOR_NODE: &str = concat!(
    "SELECT ",
    service_columns!(),
    " FROM services WHERE node_id = ? AND state IN ('pending', 'approved') \
     ORDER BY created_at, id"
);

const REFRESH: &str = concat!(
    "UPDATE services SET last_seen_at = ?, announced = 1, in_sync = ? WHERE id = ? RETURNING ",
    service_columns!()
);

const SUPERSEDE: &str = concat!(
    "DELETE FROM services WHERE id = ? AND state = 'pending' RETURNING ",
    service_columns!()
);

const PRUNE_HISTORY: &str = "DELETE FROM services WHERE id IN (SELECT id FROM services \
    WHERE node_id = ? AND kind = ? AND name = ? AND state = 'removed' \
    ORDER BY revision DESC LIMIT -1 OFFSET ?)";

const WITHDRAW: &str = concat!(
    "UPDATE services SET announced = 0 WHERE id = ? RETURNING ",
    service_columns!()
);

const DROP_PENDING: &str = concat!(
    "DELETE FROM services WHERE id = ? AND state = 'pending' RETURNING ",
    service_columns!()
);

const LIVE_COUNTS: &str = "SELECT COUNT(*) AS live, \
    COALESCE(SUM(CASE WHEN state = 'pending' THEN 1 ELSE 0 END), 0) AS pending \
    FROM services WHERE node_id = ? AND state IN ('pending', 'approved')";

const LAST_REVISION: &str = "SELECT COALESCE(MAX(revision), 0) AS revision FROM services \
    WHERE node_id = ? AND kind = ? AND name = ?";

const INSERT_PENDING: &str = concat!(
    "INSERT INTO services (",
    service_columns!(),
    ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?, 1, NULL, NULL, ?, ?, 1, NULL, NULL, NULL) \
     RETURNING ",
    service_columns!()
);

const NODE_ACTIVE: &str = "SELECT 1 AS active FROM nodes WHERE id = ? AND state = 'active'";

const ALLOWANCES_FOR_NODE: &str =
    "SELECT kind, name, labels, granted_by FROM node_service_allowances WHERE node_id = ?";

const DROP_ALLOWANCE: &str =
    "DELETE FROM node_service_allowances WHERE node_id = ? AND kind = ? AND name = ?";

const HOLDER_ELSEWHERE: &str = "SELECT n.id AS node_id, n.name AS node_name FROM services s \
    JOIN nodes n ON n.id = s.node_id \
    WHERE s.kind = ? AND s.name = ? AND s.state = 'approved' AND n.state = 'active' \
    AND s.node_id <> ? ORDER BY s.approved_at, s.id LIMIT 1";

const RETIRE_APPROVED: &str = concat!(
    "UPDATE services SET state = 'removed', outcome = 'replaced', decided_by = ?, decided_at = ? \
     WHERE node_id = ? AND kind = ? AND name = ? AND state = 'approved' RETURNING ",
    service_columns!()
);

const APPROVE: &str = concat!(
    "UPDATE services SET state = 'approved', labels = ?, approved_by = ?, approved_at = ?, \
     in_sync = 1 WHERE id = ? AND state = 'pending' RETURNING ",
    service_columns!()
);

const REJECT: &str = concat!(
    "UPDATE services SET state = 'removed', decided_by = ?, decided_at = ? \
     WHERE id = ? AND state = 'pending' RETURNING ",
    service_columns!()
);

const REMOVE: &str = concat!(
    "UPDATE services SET state = 'removed', decided_by = ?, decided_at = ? \
     WHERE id = ? AND state = 'approved' RETURNING ",
    service_columns!()
);

const OFFERED: &str = concat!(
    "SELECT ",
    service_columns!(),
    " FROM services WHERE state = 'approved' AND announced = 1 \
     AND node_id IN (SELECT id FROM nodes WHERE state = 'active') \
     ORDER BY kind, name, node_id, id"
);

const SERVING: &str = concat!(
    "SELECT ",
    service_columns!(),
    " FROM services WHERE kind = ? AND name = ? AND state = 'approved' AND announced = 1 \
     AND node_id IN (SELECT id FROM nodes WHERE state = 'active') ORDER BY approved_at, id"
);

const SERVING_ON: &str = concat!(
    "SELECT ",
    service_columns!(),
    " FROM services WHERE node_id = ? AND kind = ? AND name = ? AND state = 'approved' \
     AND announced = 1 AND EXISTS (SELECT 1 FROM nodes WHERE id = ? AND state = 'active')"
);

const SERVED_BY: &str = concat!(
    "SELECT ",
    service_columns!(),
    " FROM services WHERE node_id = ? AND state = 'approved' AND announced = 1 AND in_sync = 1 \
     AND EXISTS (SELECT 1 FROM nodes WHERE id = ? AND state = 'active') \
     ORDER BY kind, name, id LIMIT ?"
);

const APPROVED_ON: &str = concat!(
    "SELECT ",
    service_columns!(),
    " FROM services WHERE node_id = ? AND state = 'approved' AND announced = 1 \
     AND EXISTS (SELECT 1 FROM nodes WHERE id = ? AND state = 'active') \
     ORDER BY kind, name, id LIMIT ?"
);

const HOLDERS: &str = "SELECT s.id AS service_id, s.node_id AS node_id, n.name AS node_name, \
    s.kind AS kind, s.name AS name, s.revision AS revision, s.labels AS labels \
    FROM services s \
    JOIN nodes n ON n.id = s.node_id \
    WHERE s.state = 'approved' AND n.state = 'active' ORDER BY s.kind, s.name, s.node_id";

const SELECT_SERVICES: &str = concat!("SELECT ", service_columns!(), " FROM services WHERE 1 = 1");

const REVISIONS: &str = concat!(
    "SELECT ",
    service_columns!(),
    " FROM services WHERE node_id = ? AND kind = ? AND name = ? ORDER BY revision DESC LIMIT ?"
);

const COUNT_PENDING: &str = "SELECT COUNT(*) AS pending FROM services s \
    WHERE s.state = 'pending' \
    AND EXISTS (SELECT 1 FROM nodes n WHERE n.id = s.node_id AND n.state = 'active')";

struct Grant {
    labels: Labels,
    granted_by: String,
}

#[derive(Default)]
struct Slot {
    approved: Option<Service>,
    pending: Option<Service>,
}

#[derive(Clone)]
pub struct Services {
    pool: SqlitePool,
}

impl Services {
    pub(crate) fn new(pool: SqlitePool) -> Services {
        Services { pool }
    }

    pub async fn get(&self, id: &str) -> Result<Option<Service>, StoreError> {
        let row = sqlx::query(GET).bind(id).fetch_optional(&self.pool).await?;
        row.as_ref().map(service_from_row).transpose()
    }

    pub async fn announce(
        &self,
        announcement: &Announcement<'_>,
    ) -> Result<AnnounceOutcome, StoreError> {
        let mut tx = self.pool.begin_with(BEGIN_WRITE).await?;
        let current = sqlx::query(NODE_SSH)
            .bind(announcement.node_id)
            .fetch_optional(&mut *tx)
            .await?;
        let Some(current) = current else {
            tx.rollback().await?;
            return Ok(AnnounceOutcome::NodeNotActive);
        };
        let mut announced = Announced::default();
        let ssh_enabled: bool = current.try_get("ssh_enabled")?;
        if ssh_enabled != announcement.ssh_enabled {
            sqlx::query(SET_NODE_SSH)
                .bind(announcement.ssh_enabled)
                .bind(announcement.node_id)
                .execute(&mut *tx)
                .await?;
            announced.ssh_changed = Some(announcement.ssh_enabled);
        }

        let rows = sqlx::query(LIVE_FOR_NODE)
            .bind(announcement.node_id)
            .fetch_all(&mut *tx)
            .await?;
        let mut slots: BTreeMap<(ServiceKind, String), Slot> = BTreeMap::new();
        for row in &rows {
            let service = service_from_row(row)?;
            let slot = slots
                .entry((service.kind, service.name.clone()))
                .or_default();
            match service.state {
                ServiceState::Approved => slot.approved = Some(service),
                ServiceState::Pending => slot.pending = Some(service),
                ServiceState::Removed => {}
            }
        }

        let allowances = allowances_for(&mut tx, announcement.node_id).await?;
        let mut seen = BTreeSet::new();
        for item in announcement.services {
            let key = (item.kind, item.name.clone());
            if !seen.insert(key.clone()) {
                tx.rollback().await?;
                return Err(StoreError::InvalidInput(
                    "a service is announced more than once",
                ));
            }
            let slot = slots.remove(&key).unwrap_or_default();
            let granted_by = allowances
                .get(&key)
                .filter(|grant| item.kind.pre_approvable() && grant.labels == item.labels)
                .map(|grant| grant.granted_by.as_str());
            apply_item(
                &mut tx,
                announcement.node_id,
                announcement.now,
                item,
                slot,
                granted_by,
                &mut announced.changes,
            )
            .await?;
        }

        for slot in slots.into_values() {
            if let Some(approved) = slot.approved.filter(|approved| approved.announced) {
                let row = sqlx::query(WITHDRAW)
                    .bind(&approved.id)
                    .fetch_one(&mut *tx)
                    .await?;
                announced
                    .changes
                    .push(ServiceChange::Withdrawn(service_from_row(&row)?));
            }
            if let Some(pending) = slot.pending {
                let row = sqlx::query(DROP_PENDING)
                    .bind(&pending.id)
                    .fetch_one(&mut *tx)
                    .await?;
                announced
                    .changes
                    .push(ServiceChange::Withdrawn(service_from_row(&row)?));
            }
        }
        let counts = sqlx::query(LIVE_COUNTS)
            .bind(announcement.node_id)
            .fetch_one(&mut *tx)
            .await?;
        let live: i64 = counts.try_get("live")?;
        let pending: i64 = counts.try_get("pending")?;
        if live > MAX_LIVE_SERVICES_PER_NODE || pending > MAX_PENDING_SERVICES_PER_NODE {
            tx.rollback().await?;
            return Ok(AnnounceOutcome::TooMany);
        }
        tx.commit().await?;
        Ok(AnnounceOutcome::Applied(announced))
    }

    pub async fn approve(
        &self,
        approval: &ServiceApproval<'_>,
    ) -> Result<ServiceApproveOutcome, StoreError> {
        let mut tx = self.pool.begin_with(BEGIN_WRITE).await?;
        let row = sqlx::query(GET)
            .bind(approval.id)
            .fetch_optional(&mut *tx)
            .await?;
        let Some(row) = row else {
            tx.rollback().await?;
            return Ok(ServiceApproveOutcome::NotFound);
        };
        let pending = service_from_row(&row)?;
        if pending.state != ServiceState::Pending {
            tx.rollback().await?;
            return Ok(ServiceApproveOutcome::NotPending(pending.state));
        }
        let active = sqlx::query(NODE_ACTIVE)
            .bind(&pending.node_id)
            .fetch_optional(&mut *tx)
            .await?;
        if active.is_none() {
            tx.rollback().await?;
            return Ok(ServiceApproveOutcome::NodeNotActive);
        }
        let holder = sqlx::query(HOLDER_ELSEWHERE)
            .bind(pending.kind.as_str())
            .bind(&pending.name)
            .bind(&pending.node_id)
            .fetch_optional(&mut *tx)
            .await?;
        if let Some(holder) = holder {
            tx.rollback().await?;
            return Ok(ServiceApproveOutcome::NameTaken {
                node_id: holder.try_get("node_id")?,
                node_name: holder.try_get("node_name")?,
            });
        }
        let replaced = sqlx::query(RETIRE_APPROVED)
            .bind(approval.approver)
            .bind(approval.now)
            .bind(&pending.node_id)
            .bind(pending.kind.as_str())
            .bind(&pending.name)
            .fetch_optional(&mut *tx)
            .await?
            .as_ref()
            .map(service_from_row)
            .transpose()?;
        if let Some(replaced) = &replaced {
            prune_history(&mut tx, replaced).await?;
        }
        let labels = labels_to_text(
            approval
                .labels_override
                .unwrap_or(&pending.announced_labels),
        )?;
        let approved = sqlx::query(APPROVE)
            .bind(&labels)
            .bind(approval.approver)
            .bind(approval.now)
            .bind(approval.id)
            .fetch_one(&mut *tx)
            .await?;
        let service = service_from_row(&approved)?;
        tx.commit().await?;
        Ok(ServiceApproveOutcome::Approved(Box::new(ApprovedService {
            service,
            replaced,
        })))
    }

    pub async fn reject(
        &self,
        decision: &ServiceDecision<'_>,
    ) -> Result<ServiceDecisionOutcome, StoreError> {
        self.decide(REJECT, decision).await
    }

    pub async fn remove(
        &self,
        decision: &ServiceDecision<'_>,
    ) -> Result<ServiceDecisionOutcome, StoreError> {
        self.decide(REMOVE, decision).await
    }

    async fn decide(
        &self,
        statement: &'static str,
        decision: &ServiceDecision<'_>,
    ) -> Result<ServiceDecisionOutcome, StoreError> {
        let id = decision.id;
        let mut tx = self.pool.begin_with(BEGIN_WRITE).await?;
        let changed = sqlx::query(statement)
            .bind(decision.decided_by)
            .bind(decision.now)
            .bind(id)
            .fetch_optional(&mut *tx)
            .await?;
        if let Some(row) = changed {
            let service = service_from_row(&row)?;
            prune_history(&mut tx, &service).await?;
            sqlx::query(DROP_ALLOWANCE)
                .bind(&service.node_id)
                .bind(service.kind.as_str())
                .bind(&service.name)
                .execute(&mut *tx)
                .await?;
            tx.commit().await?;
            return Ok(ServiceDecisionOutcome::Done(Box::new(service)));
        }
        let found = sqlx::query(GET).bind(id).fetch_optional(&mut *tx).await?;
        tx.rollback().await?;
        match found {
            Some(row) => Ok(ServiceDecisionOutcome::WrongState(
                service_from_row(&row)?.state,
            )),
            None => Ok(ServiceDecisionOutcome::NotFound),
        }
    }

    pub async fn offered(&self) -> Result<Vec<Service>, StoreError> {
        let rows = sqlx::query(OFFERED).fetch_all(&self.pool).await?;
        rows.iter().map(service_from_row).collect()
    }

    pub async fn serving(&self, kind: ServiceKind, name: &str) -> Result<Vec<Service>, StoreError> {
        let rows = sqlx::query(SERVING)
            .bind(kind.as_str())
            .bind(name)
            .fetch_all(&self.pool)
            .await?;
        rows.iter().map(service_from_row).collect()
    }

    pub async fn serving_on(
        &self,
        node_id: &str,
        kind: ServiceKind,
        name: &str,
    ) -> Result<Option<Service>, StoreError> {
        let row = sqlx::query(SERVING_ON)
            .bind(node_id)
            .bind(kind.as_str())
            .bind(name)
            .bind(node_id)
            .fetch_optional(&self.pool)
            .await?;
        row.as_ref().map(service_from_row).transpose()
    }

    pub async fn served_by(&self, node_id: &str, limit: u32) -> Result<Vec<Service>, StoreError> {
        self.of_node(SERVED_BY, node_id, limit).await
    }

    pub async fn approved_on(&self, node_id: &str, limit: u32) -> Result<Vec<Service>, StoreError> {
        self.of_node(APPROVED_ON, node_id, limit).await
    }

    async fn of_node(
        &self,
        statement: &'static str,
        node_id: &str,
        limit: u32,
    ) -> Result<Vec<Service>, StoreError> {
        let rows = sqlx::query(statement)
            .bind(node_id)
            .bind(node_id)
            .bind(i64::from(limit))
            .fetch_all(&self.pool)
            .await?;
        rows.iter().map(service_from_row).collect()
    }

    pub async fn approved_holders(&self) -> Result<Vec<ApprovedHolder>, StoreError> {
        let rows = sqlx::query(HOLDERS).fetch_all(&self.pool).await?;
        rows.iter()
            .map(|row| {
                let kind: String = row.try_get("kind")?;
                Ok(ApprovedHolder {
                    service_id: row.try_get("service_id")?,
                    node_id: row.try_get("node_id")?,
                    node_name: row.try_get("node_name")?,
                    kind: ServiceKind::parse(&kind)?,
                    name: row.try_get("name")?,
                    revision: row.try_get("revision")?,
                    labels: labels_from(row, "labels")?,
                })
            })
            .collect()
    }

    pub async fn revisions(&self, id: &str) -> Result<Option<Vec<Service>>, StoreError> {
        let Some(service) = self.get(id).await? else {
            return Ok(None);
        };
        let rows = sqlx::query(REVISIONS)
            .bind(&service.node_id)
            .bind(service.kind.as_str())
            .bind(&service.name)
            .bind(MAX_SERVICE_HISTORY)
            .fetch_all(&self.pool)
            .await?;
        rows.iter()
            .map(service_from_row)
            .collect::<Result<Vec<_>, _>>()
            .map(Some)
    }

    pub async fn count_pending(&self) -> Result<i64, StoreError> {
        let row = sqlx::query(COUNT_PENDING).fetch_one(&self.pool).await?;
        Ok(row.try_get("pending")?)
    }

    pub async fn of_states(
        &self,
        states: &[ServiceState],
        limit: u32,
    ) -> Result<Vec<Service>, StoreError> {
        if states.is_empty() {
            return Ok(Vec::new());
        }
        let mut builder: QueryBuilder<Sqlite> = QueryBuilder::new(SELECT_SERVICES);
        builder.push(" AND state IN (");
        let mut listed = builder.separated(", ");
        for state in states {
            listed.push_bind(state.as_str());
        }
        builder.push(") ORDER BY kind, name, node_id, revision LIMIT ");
        builder.push_bind(i64::from(limit));
        let rows = builder.build().fetch_all(&self.pool).await?;
        rows.iter().map(service_from_row).collect()
    }

    pub async fn page(&self, query: &ServiceQuery) -> Result<ServicePage, StoreError> {
        if query.limit == 0 || query.limit > MAX_SERVICE_PAGE {
            return Err(StoreError::InvalidInput("the page size is out of range"));
        }
        let mut builder: QueryBuilder<Sqlite> = QueryBuilder::new(SELECT_SERVICES);
        match query.state {
            Some(state) => {
                builder.push(" AND state = ");
                builder.push_bind(state.as_str());
            }
            None => {
                builder.push(" AND state IN ('pending', 'approved')");
            }
        }
        if let Some(node_id) = &query.node_id {
            builder.push(" AND node_id = ");
            builder.push_bind(node_id.clone());
        }
        if let Some(cursor) = &query.after {
            builder.push(" AND (created_at > ");
            builder.push_bind(cursor.created_at);
            builder.push(" OR (created_at = ");
            builder.push_bind(cursor.created_at);
            builder.push(" AND id > ");
            builder.push_bind(cursor.id.clone());
            builder.push("))");
        }
        builder.push(" ORDER BY created_at, id LIMIT ");
        builder.push_bind(i64::from(query.limit) + 1);
        let rows = builder.build().fetch_all(&self.pool).await?;
        let mut services = rows
            .iter()
            .map(service_from_row)
            .collect::<Result<Vec<_>, _>>()?;
        let wanted = usize::try_from(query.limit)
            .map_err(|_| StoreError::InvalidInput("the page size is out of range"))?;
        let next = if services.len() > wanted {
            services.truncate(wanted);
            services.last().map(|last| ServiceCursor {
                created_at: last.created_at,
                id: last.id.clone(),
            })
        } else {
            None
        };
        Ok(ServicePage { services, next })
    }
}

async fn apply_item(
    tx: &mut Transaction<'_, Sqlite>,
    node_id: &str,
    now: i64,
    item: &AnnouncedService,
    slot: Slot,
    granted_by: Option<&str>,
    changes: &mut Vec<ServiceChange>,
) -> Result<(), StoreError> {
    let in_sync = slot
        .approved
        .as_ref()
        .map(|approved| same_config(approved, item));
    let change = match (&slot.approved, in_sync) {
        (Some(approved), Some(in_sync)) => {
            match (approved.announced_labels == item.labels, in_sync) {
                (true, true) => None,
                (false, true) => Some(RevisionChange::Labels),
                (true, false) => Some(RevisionChange::Settings),
                (false, false) => Some(RevisionChange::LabelsSettings),
            }
        }
        _ => Some(RevisionChange::New),
    };
    let pre_approver = granted_by.filter(|_| slot.approved.is_none());
    if let (Some(approved), Some(in_sync)) = (&slot.approved, in_sync) {
        refresh(tx, approved, in_sync, now, changes).await?;
    }
    let candidate = match (slot.pending, change) {
        (Some(pending), Some(_)) if same_revision(&pending, item) => {
            refresh(tx, &pending, pending.in_sync, now, changes).await?;
            Some(pending)
        }
        (Some(pending), change) => {
            let row = sqlx::query(SUPERSEDE)
                .bind(&pending.id)
                .fetch_one(&mut **tx)
                .await?;
            changes.push(ServiceChange::Superseded(service_from_row(&row)?));
            match change {
                Some(change) => Some(request(tx, node_id, now, item, change, changes).await?),
                None => None,
            }
        }
        (None, Some(change)) => Some(request(tx, node_id, now, item, change, changes).await?),
        (None, None) => None,
    };
    if let (Some(candidate), Some(approver)) = (candidate, pre_approver) {
        pre_approve(tx, &candidate, approver, now, changes).await?;
    }
    Ok(())
}

pub fn same_settings(kind: ServiceKind, a: &str, b: &str) -> bool {
    match kind {
        ServiceKind::Kubernetes => typed_equal(
            |text| serde_json::from_str::<KubernetesSettings>(text),
            a,
            b,
        ),
        ServiceKind::Postgres => {
            typed_equal(|text| serde_json::from_str::<PostgresSettings>(text), a, b)
        }
        ServiceKind::Tcp => typed_equal(|text| serde_json::from_str::<TcpSettings>(text), a, b),
    }
}

fn typed_equal<T: PartialEq, E>(parse: impl Fn(&str) -> Result<T, E>, a: &str, b: &str) -> bool {
    match (parse(a), parse(b)) {
        (Ok(a), Ok(b)) => a == b,
        _ => a == b,
    }
}

fn same_config(service: &Service, item: &AnnouncedService) -> bool {
    service.address_hint == item.address_hint
        && same_settings(service.kind, &service.settings, &item.settings)
}

fn same_revision(service: &Service, item: &AnnouncedService) -> bool {
    service.announced_labels == item.labels && same_config(service, item)
}

async fn allowances_for(
    tx: &mut Transaction<'_, Sqlite>,
    node_id: &str,
) -> Result<BTreeMap<(ServiceKind, String), Grant>, StoreError> {
    let rows = sqlx::query(ALLOWANCES_FOR_NODE)
        .bind(node_id)
        .fetch_all(&mut **tx)
        .await?;
    rows.iter()
        .map(|row| {
            let kind: String = row.try_get("kind")?;
            let labels: String = row.try_get("labels")?;
            let labels = serde_json::from_str(&labels).map_err(|err| {
                StoreError::Corrupt(format!("node_service_allowances.labels: {err}"))
            })?;
            Ok((
                (ServiceKind::parse(&kind)?, row.try_get("name")?),
                Grant {
                    labels,
                    granted_by: row.try_get("granted_by")?,
                },
            ))
        })
        .collect()
}

async fn pre_approve(
    tx: &mut Transaction<'_, Sqlite>,
    candidate: &Service,
    approver: &str,
    now: i64,
    changes: &mut Vec<ServiceChange>,
) -> Result<(), StoreError> {
    let holder = sqlx::query(HOLDER_ELSEWHERE)
        .bind(candidate.kind.as_str())
        .bind(&candidate.name)
        .bind(&candidate.node_id)
        .fetch_optional(&mut **tx)
        .await?;
    if holder.is_some() {
        return Ok(());
    }
    let row = sqlx::query(APPROVE)
        .bind(labels_to_text(&candidate.announced_labels)?)
        .bind(approver)
        .bind(now)
        .bind(&candidate.id)
        .fetch_one(&mut **tx)
        .await?;
    changes.push(ServiceChange::PreApproved {
        service: service_from_row(&row)?,
        approved_by: approver.to_owned(),
    });
    Ok(())
}

async fn prune_history(
    tx: &mut Transaction<'_, Sqlite>,
    service: &Service,
) -> Result<(), StoreError> {
    sqlx::query(PRUNE_HISTORY)
        .bind(&service.node_id)
        .bind(service.kind.as_str())
        .bind(&service.name)
        .bind(MAX_SERVICE_HISTORY)
        .execute(&mut **tx)
        .await?;
    Ok(())
}

async fn refresh(
    tx: &mut Transaction<'_, Sqlite>,
    service: &Service,
    in_sync: bool,
    now: i64,
    changes: &mut Vec<ServiceChange>,
) -> Result<(), StoreError> {
    let row = sqlx::query(REFRESH)
        .bind(now)
        .bind(in_sync)
        .bind(&service.id)
        .fetch_one(&mut **tx)
        .await?;
    let refreshed = service_from_row(&row)?;
    if !service.announced {
        changes.push(ServiceChange::Reannounced(refreshed.clone()));
    }
    match (service.in_sync, in_sync) {
        (true, false) => changes.push(ServiceChange::OutOfSync(refreshed)),
        (false, true) => changes.push(ServiceChange::InSync(refreshed)),
        _ => {}
    }
    Ok(())
}

async fn request(
    tx: &mut Transaction<'_, Sqlite>,
    node_id: &str,
    now: i64,
    item: &AnnouncedService,
    change: RevisionChange,
    changes: &mut Vec<ServiceChange>,
) -> Result<Service, StoreError> {
    let last: i64 = sqlx::query(LAST_REVISION)
        .bind(node_id)
        .bind(item.kind.as_str())
        .bind(&item.name)
        .fetch_one(&mut **tx)
        .await?
        .try_get("revision")?;
    let labels = labels_to_text(&item.labels)?;
    let row = sqlx::query(INSERT_PENDING)
        .bind(Uuid::new_v4().to_string())
        .bind(node_id)
        .bind(item.kind.as_str())
        .bind(&item.name)
        .bind(&labels)
        .bind(&labels)
        .bind(&item.settings)
        .bind(&item.address_hint)
        .bind(last.saturating_add(1))
        .bind(now)
        .bind(now)
        .fetch_one(&mut **tx)
        .await?;
    let service = service_from_row(&row)?;
    changes.push(ServiceChange::Requested {
        service: service.clone(),
        change,
    });
    Ok(service)
}

fn labels_from(row: &SqliteRow, column: &'static str) -> Result<Labels, StoreError> {
    let text: String = row.try_get(column)?;
    serde_json::from_str(&text)
        .map_err(|err| StoreError::Corrupt(format!("services.{column}: {err}")))
}

fn service_from_row(row: &SqliteRow) -> Result<Service, StoreError> {
    let kind: String = row.try_get("kind")?;
    let state: String = row.try_get("state")?;
    let outcome: Option<String> = row.try_get("outcome")?;
    Ok(Service {
        id: row.try_get("id")?,
        node_id: row.try_get("node_id")?,
        kind: ServiceKind::parse(&kind)?,
        name: row.try_get("name")?,
        labels: labels_from(row, "labels")?,
        announced_labels: labels_from(row, "announced_labels")?,
        settings: row.try_get("settings")?,
        address_hint: row.try_get("address_hint")?,
        state: ServiceState::parse(&state)?,
        revision: row.try_get("revision")?,
        announced: row.try_get("announced")?,
        approved_by: row.try_get("approved_by")?,
        approved_at: row.try_get("approved_at")?,
        created_at: row.try_get("created_at")?,
        last_seen_at: row.try_get("last_seen_at")?,
        in_sync: row.try_get("in_sync")?,
        outcome: outcome.as_deref().map(RevisionOutcome::parse).transpose()?,
        decided_by: row.try_get("decided_by")?,
        decided_at: row.try_get("decided_at")?,
    })
}
