use std::collections::BTreeSet;

use jaunt_proto::{KubernetesSettings, PostgresSettings, TcpSettings};
use serde_json::Value;
use sha2::{Digest, Sha256};
use sqlx::sqlite::SqliteRow;
use sqlx::{Row, Sqlite, Transaction};
use uuid::Uuid;

use crate::StoreError;
use crate::nodes::{Labels, labels_to_text};
use crate::services::{AnnouncedService, RevisionChange, Service, ServiceKind, ServiceState};

pub const MAX_REJECTIONS_PER_NODE: i64 = 64;
pub const MAX_REJECTION_PAGE: u32 = 200;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceRejection {
    pub id: String,
    pub node_id: String,
    pub kind: ServiceKind,
    pub name: String,
    pub fingerprint: String,
    pub labels: Labels,
    pub settings: String,
    pub address_hint: Option<String>,
    pub service_id: String,
    pub rejected_by: String,
    pub rejected_at: i64,
    pub last_announced_at: i64,
    pub current: bool,
}

impl ServiceRejection {
    pub fn announced(&self) -> AnnouncedService {
        AnnouncedService {
            kind: self.kind,
            name: self.name.clone(),
            labels: self.labels.clone(),
            settings: self.settings.clone(),
            address_hint: self.address_hint.clone(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RejectedService {
    pub service: Service,
    pub rejection: ServiceRejection,
    pub evicted: Vec<ServiceRejection>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServiceRejectOutcome {
    Rejected(Box<RejectedService>),
    NotFound,
    WrongState(ServiceState),
    NodeNotActive,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestedRevision {
    pub service: Service,
    pub change: RevisionChange,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForgottenRejection {
    pub rejection: ServiceRejection,
    pub requested: Option<RequestedRevision>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ForgetOutcome {
    Forgotten(Box<ForgottenRejection>),
    NotFound,
    TooMany,
    NodeNotActive,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RejectionCursor {
    pub rejected_at: i64,
    pub id: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RejectionQuery {
    pub node_id: String,
    pub after: Option<RejectionCursor>,
    pub limit: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RejectionPage {
    pub rejections: Vec<ServiceRejection>,
    pub next: Option<RejectionCursor>,
}

macro_rules! rejection_columns {
    () => {
        "id, node_id, kind, name, fingerprint, labels, settings, address_hint, service_id, \
         rejected_by, rejected_at, last_announced_at, current"
    };
}

const REMEMBER: &str = concat!(
    "INSERT INTO service_rejections (",
    rejection_columns!(),
    ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1) \
     ON CONFLICT (node_id, kind, name, fingerprint) DO UPDATE SET current = 1, \
     service_id = excluded.service_id, rejected_by = excluded.rejected_by, \
     rejected_at = excluded.rejected_at, last_announced_at = excluded.last_announced_at \
     RETURNING ",
    rejection_columns!()
);

const CLEAR_SLOT: &str = "UPDATE service_rejections SET current = 0 \
    WHERE node_id = ? AND kind = ? AND name = ? AND current = 1";

const FIND: &str = "SELECT id FROM service_rejections \
    WHERE node_id = ? AND kind = ? AND name = ? AND fingerprint = ?";

const MARK_CURRENT: &str =
    "UPDATE service_rejections SET current = 1, last_announced_at = ? WHERE id = ?";

const CURRENT_FOR_NODE: &str =
    "SELECT id, kind, name FROM service_rejections WHERE node_id = ? AND current = 1";

const CLEAR_ONE: &str = "UPDATE service_rejections SET current = 0 WHERE id = ?";

const EVICT: &str = concat!(
    "DELETE FROM service_rejections WHERE id IN (SELECT id FROM service_rejections \
     WHERE node_id = ? AND id <> ? ORDER BY rejected_at DESC, id DESC LIMIT -1 OFFSET ?) \
     RETURNING ",
    rejection_columns!()
);

pub(crate) const FORGET: &str = concat!(
    "DELETE FROM service_rejections WHERE id = ? RETURNING ",
    rejection_columns!()
);

pub(crate) const DELETE_FOR_NODE: &str = "DELETE FROM service_rejections WHERE node_id = ?";

pub(crate) const SELECT_FOR_NODE: &str = concat!(
    "SELECT ",
    rejection_columns!(),
    " FROM service_rejections WHERE node_id = "
);

pub(crate) const CURRENT_ALL: &str = concat!(
    "SELECT ",
    rejection_columns!(),
    " FROM service_rejections WHERE current = 1 ORDER BY node_id, kind, name, id LIMIT ?"
);

pub fn service_fingerprint(item: &AnnouncedService) -> String {
    let labels = item
        .labels
        .iter()
        .map(|(key, value)| (key.clone(), Value::String(value.clone())))
        .collect();
    let canonical = Value::Object(
        [
            (
                "address",
                item.address_hint.clone().map_or(Value::Null, Value::String),
            ),
            ("kind", Value::String(item.kind.as_str().to_owned())),
            ("labels", Value::Object(labels)),
            ("name", Value::String(item.name.clone())),
            ("settings", typed_settings(item.kind, &item.settings)),
        ]
        .into_iter()
        .map(|(key, value)| (key.to_owned(), value))
        .collect(),
    );
    let mut text = String::new();
    write_canonical(&canonical, &mut text);
    hex(&Sha256::digest(text.as_bytes()))
}

fn typed_settings(kind: ServiceKind, text: &str) -> Value {
    let typed = match kind {
        ServiceKind::Kubernetes => {
            serde_json::from_str::<KubernetesSettings>(text).and_then(serde_json::to_value)
        }
        ServiceKind::Postgres => {
            serde_json::from_str::<PostgresSettings>(text).and_then(serde_json::to_value)
        }
        ServiceKind::Tcp => {
            serde_json::from_str::<TcpSettings>(text).and_then(serde_json::to_value)
        }
    };
    typed.unwrap_or_else(|_| Value::String(text.to_owned()))
}

fn write_canonical(value: &Value, out: &mut String) {
    match value {
        Value::Object(map) => {
            let mut entries: Vec<(&String, &Value)> = map.iter().collect();
            entries.sort_by(|left, right| left.0.cmp(right.0));
            out.push('{');
            for (index, (key, item)) in entries.into_iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                out.push_str(&Value::String(key.clone()).to_string());
                out.push(':');
                write_canonical(item, out);
            }
            out.push('}');
        }
        Value::Array(items) => {
            out.push('[');
            for (index, item) in items.iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                write_canonical(item, out);
            }
            out.push(']');
        }
        scalar => out.push_str(&scalar.to_string()),
    }
}

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut text = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        text.push(char::from(DIGITS[usize::from(byte >> 4)]));
        text.push(char::from(DIGITS[usize::from(byte & 0x0f)]));
    }
    text
}

pub(crate) async fn remember(
    tx: &mut Transaction<'_, Sqlite>,
    service: &Service,
    rejected_by: &str,
    now: i64,
) -> Result<(ServiceRejection, Vec<ServiceRejection>), StoreError> {
    let copy = AnnouncedService {
        kind: service.kind,
        name: service.name.clone(),
        labels: service.announced_labels.clone(),
        settings: service.settings.clone(),
        address_hint: service.address_hint.clone(),
    };
    clear_slot(tx, &service.node_id, service.kind, &service.name).await?;
    let row = sqlx::query(REMEMBER)
        .bind(Uuid::new_v4().to_string())
        .bind(&service.node_id)
        .bind(service.kind.as_str())
        .bind(&service.name)
        .bind(service_fingerprint(&copy))
        .bind(labels_to_text(&copy.labels)?)
        .bind(&copy.settings)
        .bind(&copy.address_hint)
        .bind(&service.id)
        .bind(rejected_by)
        .bind(now)
        .bind(now)
        .fetch_one(&mut **tx)
        .await?;
    let rejection = rejection_from_row(&row)?;
    let evicted = sqlx::query(EVICT)
        .bind(&rejection.node_id)
        .bind(&rejection.id)
        .bind(MAX_REJECTIONS_PER_NODE - 1)
        .fetch_all(&mut **tx)
        .await?
        .iter()
        .map(rejection_from_row)
        .collect::<Result<Vec<_>, _>>()?;
    Ok((rejection, evicted))
}

pub(crate) async fn recall(
    tx: &mut Transaction<'_, Sqlite>,
    node_id: &str,
    item: &AnnouncedService,
    now: i64,
) -> Result<bool, StoreError> {
    let found = sqlx::query(FIND)
        .bind(node_id)
        .bind(item.kind.as_str())
        .bind(&item.name)
        .bind(service_fingerprint(item))
        .fetch_optional(&mut **tx)
        .await?;
    clear_slot(tx, node_id, item.kind, &item.name).await?;
    let Some(found) = found else {
        return Ok(false);
    };
    let id: String = found.try_get("id")?;
    sqlx::query(MARK_CURRENT)
        .bind(now)
        .bind(&id)
        .execute(&mut **tx)
        .await?;
    Ok(true)
}

pub(crate) async fn clear_slot(
    tx: &mut Transaction<'_, Sqlite>,
    node_id: &str,
    kind: ServiceKind,
    name: &str,
) -> Result<(), StoreError> {
    sqlx::query(CLEAR_SLOT)
        .bind(node_id)
        .bind(kind.as_str())
        .bind(name)
        .execute(&mut **tx)
        .await?;
    Ok(())
}

pub(crate) async fn clear_unannounced(
    tx: &mut Transaction<'_, Sqlite>,
    node_id: &str,
    announced: &BTreeSet<(ServiceKind, String)>,
) -> Result<(), StoreError> {
    let rows = sqlx::query(CURRENT_FOR_NODE)
        .bind(node_id)
        .fetch_all(&mut **tx)
        .await?;
    for row in &rows {
        let kind: String = row.try_get("kind")?;
        let key = (
            ServiceKind::parse(&kind)?,
            row.try_get::<String, _>("name")?,
        );
        if announced.contains(&key) {
            continue;
        }
        sqlx::query(CLEAR_ONE)
            .bind(row.try_get::<String, _>("id")?)
            .execute(&mut **tx)
            .await?;
    }
    Ok(())
}

pub(crate) fn rejection_from_row(row: &SqliteRow) -> Result<ServiceRejection, StoreError> {
    let kind: String = row.try_get("kind")?;
    let labels: String = row.try_get("labels")?;
    Ok(ServiceRejection {
        id: row.try_get("id")?,
        node_id: row.try_get("node_id")?,
        kind: ServiceKind::parse(&kind)?,
        name: row.try_get("name")?,
        fingerprint: row.try_get("fingerprint")?,
        labels: serde_json::from_str(&labels)
            .map_err(|err| StoreError::Corrupt(format!("service_rejections.labels: {err}")))?,
        settings: row.try_get("settings")?,
        address_hint: row.try_get("address_hint")?,
        service_id: row.try_get("service_id")?,
        rejected_by: row.try_get("rejected_by")?,
        rejected_at: row.try_get("rejected_at")?,
        last_announced_at: row.try_get("last_announced_at")?,
        current: row.try_get("current")?,
    })
}
