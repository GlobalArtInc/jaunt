use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::service::ServiceKind;

pub const SERVICE_REJECTIONS_PATH: &str = "/v1/admin/service-rejections";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceRejectionView {
    pub id: String,
    pub kind: ServiceKind,
    pub name: String,
    pub labels: BTreeMap<String, String>,
    pub address_hint: Option<String>,
    pub settings: serde_json::Value,
    pub rejected_by: String,
    pub rejected_at: i64,
    pub last_announced_at: i64,
    pub current: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceRejectionList {
    pub rejections: Vec<ServiceRejectionView>,
    pub next: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceRejectionForgotten {
    pub requested: Option<String>,
}

pub fn service_rejection_path(id: &str) -> String {
    format!("{SERVICE_REJECTIONS_PATH}/{id}")
}
