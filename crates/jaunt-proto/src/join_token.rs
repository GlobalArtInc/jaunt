use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::service_allowance::ServiceAllowance;

pub const JOIN_TOKENS_PATH: &str = "/v1/admin/join-tokens";
pub const JOIN_TOKEN_DEFAULT_USES: u32 = 1;
pub const JOIN_TOKEN_DEFAULT_TTL_SECS: u64 = 3_600;
pub const JOIN_TOKEN_MAX_LIVE_PER_CREATOR: u32 = 50;
pub const JOIN_TOKEN_MAX_LIVE: u32 = 500;
const REDACTED: &str = "[redacted]";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum JoinTokenScope {
    Exact(String),
    Prefix(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JoinTokenCreateRequest {
    pub scope: JoinTokenScope,
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
    #[serde(default = "default_uses")]
    pub uses: u32,
    #[serde(default = "default_ttl_secs")]
    pub ttl_secs: u64,
    #[serde(default)]
    pub allow_replace: bool,
    #[serde(default)]
    pub services: Vec<ServiceAllowance>,
}

const fn default_uses() -> u32 {
    JOIN_TOKEN_DEFAULT_USES
}

const fn default_ttl_secs() -> u64 {
    JOIN_TOKEN_DEFAULT_TTL_SECS
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum JoinTokenState {
    Active,
    Spent,
    Revoked,
}

impl JoinTokenState {
    pub const fn as_str(self) -> &'static str {
        match self {
            JoinTokenState::Active => "active",
            JoinTokenState::Spent => "spent",
            JoinTokenState::Revoked => "revoked",
        }
    }

    pub fn parse(value: &str) -> Option<JoinTokenState> {
        match value {
            "active" => Some(JoinTokenState::Active),
            "spent" => Some(JoinTokenState::Spent),
            "revoked" => Some(JoinTokenState::Revoked),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JoinTokenView {
    pub id: String,
    pub scope: JoinTokenScope,
    pub labels: BTreeMap<String, String>,
    pub state: JoinTokenState,
    pub max_uses: i64,
    pub uses_left: i64,
    pub expires_at: i64,
    pub allow_replace: bool,
    pub services: Vec<ServiceAllowance>,
    pub created_by: String,
    pub created_at: i64,
    pub revoked_at: Option<i64>,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JoinTokenCreated {
    #[serde(flatten)]
    pub token: JoinTokenView,
    pub secret: String,
}

impl fmt::Debug for JoinTokenCreated {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JoinTokenCreated")
            .field("token", &self.token)
            .field("secret", &REDACTED)
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JoinTokenList {
    pub join_tokens: Vec<JoinTokenView>,
    pub next: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JoinTokenNode {
    pub id: String,
    pub name: String,
    pub state: String,
    pub created_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JoinTokenDetail {
    #[serde(flatten)]
    pub token: JoinTokenView,
    pub nodes: Vec<JoinTokenNode>,
    pub nodes_truncated: bool,
}

pub fn join_token_path(id: &str) -> String {
    format!("{JOIN_TOKENS_PATH}/{id}")
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use serde_json::json;

    use super::{
        JoinTokenCreateRequest, JoinTokenCreated, JoinTokenScope, JoinTokenState, JoinTokenView,
    };
    use crate::service::ServiceKind;
    use crate::service_allowance::ServiceAllowance;

    #[test]
    fn a_create_request_has_one_scope_defaults_and_no_unknown_fields() {
        let minimal: JoinTokenCreateRequest =
            serde_json::from_value(json!({"scope": {"prefix": "web-"}})).unwrap();
        assert_eq!(minimal.scope, JoinTokenScope::Prefix("web-".to_owned()));
        assert_eq!((minimal.uses, minimal.ttl_secs), (1, 3_600));
        assert!(minimal.labels.is_empty() && !minimal.allow_replace);
        assert!(minimal.services.is_empty());
        let full: JoinTokenCreateRequest = serde_json::from_value(json!({
            "scope": {"exact": "web-01"}, "labels": {"env": "prod"}, "uses": 5,
            "ttl_secs": 7200, "allow_replace": true,
            "services": [{"kind": "kubernetes", "name": "prod-eu", "labels": {"env": "prod"}}]
        }))
        .unwrap();
        assert_eq!(full.scope, JoinTokenScope::Exact("web-01".to_owned()));
        assert_eq!(
            full.services,
            [ServiceAllowance {
                kind: ServiceKind::Kubernetes,
                name: "prod-eu".to_owned(),
                labels: BTreeMap::from([("env".to_owned(), "prod".to_owned())]),
            }]
        );
        for refused in [
            json!({"scope": {"exact": "a", "prefix": "b"}}),
            json!({"scope": {"glob": "web-*"}}),
            json!({"scope": "web-01"}),
            json!({"scope": {"exact": "web-01"}, "allowances": []}),
            json!({"scope": {"exact": "web-01"}, "services": [{"kind": "kubernetes"}]}),
            json!({"scope": {"exact": "web-01"}, "uses": -1}),
            json!({"labels": {}}),
        ] {
            assert!(
                serde_json::from_value::<JoinTokenCreateRequest>(refused.clone()).is_err(),
                "{refused}"
            );
        }
    }

    #[test]
    fn the_debug_form_of_a_created_token_hides_the_secret() {
        let created = JoinTokenCreated {
            token: JoinTokenView {
                id: "id".to_owned(),
                scope: JoinTokenScope::Exact("web-01".to_owned()),
                labels: Default::default(),
                state: JoinTokenState::Active,
                max_uses: 1,
                uses_left: 1,
                expires_at: 1,
                allow_replace: false,
                services: Vec::new(),
                created_by: "web:u".to_owned(),
                created_at: 0,
                revoked_at: None,
            },
            secret: "jt1.very-secret".to_owned(),
        };
        let shown = format!("{created:?}");
        assert!(!shown.contains("very-secret"), "{shown}");
        assert!(shown.contains("[redacted]"), "{shown}");
        for state in [
            JoinTokenState::Active,
            JoinTokenState::Spent,
            JoinTokenState::Revoked,
        ] {
            assert_eq!(JoinTokenState::parse(state.as_str()), Some(state));
        }
        assert_eq!(JoinTokenState::parse("expired"), None);
    }
}
