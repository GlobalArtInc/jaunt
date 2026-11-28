use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::service::ServiceKind;

pub const MAX_JOIN_TOKEN_SERVICES: usize = 8;
pub const MAX_JOIN_TOKEN_SERVICES_TEXT: usize = 8192;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceAllowance {
    pub kind: ServiceKind,
    pub name: String,
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
}

impl fmt::Display for ServiceAllowance {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.kind.as_str(), self.name)?;
        let mut separator = '@';
        for (key, value) in &self.labels {
            write!(f, "{separator}{key}={value}")?;
            separator = ',';
        }
        Ok(())
    }
}

pub fn service_allowances_text(allowances: &[ServiceAllowance]) -> String {
    allowances
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(";")
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use serde_json::json;

    use super::{ServiceAllowance, ServiceKind, service_allowances_text};

    #[test]
    fn an_allowance_is_exactly_a_kind_a_name_and_labels_on_the_wire() {
        let allowance = ServiceAllowance {
            kind: ServiceKind::Kubernetes,
            name: "prod-eu".to_owned(),
            labels: BTreeMap::from([("env".to_owned(), "prod".to_owned())]),
        };
        let wire = json!({"kind": "kubernetes", "name": "prod-eu", "labels": {"env": "prod"}});

        assert_eq!(serde_json::to_value(&allowance).unwrap(), wire);
        assert_eq!(
            serde_json::from_value::<ServiceAllowance>(wire).unwrap(),
            allowance
        );
        assert!(
            serde_json::from_value::<ServiceAllowance>(json!({"kind": "kubernetes", "name": "a"}))
                .unwrap()
                .labels
                .is_empty()
        );
        for refused in [
            json!({"kind": "kubernetes", "name": "prod-eu", "address": "10.0.0.1:443"}),
            json!({"kind": "Kubernetes", "name": "prod-eu"}),
            json!({"kind": "kube", "name": "prod-eu"}),
            json!({"kind": "kubernetes", "name": "prod-eu", "labels": ["env=prod"]}),
            json!({"kind": "kubernetes"}),
            json!({"name": "prod-eu"}),
        ] {
            assert!(
                serde_json::from_value::<ServiceAllowance>(refused.clone()).is_err(),
                "{refused}"
            );
        }
    }

    #[test]
    fn the_text_form_lists_kind_name_and_sorted_labels_and_separates_entries() {
        let labelled = ServiceAllowance {
            kind: ServiceKind::Kubernetes,
            name: "prod-eu".to_owned(),
            labels: BTreeMap::from([
                ("team".to_owned(), "payments".to_owned()),
                ("env".to_owned(), "prod".to_owned()),
            ]),
        };
        let bare = ServiceAllowance {
            kind: ServiceKind::Kubernetes,
            name: "prod-us".to_owned(),
            labels: BTreeMap::new(),
        };

        assert_eq!(
            service_allowances_text(&[labelled, bare]),
            "kubernetes:prod-eu@env=prod,team=payments;kubernetes:prod-us"
        );
        assert_eq!(service_allowances_text(&[]), "");
    }
}
