use std::collections::BTreeMap;

use axum::body::Bytes;
use axum::extract::rejection::BytesRejection;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use jaunt_policy::{
    DeniedPrincipals, DeniedSet, GrantPrincipals, ResourceInfo, ResourceKind, ResourceReach,
    RoleDenial, RoleGrant,
};
use jaunt_store::{ServiceKind, ServiceState};
use serde::{Deserialize, Serialize};

use crate::control::Control;
use crate::http::{json_body, json_response, server_error};
use crate::labels::Labels;
use crate::naming::is_dns_label;

use super::admin_common::{invalid_value, known_id, not_found, unix_secs};
use super::route_limits::LimitedRoute;
use super::session::{PolicyRead, RequireAdmin, SessionsRead};

const ANY: &str = "*";

#[derive(Serialize)]
#[serde(untagged)]
enum Granted {
    Ssh {
        logins: Vec<String>,
        port_forwarding: bool,
        record_input: bool,
    },
    Kubernetes {
        kube_users: Vec<String>,
        kube_groups: Vec<String>,
        record_exec: bool,
        record_input: bool,
    },
    Database {
        db_users: Vec<String>,
        db_names: Vec<String>,
    },
    Tcp {},
}

#[derive(Serialize)]
#[serde(untagged)]
enum Denied {
    Ssh {
        logins: Vec<String>,
    },
    Kubernetes {
        kube_users: Option<Vec<String>>,
        kube_groups: Option<Vec<String>>,
    },
    Database {
        db_users: Vec<String>,
        db_names: Vec<String>,
    },
    Tcp {},
}

#[derive(Serialize)]
pub(super) struct AllowBody {
    role: String,
    users: Vec<String>,
    groups: Vec<String>,
    admin: Vec<&'static str>,
    #[serde(flatten)]
    granted: Granted,
}

#[derive(Serialize)]
pub(super) struct DenyBody {
    role: String,
    users: Vec<String>,
    groups: Vec<String>,
    #[serde(flatten)]
    denied: Denied,
}

#[derive(Serialize)]
struct ServiceAccessBody {
    service_id: String,
    kind: &'static str,
    name: String,
    labels: BTreeMap<String, String>,
    policy_hash: String,
    policy_loaded_at: Option<i64>,
    allows: Vec<AllowBody>,
    denies: Vec<DenyBody>,
}

#[derive(Serialize)]
struct PreviewBody {
    kind: &'static str,
    name: String,
    labels: BTreeMap<String, String>,
    policy_hash: String,
    policy_loaded_at: Option<i64>,
    allows: Vec<AllowBody>,
    denies: Vec<DenyBody>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PreviewRequest {
    kind: String,
    name: String,
    #[serde(default)]
    labels: BTreeMap<String, String>,
}

fn any_or(values: Option<Vec<String>>) -> Vec<String> {
    values.unwrap_or_else(|| vec![ANY.to_owned()])
}

fn denied_set(set: DeniedSet) -> Option<Vec<String>> {
    match set {
        DeniedSet::Absent => None,
        DeniedSet::Any => Some(vec![ANY.to_owned()]),
        DeniedSet::Listed(values) => Some(values),
    }
}

fn allow_body(grant: RoleGrant) -> AllowBody {
    let granted = match grant.principals {
        GrantPrincipals::Ssh {
            logins,
            port_forwarding,
            record_input,
        } => Granted::Ssh {
            logins,
            port_forwarding,
            record_input,
        },
        GrantPrincipals::Kubernetes {
            users,
            groups,
            record_exec,
            record_input,
        } => Granted::Kubernetes {
            kube_users: users,
            kube_groups: groups,
            record_exec,
            record_input,
        },
        GrantPrincipals::Database { users, names } => Granted::Database {
            db_users: users,
            db_names: names,
        },
        GrantPrincipals::Tcp => Granted::Tcp {},
    };
    AllowBody {
        role: grant.role,
        users: grant.users,
        groups: grant.groups,
        admin: grant
            .admin
            .iter()
            .map(|permission| permission.as_str())
            .collect(),
        granted,
    }
}

fn deny_body(denial: RoleDenial) -> DenyBody {
    let denied = match denial.principals {
        DeniedPrincipals::Ssh { logins } => Denied::Ssh {
            logins: any_or(logins),
        },
        DeniedPrincipals::Kubernetes { users, groups } => Denied::Kubernetes {
            kube_users: denied_set(users),
            kube_groups: denied_set(groups),
        },
        DeniedPrincipals::Database { users, names } => Denied::Database {
            db_users: any_or(users),
            db_names: any_or(names),
        },
        DeniedPrincipals::Tcp => Denied::Tcp {},
    };
    DenyBody {
        role: denial.role,
        users: denial.users,
        groups: denial.groups,
        denied,
    }
}

pub(super) fn deny_bodies(denies: Vec<RoleDenial>) -> Vec<DenyBody> {
    denies.into_iter().map(deny_body).collect()
}

pub(super) fn reach_bodies(reach: ResourceReach) -> (Vec<AllowBody>, Vec<DenyBody>) {
    (
        reach.allows.into_iter().map(allow_body).collect(),
        deny_bodies(reach.denies),
    )
}

pub(super) fn service_resource_kind(kind: ServiceKind) -> ResourceKind {
    match kind {
        ServiceKind::Kubernetes => ResourceKind::KubernetesCluster,
        ServiceKind::Postgres => ResourceKind::DatabaseServer,
        ServiceKind::Tcp => ResourceKind::TcpService,
    }
}

fn preview_kind(value: &str) -> Option<(ResourceKind, &'static str)> {
    match value {
        "server" => Some((ResourceKind::Node, "server")),
        "kubernetes" => Some((ResourceKind::KubernetesCluster, "kubernetes")),
        "postgres" => Some((ResourceKind::DatabaseServer, "postgres")),
        "tcp" => Some((ResourceKind::TcpService, "tcp")),
        _ => None,
    }
}

pub(crate) async fn service(
    State(control): State<Control>,
    admin: RequireAdmin<SessionsRead>,
    Path(id): Path<String>,
) -> Response {
    if let Err(limited) = control.web.route_limits.admit(
        &control,
        LimitedRoute::ServiceAccess,
        &admin.principal.actor(),
    ) {
        return limited.into_response();
    }
    let Some(id) = known_id(&id) else {
        return not_found();
    };
    let service = match control.store.services().get(id).await {
        Ok(Some(service)) if service.state != ServiceState::Removed => service,
        Ok(_) => return not_found(),
        Err(err) => {
            tracing::error!(target: "jaunt::control", error = %err, "reading a service failed");
            return server_error();
        }
    };
    let loaded = control.policy().loaded();
    let reach = loaded.set.roles_reaching_resource(
        service_resource_kind(service.kind),
        &ResourceInfo {
            name: service.name.clone(),
            labels: service.labels.clone(),
        },
    );
    let (allows, denies) = reach_bodies(reach);
    json_response(
        StatusCode::OK,
        &ServiceAccessBody {
            kind: service.kind.as_str(),
            policy_hash: loaded.set.hash().to_owned(),
            policy_loaded_at: loaded.loaded_at.and_then(unix_secs),
            service_id: service.id,
            name: service.name,
            labels: service.labels,
            allows,
            denies,
        },
    )
}

pub(crate) async fn preview(
    State(control): State<Control>,
    admin: RequireAdmin<PolicyRead>,
    headers: HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Response {
    if let Err(limited) = control.web.route_limits.admit(
        &control,
        LimitedRoute::AccessPreview,
        &admin.principal.actor(),
    ) {
        return limited.into_response();
    }
    let request: PreviewRequest = match json_body(&headers, body) {
        Ok(request) => request,
        Err(failure) => return failure.into_response(),
    };
    let Some((kind, kind_name)) = preview_kind(&request.kind) else {
        return invalid_value("invalid_kind");
    };
    if !is_dns_label(&request.name) {
        return invalid_value("invalid_name");
    }
    let labels = match Labels::new(request.labels) {
        Ok(labels) => labels.into_map(),
        Err(_) => return invalid_value("invalid_labels"),
    };
    let loaded = control.policy().loaded();
    let reach = loaded.set.roles_reaching_resource(
        kind,
        &ResourceInfo {
            name: request.name.clone(),
            labels: labels.clone(),
        },
    );
    let (allows, denies) = reach_bodies(reach);
    json_response(
        StatusCode::OK,
        &PreviewBody {
            kind: kind_name,
            name: request.name,
            labels,
            policy_hash: loaded.set.hash().to_owned(),
            policy_loaded_at: loaded.loaded_at.and_then(unix_secs),
            allows,
            denies,
        },
    )
}

#[cfg(test)]
mod tests {
    use jaunt_policy::{
        AdminPermission, DeniedPrincipals, DeniedSet, GrantPrincipals, ResourceReach, RoleDenial,
        RoleGrant,
    };
    use serde_json::json;

    use super::{preview_kind, reach_bodies};

    fn grant(principals: GrantPrincipals) -> RoleGrant {
        RoleGrant {
            role: "r".to_owned(),
            users: vec!["a@example.com".to_owned()],
            groups: vec!["g".to_owned()],
            admin: vec![AdminPermission::PolicyRead],
            principals,
        }
    }

    fn denial(principals: DeniedPrincipals) -> RoleDenial {
        RoleDenial {
            role: "d".to_owned(),
            users: Vec::new(),
            groups: vec!["g".to_owned()],
            principals,
        }
    }

    #[test]
    fn grants_and_denies_are_flat_rows_with_star_for_any_and_null_for_absent() {
        let (allows, denies) = reach_bodies(ResourceReach {
            allows: vec![
                grant(GrantPrincipals::Database {
                    users: vec!["app".to_owned()],
                    names: vec!["*".to_owned()],
                }),
                grant(GrantPrincipals::Tcp),
            ],
            denies: vec![
                denial(DeniedPrincipals::Ssh { logins: None }),
                denial(DeniedPrincipals::Kubernetes {
                    users: DeniedSet::Absent,
                    groups: DeniedSet::Listed(vec!["admins".to_owned()]),
                }),
                denial(DeniedPrincipals::Database {
                    users: Some(vec!["postgres".to_owned()]),
                    names: None,
                }),
            ],
        });
        assert_eq!(
            serde_json::to_value(&allows).unwrap(),
            json!([
                {"role": "r", "users": ["a@example.com"], "groups": ["g"],
                 "admin": ["policy.read"], "db_users": ["app"], "db_names": ["*"]},
                {"role": "r", "users": ["a@example.com"], "groups": ["g"],
                 "admin": ["policy.read"]}
            ])
        );
        assert_eq!(
            serde_json::to_value(&denies).unwrap(),
            json!([
                {"role": "d", "users": [], "groups": ["g"], "logins": ["*"]},
                {"role": "d", "users": [], "groups": ["g"], "kube_users": null,
                 "kube_groups": ["admins"]},
                {"role": "d", "users": [], "groups": ["g"], "db_users": ["postgres"],
                 "db_names": ["*"]}
            ])
        );
        for (text, known) in [
            ("server", true),
            ("kubernetes", true),
            ("postgres", true),
            ("tcp", true),
            ("node", false),
            ("Server", false),
            ("", false),
        ] {
            assert_eq!(preview_kind(text).is_some(), known, "{text}");
        }
    }
}
