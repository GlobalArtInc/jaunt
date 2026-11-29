use std::collections::BTreeMap;

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::Response;
use jaunt_store::{RevisionOutcome, Service, ServiceState, StoreError};
use serde::Serialize;
use serde_json::Value;

use crate::control::Control;
use crate::http::{json_response, server_error};

use super::admin_common::{known_id, not_found};
use super::route_limits::LimitedRoute;
use super::services::{ServiceBody, facts, service_body};
use super::session::{NodesApprove, RequireAdmin};

const RECENT_SESSIONS_SECS: i64 = 86_400;

#[derive(Serialize)]
struct SessionCountsBody {
    open: i64,
    last_24h: i64,
}

#[derive(Serialize)]
struct DetailBody {
    #[serde(flatten)]
    service: ServiceBody,
    sessions: SessionCountsBody,
}

#[derive(Serialize)]
struct RevisionBody {
    id: String,
    revision: i64,
    state: &'static str,
    labels: BTreeMap<String, String>,
    announced_labels: BTreeMap<String, String>,
    settings: Value,
    address_hint: Option<String>,
    decided_by: Option<String>,
    decided_at: Option<i64>,
    closed_by: Option<String>,
    closed_at: Option<i64>,
    outcome: Option<&'static str>,
    created_at: i64,
}

#[derive(Serialize)]
struct RevisionsBody {
    service_id: String,
    revisions: Vec<RevisionBody>,
}

pub(super) fn revision_state(service: &Service) -> &'static str {
    match (service.state, service.approved_at) {
        (ServiceState::Pending, _) => "pending",
        (ServiceState::Approved, _) => "approved",
        (ServiceState::Removed, None) => "rejected",
        (ServiceState::Removed, Some(_)) => "retired",
    }
}

fn revision_body(service: Service) -> Result<RevisionBody, StoreError> {
    let settings = serde_json::from_str(&service.settings)
        .map_err(|_| StoreError::Corrupt("services.settings: not valid JSON".to_owned()))?;
    Ok(RevisionBody {
        state: revision_state(&service),
        id: service.id,
        revision: service.revision,
        labels: service.labels,
        announced_labels: service.announced_labels,
        settings,
        address_hint: service.address_hint,
        outcome: service.outcome.map(RevisionOutcome::as_str),
        decided_by: service.approved_by,
        decided_at: service.approved_at,
        closed_by: service.decided_by,
        closed_at: service.decided_at,
        created_at: service.created_at,
    })
}

pub(crate) async fn detail(
    State(control): State<Control>,
    admin: RequireAdmin<NodesApprove>,
    Path(id): Path<String>,
) -> Response {
    if let Err(limited) = control.web.route_limits.admit(
        &control,
        LimitedRoute::ServiceDetail,
        &admin.principal.actor(),
    ) {
        return limited.into_response();
    }
    let Some(id) = known_id(&id) else {
        return not_found();
    };
    let Some(now) = control.now() else {
        tracing::error!(target: "jaunt::control", "the clock is before the unix epoch");
        return server_error();
    };
    let answered = async {
        let Some(service) = control.store.services().get(id).await? else {
            return Ok(None);
        };
        let counts = control
            .store
            .sessions()
            .service_counts(id, now.secs.saturating_sub(RECENT_SESSIONS_SECS))
            .await?;
        let facts = facts(&control).await?;
        Ok::<_, StoreError>(Some(DetailBody {
            service: service_body(&control, service, &facts)?,
            sessions: SessionCountsBody {
                open: counts.open,
                last_24h: counts.since,
            },
        }))
    }
    .await;
    match answered {
        Ok(Some(body)) => json_response(StatusCode::OK, &body),
        Ok(None) => not_found(),
        Err(err) => {
            tracing::error!(target: "jaunt::control", error = %err, "reading a service failed");
            server_error()
        }
    }
}

pub(crate) async fn revisions(
    State(control): State<Control>,
    admin: RequireAdmin<NodesApprove>,
    Path(id): Path<String>,
) -> Response {
    if let Err(limited) = control.web.route_limits.admit(
        &control,
        LimitedRoute::ServiceRevisions,
        &admin.principal.actor(),
    ) {
        return limited.into_response();
    }
    let Some(id) = known_id(&id) else {
        return not_found();
    };
    let answered = match control.store.services().revisions(id).await {
        Ok(Some(rows)) => rows
            .into_iter()
            .map(revision_body)
            .collect::<Result<Vec<_>, _>>()
            .map(Some),
        Ok(None) => Ok(None),
        Err(err) => Err(err),
    };
    match answered {
        Ok(Some(revisions)) => json_response(
            StatusCode::OK,
            &RevisionsBody {
                service_id: id.to_owned(),
                revisions,
            },
        ),
        Ok(None) => not_found(),
        Err(err) => {
            tracing::error!(target: "jaunt::control", error = %err, "reading the revisions of a service failed");
            server_error()
        }
    }
}

#[cfg(test)]
mod tests {
    use jaunt_store::{Service, ServiceKind, ServiceState};

    use super::revision_state;

    fn service(state: ServiceState, approved_at: Option<i64>) -> Service {
        Service {
            id: "id".to_owned(),
            node_id: "node".to_owned(),
            kind: ServiceKind::Tcp,
            name: "grafana".to_owned(),
            labels: Default::default(),
            announced_labels: Default::default(),
            settings: "{}".to_owned(),
            address_hint: None,
            state,
            revision: 1,
            announced: true,
            approved_by: approved_at.map(|_| "web:admin".to_owned()),
            approved_at,
            created_at: 0,
            last_seen_at: 0,
            in_sync: true,
            outcome: None,
            decided_by: None,
            decided_at: None,
        }
    }

    #[test]
    fn a_removed_revision_is_rejected_unless_it_was_approved_before() {
        for (state, approved_at, expected) in [
            (ServiceState::Pending, None, "pending"),
            (ServiceState::Approved, Some(5), "approved"),
            (ServiceState::Removed, None, "rejected"),
            (ServiceState::Removed, Some(5), "retired"),
        ] {
            assert_eq!(
                revision_state(&service(state, approved_at)),
                expected,
                "{state:?}"
            );
        }
    }
}
