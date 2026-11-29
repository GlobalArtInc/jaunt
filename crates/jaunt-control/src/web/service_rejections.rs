use axum::extract::{Path, State};
use axum::http::{StatusCode, Uri};
use axum::response::Response;
use jaunt_proto::{ServiceRejectionForgotten, ServiceRejectionList, ServiceRejectionView};
use jaunt_store::{
    ForgetOutcome, ForgottenRejection, RejectionCursor, RejectionQuery, ServiceRejection,
    StoreError,
};

use crate::control::Control;
use crate::http::{json_response, server_error};
use crate::revocation::is_identifier;
use crate::service_audit;
use crate::services::wire_kind;

use super::admin_common::{DEFAULT_PAGE, Refusal, conflict, known_id, not_found, once, page_limit};
use super::route_limits::LimitedRoute;
use super::session::{NodesApprove, RequireAdmin};

fn view(rejection: ServiceRejection) -> Result<ServiceRejectionView, StoreError> {
    let settings = serde_json::from_str(&rejection.settings).map_err(|_| {
        StoreError::Corrupt("service_rejections.settings: not valid JSON".to_owned())
    })?;
    Ok(ServiceRejectionView {
        id: rejection.id,
        kind: wire_kind(rejection.kind),
        name: rejection.name,
        labels: rejection.labels,
        address_hint: rejection.address_hint,
        settings,
        rejected_by: rejection.rejected_by,
        rejected_at: rejection.rejected_at,
        last_announced_at: rejection.last_announced_at,
        current: rejection.current,
    })
}

pub(crate) async fn list(
    State(control): State<Control>,
    admin: RequireAdmin<NodesApprove>,
    uri: Uri,
) -> Response {
    if let Err(limited) = control.web.route_limits.admit(
        &control,
        LimitedRoute::ServiceRejections,
        &admin.principal.actor(),
    ) {
        return limited.into_response();
    }
    let query = match list_query(uri.query()) {
        Ok(query) => query,
        Err(refusal) => return refusal.into_response(),
    };
    let answered = async {
        let page = control.store.services().rejections(&query).await?;
        Ok::<_, StoreError>(ServiceRejectionList {
            next: page.next.as_ref().map(cursor_text),
            rejections: page
                .rejections
                .into_iter()
                .map(view)
                .collect::<Result<_, _>>()?,
        })
    }
    .await;
    match answered {
        Ok(body) => json_response(StatusCode::OK, &body),
        Err(err) => {
            tracing::error!(target: "jaunt::control", error = %err, "listing the service rejections failed");
            server_error()
        }
    }
}

pub(crate) async fn forget(
    State(control): State<Control>,
    admin: RequireAdmin<NodesApprove>,
    Path(id): Path<String>,
) -> Response {
    let actor = admin.principal.actor();
    if let Err(limited) =
        control
            .web
            .route_limits
            .admit(&control, LimitedRoute::ServiceRejectionForget, &actor)
    {
        return limited.into_response();
    }
    let Some(id) = known_id(&id).map(str::to_owned) else {
        return not_found();
    };
    let finished = tokio::spawn(async move {
        let Some(now) = control.now() else {
            tracing::error!(target: "jaunt::control", "the clock is before the unix epoch");
            return server_error();
        };
        match control
            .store
            .services()
            .forget_rejection(&id, now.secs)
            .await
        {
            Ok(ForgetOutcome::Forgotten(forgotten)) => {
                let ForgottenRejection {
                    rejection,
                    requested,
                } = *forgotten;
                service_audit::rejection_forgotten(
                    &rejection,
                    &actor,
                    requested.as_ref().map(|requested| &requested.service),
                );
                if let Some(requested) = &requested {
                    service_audit::requested(&requested.service, requested.change);
                }
                json_response(
                    StatusCode::OK,
                    &ServiceRejectionForgotten {
                        requested: requested.map(|requested| requested.service.id),
                    },
                )
            }
            Ok(ForgetOutcome::NotFound) => not_found(),
            Ok(ForgetOutcome::TooMany) => conflict("too_many_services"),
            Ok(ForgetOutcome::NodeNotActive) => conflict("node_not_active"),
            Err(err) => {
                tracing::error!(target: "jaunt::control", error = %err, "forgetting a service rejection failed");
                server_error()
            }
        }
    })
    .await;
    finished.unwrap_or_else(|_| {
        tracing::error!(target: "jaunt::control", "the service rejection task did not finish");
        server_error()
    })
}

fn list_query(query: Option<&str>) -> Result<RejectionQuery, Refusal> {
    let mut node_id = None;
    let mut limit = None;
    let mut after = None;
    for (key, value) in form_urlencoded::parse(query.unwrap_or_default().as_bytes()) {
        match key.as_ref() {
            "node_id" => once(
                &mut node_id,
                known_id(&value)
                    .map(str::to_owned)
                    .ok_or(Refusal::Invalid("invalid_node_id"))?,
            )?,
            "limit" => once(&mut limit, page_limit(&value)?)?,
            "cursor" => once(&mut after, parse_cursor(&value).ok_or(Refusal::Malformed)?)?,
            _ => return Err(Refusal::Malformed),
        }
    }
    Ok(RejectionQuery {
        node_id: node_id.ok_or(Refusal::Invalid("invalid_node_id"))?,
        after,
        limit: limit.unwrap_or(DEFAULT_PAGE),
    })
}

fn cursor_text(cursor: &RejectionCursor) -> String {
    format!("{}.{}", cursor.rejected_at, cursor.id)
}

fn parse_cursor(text: &str) -> Option<RejectionCursor> {
    let (rejected_at, id) = text.split_once('.')?;
    let rejected_at = rejected_at.parse::<i64>().ok()?;
    is_identifier(id).then(|| RejectionCursor {
        rejected_at,
        id: id.to_owned(),
    })
}

#[cfg(test)]
mod tests {
    use jaunt_store::RejectionCursor;

    use super::{Refusal, cursor_text, list_query, parse_cursor};

    #[test]
    fn rejection_list_queries_need_a_node_and_are_parsed_strictly() {
        let cursor = RejectionCursor {
            rejected_at: 17,
            id: "67e55044-10b1-426f-9247-bb680e5fe0c8".to_owned(),
        };
        assert_eq!(parse_cursor(&cursor_text(&cursor)), Some(cursor.clone()));
        let parsed = list_query(Some(&format!(
            "node_id=n-1&limit=5&cursor={}",
            cursor_text(&cursor)
        )))
        .unwrap();
        assert_eq!(parsed.node_id, "n-1");
        assert_eq!((parsed.limit, parsed.after), (5, Some(cursor)));
        assert_eq!(list_query(Some("node_id=n-1")).unwrap().limit, 50);
        for (query, refusal) in [
            ("", Refusal::Invalid("invalid_node_id")),
            ("limit=5", Refusal::Invalid("invalid_node_id")),
            ("node_id=a/b", Refusal::Invalid("invalid_node_id")),
            ("node_id=n-1&limit=0", Refusal::Invalid("invalid_limit")),
            ("node_id=n-1&node_id=n-1", Refusal::Malformed),
            ("node_id=n-1&cursor=x.y", Refusal::Malformed),
            ("node_id=n-1&state=current", Refusal::Malformed),
        ] {
            assert_eq!(list_query(Some(query)), Err(refusal), "{query}");
        }
    }
}
