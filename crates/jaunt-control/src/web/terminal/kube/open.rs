use std::net::SocketAddr;
use std::sync::Arc;

use axum::Extension;
use axum::body::Bytes;
use axum::extract::rejection::BytesRejection;
use axum::extract::ws::WebSocketUpgrade;
use axum::extract::{FromRequestParts, Request, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;

use super::audit::{self, KubeDenial};
use super::run::{self, KubePlan};
use super::target::{KubeTarget, Named, Reach, StoreFailed, reach};
use crate::control::Control;
use crate::device::net::ClientAddress;
use crate::http::{error_response, json_body, json_response, server_error};
use crate::serve::SocketWrites;
use crate::web::session::WebSession;
use crate::web::terminal::live::Limits;
use crate::web::terminal::open::{
    LimitBody, MAX_WRITE_BUFFER_BYTES, RefusalBody, TicketBody, WRITE_BUFFER_BYTES, client_address,
    not_found,
};
use crate::web::terminal::protocol::{self, Offer};
use crate::web::terminal::tickets::{Binding, IssueProblem};
use crate::web::terminal::{
    Installed, TERMINAL_MAX_FRAME_BYTES, TERMINAL_SUBPROTOCOL, TERMINAL_TICKET_TTL_SECS,
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TicketRequest {
    cluster: String,
    namespace: String,
    pod: String,
    #[serde(default)]
    container: Option<String>,
    #[serde(default)]
    user: Option<String>,
}

fn enabled(control: &Control) -> Option<Arc<Installed>> {
    if !control.web_kube_enabled() {
        return None;
    }
    control.web.terminals.installed()
}

fn denial<'a>(
    user_id: &'a str,
    reason: &'a str,
    target: &'a KubeTarget,
    client_addr: Option<SocketAddr>,
) -> KubeDenial<'a> {
    KubeDenial {
        user_id,
        session_id: None,
        reason,
        reference: None,
        cluster: &target.cluster,
        namespace: Some(&target.namespace),
        pod: Some(&target.pod),
        container: target.container.as_deref(),
        client_addr,
        phase: None,
    }
}

fn deny(control: &Control, denial: &KubeDenial<'_>) -> Response {
    let reference = audit::denied(&control.web.terminals.kube.denials, denial, control.tick());
    json_response(
        StatusCode::FORBIDDEN,
        &RefusalBody {
            error: "denied",
            reference: reference.as_deref(),
        },
    )
}

fn limited(control: &Control, denial: &KubeDenial<'_>, counts: Option<(usize, usize)>) -> Response {
    let reference = audit::denied(&control.web.terminals.kube.denials, denial, control.tick());
    json_response(
        StatusCode::TOO_MANY_REQUESTS,
        &LimitBody {
            error: "limit",
            open: counts.map(|(open, _)| open),
            max: counts.map(|(_, max)| max),
            reference: reference.as_deref(),
        },
    )
}

pub(crate) async fn ticket(
    State(control): State<Control>,
    session: WebSession,
    client: Option<Extension<ClientAddress>>,
    headers: HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Response {
    let Some(installed) = enabled(&control) else {
        return not_found();
    };
    let request: TicketRequest = match json_body(&headers, body) {
        Ok(request) => request,
        Err(failure) => return failure.into_response(),
    };
    let Some(target) = KubeTarget::parse(Named {
        cluster: request.cluster,
        namespace: request.namespace,
        pod: request.pod,
        container: request.container,
        kube_user: request.user,
    }) else {
        return error_response(StatusCode::BAD_REQUEST, "invalid_request");
    };
    let Some(now) = control.now() else {
        return server_error();
    };
    let user = session.user();
    let client_addr = client
        .as_ref()
        .map(|Extension(ClientAddress(ip))| SocketAddr::new(*ip, 0));
    let denial = |reason| denial(&user.id, reason, &target, client_addr);
    match reach(&control, user, &target).await {
        Ok(Reach::Allowed { .. }) => {}
        Ok(Reach::Refused(reason)) => return deny(&control, &denial(reason)),
        Err(StoreFailed) => return server_error(),
    }
    let max = installed.settings.max_per_user;
    let open = control.web.terminals.live.open_for(&user.id);
    if open >= max {
        return limited(&control, &denial("limit"), Some((open, max)));
    }
    let binding = Binding {
        web_session: session.0.session.id_hash.clone(),
        user_id: user.id.clone(),
        target: target.ticket_target(),
    };
    match installed.tickets.issue(binding, now.secs) {
        Ok(ticket) => json_response(
            StatusCode::OK,
            &TicketBody {
                ticket,
                expires_in: TERMINAL_TICKET_TTL_SECS,
            },
        ),
        Err(IssueProblem::Full) => limited(&control, &denial("tickets_full"), None),
        Err(IssueProblem::Entropy) => {
            tracing::error!(target: "jaunt::control", "the system entropy source failed");
            server_error()
        }
    }
}

struct KubeQuery {
    target: KubeTarget,
    cols: u16,
    rows: u16,
}

impl KubeQuery {
    fn parse(query: Option<&str>) -> Option<KubeQuery> {
        let mut cluster = None;
        let mut namespace = None;
        let mut pod = None;
        let mut container = None;
        let mut user = None;
        let mut cols = None;
        let mut rows = None;
        for (key, value) in form_urlencoded::parse(query?.as_bytes()) {
            let slot = match key.as_ref() {
                "cluster" => &mut cluster,
                "namespace" => &mut namespace,
                "pod" => &mut pod,
                "container" => &mut container,
                "user" => &mut user,
                "cols" => &mut cols,
                "rows" => &mut rows,
                _ => return None,
            };
            if slot.replace(value.into_owned()).is_some() {
                return None;
            }
        }
        let cols: u32 = cols?.parse().ok()?;
        let rows: u32 = rows?.parse().ok()?;
        let size = protocol::dimensions(cols, rows)?;
        let target = KubeTarget::parse(Named {
            cluster: cluster?,
            namespace: namespace?,
            pod: pod?,
            container,
            kube_user: user,
        })?;
        Some(KubeQuery {
            target,
            cols: u16::try_from(size.cols).ok()?,
            rows: u16::try_from(size.rows).ok()?,
        })
    }
}

pub(crate) async fn terminal(State(control): State<Control>, request: Request) -> Response {
    let Some(installed) = enabled(&control) else {
        return not_found();
    };
    let (mut parts, _body) = request.into_parts();
    if !protocol::origin_is(&parts.headers, control.public_origin()) {
        return error_response(StatusCode::FORBIDDEN, "forbidden");
    }
    let Some(offer) = protocol::offer(&parts.headers) else {
        return error_response(StatusCode::BAD_REQUEST, "invalid_request");
    };
    let session = match WebSession::from_request_parts(&mut parts, &control).await {
        Ok(session) => session,
        Err(rejection) => return rejection.into_response(),
    };
    let Some(query) = KubeQuery::parse(parts.uri.query()) else {
        return error_response(StatusCode::BAD_REQUEST, "invalid_request");
    };
    let Some(client_addr) = client_address(&parts) else {
        tracing::error!(target: "jaunt::control", "the peer address of a kube terminal request is unknown");
        return server_error();
    };
    let socket_writes = parts.extensions.get::<SocketWrites>().cloned();
    let user = session.user().clone();
    let denial = |reason| denial(&user.id, reason, &query.target, Some(client_addr));
    let Offer::Ticketed(secret) = offer else {
        return deny(&control, &denial("ticket_missing"));
    };
    let Some(now) = control.now() else {
        return server_error();
    };
    let binding = Binding {
        web_session: session.0.session.id_hash.clone(),
        user_id: user.id.clone(),
        target: query.target.ticket_target(),
    };
    if let Err(problem) = installed.tickets.check(&secret, &binding, now.secs) {
        return deny(&control, &denial(problem.reason()));
    }
    let node_id = match reach(&control, &user, &query.target).await {
        Ok(Reach::Allowed { node_id }) => node_id,
        Ok(Reach::Refused(reason)) => return deny(&control, &denial(reason)),
        Err(StoreFailed) => return server_error(),
    };
    let upgrade = match WebSocketUpgrade::from_request_parts(&mut parts, &control).await {
        Ok(upgrade) => upgrade,
        Err(rejection) => return rejection.into_response(),
    };
    if let Err(problem) = installed.tickets.take(&secret, &binding, now.secs) {
        return deny(&control, &denial(problem.reason()));
    }
    let admission = control.web.terminals.live.admit(
        &user.id,
        &binding.web_session,
        &node_id,
        &Limits {
            per_user: installed.settings.max_per_user,
            total: installed.settings.max_total,
        },
    );
    let plan = KubePlan {
        user,
        web_session: binding.web_session,
        web_expires_at: session.0.session.expires_at,
        target: query.target,
        node_id,
        cols: query.cols,
        rows: query.rows,
        client_addr,
        socket_writes,
        installed,
    };
    let running = control.clone();
    upgrade
        .protocols([TERMINAL_SUBPROTOCOL])
        .max_frame_size(TERMINAL_MAX_FRAME_BYTES)
        .max_message_size(TERMINAL_MAX_FRAME_BYTES)
        .write_buffer_size(WRITE_BUFFER_BYTES)
        .max_write_buffer_size(MAX_WRITE_BUFFER_BYTES)
        .on_upgrade(move |socket| run::run(running, socket, plan, admission))
}

#[cfg(test)]
mod tests {
    use super::KubeQuery;

    #[test]
    fn the_query_names_each_part_of_the_target_and_a_bounded_size_at_most_once() {
        let parsed = KubeQuery::parse(Some(
            "cluster=prod-eu&namespace=shop&pod=api-1&container=app&user=view&cols=80&rows=24",
        ))
        .unwrap();
        assert_eq!(
            (
                parsed.target.cluster.as_str(),
                parsed.target.namespace.as_str(),
                parsed.target.pod.as_str(),
                parsed.target.container.as_deref(),
                parsed.target.kube_user.as_deref(),
                parsed.cols,
                parsed.rows
            ),
            (
                "prod-eu",
                "shop",
                "api-1",
                Some("app"),
                Some("view"),
                80,
                24
            )
        );
        let bare = KubeQuery::parse(Some(
            "cluster=prod-eu&namespace=shop&pod=api-1&cols=500&rows=200",
        ))
        .unwrap();
        assert_eq!(
            (
                bare.target.container,
                bare.target.kube_user,
                bare.cols,
                bare.rows
            ),
            (None, None, 500, 200)
        );
        for refused in [
            None,
            Some(""),
            Some("cluster=prod-eu&namespace=shop&pod=api-1&cols=80"),
            Some("namespace=shop&pod=api-1&cols=80&rows=24"),
            Some("cluster=prod-eu&namespace=shop&pod=api-1&cols=80&rows=24&rows=25"),
            Some("cluster=prod-eu&cluster=prod-us&namespace=shop&pod=api-1&cols=80&rows=24"),
            Some(
                "cluster=prod-eu&namespace=shop&pod=api-1&container=a&container=b&cols=80&rows=24",
            ),
            Some("cluster=prod-eu&namespace=shop&pod=api-1&cols=80&rows=24&command=id"),
            Some("cluster=prod-eu&namespace=shop&pod=api-1&container=&cols=80&rows=24"),
            Some("cluster=prod-eu&namespace=Shop&pod=api-1&cols=80&rows=24"),
            Some("cluster=prod-eu&namespace=shop&pod=api%2F1&cols=80&rows=24"),
            Some("cluster=prod-eu&namespace=shop&pod=api-1&user=%0Aroot&cols=80&rows=24"),
            Some("cluster=prod-eu&namespace=shop&pod=api-1&cols=0&rows=24"),
            Some("cluster=prod-eu&namespace=shop&pod=api-1&cols=80&rows=201"),
            Some("cluster=prod-eu&namespace=shop&pod=api-1&cols=501&rows=24"),
        ] {
            assert!(KubeQuery::parse(refused).is_none(), "{refused:?}");
        }
    }
}
