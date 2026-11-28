use std::time::Duration;

use axum::body::Bytes;
use axum::extract::rejection::BytesRejection;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode, Uri};
use axum::response::Response;
use jaunt_proto::{
    JOIN_TOKEN_MAX_LIVE, JOIN_TOKEN_MAX_LIVE_PER_CREATOR, JoinTokenCreateRequest, JoinTokenCreated,
    JoinTokenDetail, JoinTokenList, JoinTokenNode, JoinTokenScope, JoinTokenState, JoinTokenView,
};
use jaunt_store::{
    JoinToken, JoinTokenCaps, JoinTokenCursor, JoinTokenFilter, JoinTokenQuery, NameScope,
    StoreError,
};

use crate::control::Control;
use crate::http::{empty_response, json_body, json_response, server_error};
use crate::join_enroll::APPROVER_PREFIX;
use crate::join_tokens::{CreatedJoinToken, JoinTokenError, JoinTokenRequest};
use crate::labels::Labels;
use crate::revocation::is_identifier;

use super::admin_common::{Refusal, conflict, invalid_value, known_id, not_found, once};
use super::route_limits::LimitedRoute;
use super::session::{NodesApprove, RequireAdmin};

pub(crate) const DEFAULT_TOKEN_PAGE: u32 = 100;
pub(crate) const MAX_TOKEN_PAGE: u32 = 500;
pub(crate) const MAX_TOKEN_NODES: u32 = 500;
const MAX_CREATOR_LEN: usize = 128;
const CAPS: JoinTokenCaps = JoinTokenCaps {
    max_live_per_creator: JOIN_TOKEN_MAX_LIVE_PER_CREATOR,
    max_live: JOIN_TOKEN_MAX_LIVE,
};

fn state_of(token: &JoinToken, now: i64) -> JoinTokenState {
    if token.revoked_at.is_some() {
        JoinTokenState::Revoked
    } else if token.uses_left <= 0 || token.expires_at <= now {
        JoinTokenState::Spent
    } else {
        JoinTokenState::Active
    }
}

fn view(token: JoinToken, now: i64) -> JoinTokenView {
    JoinTokenView {
        state: state_of(&token, now),
        scope: match token.scope {
            NameScope::Exact(name) => JoinTokenScope::Exact(name),
            NameScope::Prefix(prefix) => JoinTokenScope::Prefix(prefix),
        },
        id: token.id,
        labels: token.labels,
        max_uses: token.max_uses,
        uses_left: token.uses_left,
        expires_at: token.expires_at,
        allow_replace: token.allow_replace,
        services: token.services,
        created_by: token.created_by,
        created_at: token.created_at,
        revoked_at: token.revoked_at,
    }
}

fn request_of(body: JoinTokenCreateRequest) -> Result<JoinTokenRequest, &'static str> {
    let labels = Labels::new(body.labels).map_err(|_| "invalid_labels")?;
    Ok(JoinTokenRequest {
        scope: match body.scope {
            JoinTokenScope::Exact(name) => NameScope::Exact(name),
            JoinTokenScope::Prefix(prefix) => NameScope::Prefix(prefix),
        },
        labels,
        services: body.services,
        uses: body.uses,
        ttl: Duration::from_secs(body.ttl_secs),
        allow_replace: body.allow_replace,
    })
}

fn created_response(created: Result<CreatedJoinToken, JoinTokenError>, now: i64) -> Response {
    match created {
        Ok(CreatedJoinToken { secret, token }) => json_response(
            StatusCode::CREATED,
            &JoinTokenCreated {
                token: view(token, now),
                secret: secret.expose().to_owned(),
            },
        ),
        Err(JoinTokenError::InvalidName) => invalid_value("invalid_name"),
        Err(JoinTokenError::InvalidPrefix) => invalid_value("invalid_prefix"),
        Err(JoinTokenError::InvalidUses) => invalid_value("invalid_uses"),
        Err(JoinTokenError::InvalidTtl) => invalid_value("invalid_ttl"),
        Err(JoinTokenError::TooManyServices) => invalid_value("too_many_services"),
        Err(JoinTokenError::ServiceKindNotAllowed) => invalid_value("service_kind_not_allowed"),
        Err(JoinTokenError::InvalidServiceName) => invalid_value("invalid_service_name"),
        Err(JoinTokenError::InvalidServiceLabels(_)) => invalid_value("invalid_service_labels"),
        Err(JoinTokenError::DuplicateService) => invalid_value("duplicate_service"),
        Err(JoinTokenError::ServicesTooLong) => invalid_value("services_too_long"),
        Err(JoinTokenError::TooManyForCreator) => conflict("too_many_tokens"),
        Err(JoinTokenError::TooMany) => conflict("too_many_server_tokens"),
        Err(
            err @ (JoinTokenError::InvalidAuthor
            | JoinTokenError::UnknownToken
            | JoinTokenError::AlreadyRevoked
            | JoinTokenError::Clock
            | JoinTokenError::Entropy
            | JoinTokenError::Store(_)),
        ) => {
            tracing::error!(target: "jaunt::control", error = %err, "creating a join token failed");
            server_error()
        }
    }
}

pub(crate) async fn create(
    State(control): State<Control>,
    admin: RequireAdmin<NodesApprove>,
    headers: HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Response {
    let actor = admin.principal.actor();
    if let Err(limited) =
        control
            .web
            .route_limits
            .admit(&control, LimitedRoute::JoinTokenCreate, &actor)
    {
        return limited.into_response();
    }
    let body: JoinTokenCreateRequest = match json_body(&headers, body) {
        Ok(body) => body,
        Err(failure) => return failure.into_response(),
    };
    let request = match request_of(body) {
        Ok(request) => request,
        Err(code) => return invalid_value(code),
    };
    let Some(now) = control.now() else {
        tracing::error!(target: "jaunt::control", "the clock is before the unix epoch");
        return server_error();
    };
    let finished = tokio::spawn(async move {
        let created = control
            .join_tokens()
            .create_capped(request, &actor, CAPS)
            .await;
        created_response(created, now.secs)
    })
    .await;
    finished.unwrap_or_else(|_| {
        tracing::error!(target: "jaunt::control", "the join token creation task did not finish");
        server_error()
    })
}

struct ListQuery {
    filter: Option<JoinTokenFilter>,
    created_by: Option<String>,
    after: Option<JoinTokenCursor>,
    limit: u32,
}

fn list_query(query: Option<&str>) -> Result<ListQuery, Refusal> {
    let mut filter = None;
    let mut created_by = None;
    let mut after = None;
    let mut limit = None;
    for (key, value) in form_urlencoded::parse(query.unwrap_or_default().as_bytes()) {
        match key.as_ref() {
            "state" => once(
                &mut filter,
                match JoinTokenState::parse(&value) {
                    Some(JoinTokenState::Active) => JoinTokenFilter::Active,
                    Some(JoinTokenState::Spent) => JoinTokenFilter::Spent,
                    Some(JoinTokenState::Revoked) => JoinTokenFilter::Revoked,
                    None => return Err(Refusal::Invalid("invalid_state")),
                },
            )?,
            "created_by" => once(&mut created_by, creator(&value)?)?,
            "limit" => once(&mut limit, token_page_limit(&value)?)?,
            "cursor" => once(&mut after, parse_cursor(&value).ok_or(Refusal::Malformed)?)?,
            _ => return Err(Refusal::Malformed),
        }
    }
    Ok(ListQuery {
        filter,
        created_by,
        after,
        limit: limit.unwrap_or(DEFAULT_TOKEN_PAGE),
    })
}

fn creator(value: &str) -> Result<String, Refusal> {
    let visible = value.bytes().all(|byte| (0x21..=0x7e).contains(&byte));
    if value.is_empty() || value.len() > MAX_CREATOR_LEN || !visible {
        return Err(Refusal::Invalid("invalid_created_by"));
    }
    Ok(value.to_owned())
}

fn token_page_limit(value: &str) -> Result<u32, Refusal> {
    let limit = value.parse::<u32>().map_err(|_| Refusal::Malformed)?;
    if limit == 0 || limit > MAX_TOKEN_PAGE {
        return Err(Refusal::Invalid("invalid_limit"));
    }
    Ok(limit)
}

fn cursor_text(cursor: &JoinTokenCursor) -> String {
    format!("{}.{}", cursor.created_at, cursor.id)
}

fn parse_cursor(text: &str) -> Option<JoinTokenCursor> {
    let (created_at, id) = text.split_once('.')?;
    let created_at = created_at.parse::<i64>().ok()?;
    is_identifier(id).then(|| JoinTokenCursor {
        created_at,
        id: id.to_owned(),
    })
}

pub(crate) async fn list(
    State(control): State<Control>,
    admin: RequireAdmin<NodesApprove>,
    uri: Uri,
) -> Response {
    if let Err(limited) = control.web.route_limits.admit(
        &control,
        LimitedRoute::JoinTokenList,
        &admin.principal.actor(),
    ) {
        return limited.into_response();
    }
    let query = match list_query(uri.query()) {
        Ok(query) => query,
        Err(refusal) => return refusal.into_response(),
    };
    let Some(now) = control.now() else {
        tracing::error!(target: "jaunt::control", "the clock is before the unix epoch");
        return server_error();
    };
    let page = control
        .store
        .join_tokens()
        .page(&JoinTokenQuery {
            filter: query.filter,
            created_by: query.created_by,
            now: now.secs,
            after: query.after,
            limit: query.limit,
        })
        .await;
    match page {
        Ok(page) => json_response(
            StatusCode::OK,
            &JoinTokenList {
                next: page.next.as_ref().map(cursor_text),
                join_tokens: page
                    .tokens
                    .into_iter()
                    .map(|token| view(token, now.secs))
                    .collect(),
            },
        ),
        Err(err) => {
            tracing::error!(target: "jaunt::control", error = %err, "listing join tokens failed");
            server_error()
        }
    }
}

pub(crate) async fn detail(
    State(control): State<Control>,
    admin: RequireAdmin<NodesApprove>,
    Path(id): Path<String>,
) -> Response {
    if let Err(limited) = control.web.route_limits.admit(
        &control,
        LimitedRoute::JoinTokenDetail,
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
        let Some(token) = control.store.join_tokens().get(id).await? else {
            return Ok(None);
        };
        let mut nodes = control
            .store
            .nodes()
            .approved_by(
                &format!("{APPROVER_PREFIX}{}", token.id),
                MAX_TOKEN_NODES + 1,
            )
            .await?;
        let truncated = nodes.len() > MAX_TOKEN_NODES as usize;
        nodes.truncate(MAX_TOKEN_NODES as usize);
        Ok::<_, StoreError>(Some(JoinTokenDetail {
            token: view(token, now.secs),
            nodes: nodes
                .into_iter()
                .map(|node| JoinTokenNode {
                    state: node.state.as_str().to_owned(),
                    id: node.id,
                    name: node.name,
                    created_at: node.created_at,
                })
                .collect(),
            nodes_truncated: truncated,
        }))
    }
    .await;
    match answered {
        Ok(Some(body)) => json_response(StatusCode::OK, &body),
        Ok(None) => not_found(),
        Err(err) => {
            tracing::error!(target: "jaunt::control", error = %err, "reading a join token failed");
            server_error()
        }
    }
}

pub(crate) async fn revoke(
    State(control): State<Control>,
    admin: RequireAdmin<NodesApprove>,
    Path(id): Path<String>,
) -> Response {
    let actor = admin.principal.actor();
    if let Err(limited) =
        control
            .web
            .route_limits
            .admit(&control, LimitedRoute::JoinTokenRevoke, &actor)
    {
        return limited.into_response();
    }
    let Some(id) = known_id(&id).map(str::to_owned) else {
        return not_found();
    };
    let finished = tokio::spawn(async move {
        match control.join_tokens().revoke(&id, &actor).await {
            Ok(_) | Err(JoinTokenError::AlreadyRevoked) => empty_response(StatusCode::NO_CONTENT),
            Err(JoinTokenError::UnknownToken) => not_found(),
            Err(err) => {
                tracing::error!(target: "jaunt::control", error = %err, "revoking a join token failed");
                server_error()
            }
        }
    })
    .await;
    finished.unwrap_or_else(|_| {
        tracing::error!(target: "jaunt::control", "the join token revocation task did not finish");
        server_error()
    })
}

#[cfg(test)]
mod tests {
    use jaunt_store::{JoinToken, JoinTokenCursor, JoinTokenFilter, NameScope};

    use super::{Refusal, cursor_text, list_query, parse_cursor, state_of};

    fn token(uses_left: i64, expires_at: i64, revoked_at: Option<i64>) -> JoinToken {
        JoinToken {
            id: "id".to_owned(),
            scope: NameScope::Exact("web-01".to_owned()),
            labels: Default::default(),
            services: Vec::new(),
            max_uses: 2,
            uses_left,
            expires_at,
            allow_replace: false,
            created_by: "web:u".to_owned(),
            created_at: 0,
            revoked_at,
        }
    }

    #[test]
    fn a_token_is_active_until_it_is_used_up_expires_or_is_revoked() {
        use jaunt_proto::JoinTokenState::{Active, Revoked, Spent};
        for (token, expected) in [
            (token(1, 101, None), Active),
            (token(0, 101, None), Spent),
            (token(1, 100, None), Spent),
            (token(1, 101, Some(50)), Revoked),
            (token(0, 10, Some(50)), Revoked),
        ] {
            assert_eq!(state_of(&token, 100), expected);
        }
    }

    #[test]
    fn join_token_list_queries_are_parsed_strictly() {
        let cursor = JoinTokenCursor {
            created_at: 9,
            id: "67e55044-10b1-426f-9247-bb680e5fe0c8".to_owned(),
        };
        assert_eq!(parse_cursor(&cursor_text(&cursor)), Some(cursor.clone()));
        let parsed = list_query(Some(&format!(
            "state=spent&limit=500&created_by=token%3AmakerAAAAAA&cursor={}",
            cursor_text(&cursor)
        )))
        .unwrap();
        assert_eq!(parsed.filter, Some(JoinTokenFilter::Spent));
        assert_eq!(parsed.created_by.as_deref(), Some("token:makerAAAAAA"));
        assert_eq!((parsed.limit, parsed.after), (500, Some(cursor)));
        assert_eq!(list_query(None).unwrap().limit, 100);
        for (query, refusal) in [
            ("state=expired", Refusal::Invalid("invalid_state")),
            ("limit=0", Refusal::Invalid("invalid_limit")),
            ("limit=501", Refusal::Invalid("invalid_limit")),
            ("state=active&state=active", Refusal::Malformed),
            ("created_by=", Refusal::Invalid("invalid_created_by")),
            ("created_by=a%20b", Refusal::Invalid("invalid_created_by")),
            ("cursor=x", Refusal::Malformed),
            ("other=1", Refusal::Malformed),
        ] {
            assert_eq!(list_query(Some(query)).err(), Some(refusal), "{query}");
        }
    }
}
