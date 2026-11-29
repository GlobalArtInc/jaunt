use std::time::Duration;

use http::header::{CONTENT_TYPE, HeaderValue, RETRY_AFTER};
use http::{Response, StatusCode};
use jaunt_proto::ChildSessionRefusal;

use super::KubeLimits;
use super::body::ProxyBody;
use super::policy::{Decision, Refused};

const MISDIRECTED: &str = "this connection serves another Kubernetes cluster than the host the request names; connect to that cluster's own address";
const BAD_PATH: &str = "the request path is not in canonical form: empty or dot segments, encoded slashes, backslashes, NUL, control characters and invalid escapes are refused";
const BAD_FRAMING: &str = "transfer codings other than chunked are not supported";
const METHOD: &str = "this request method is not supported through Jaunt";
const UPGRADE_UNSUPPORTED: &str = "only exec, attach and port-forward of a pod can be upgraded through Jaunt, over HTTP/1.1 with WebSocket or SPDY/3.1";
const UPGRADE_MALFORMED: &str = "the upgrade request is malformed: it needs Connection: Upgrade, exactly one Upgrade token, no request body, and GET for WebSocket";
const SUBPROTOCOL: &str = "the WebSocket upgrade offers no subprotocol Jaunt can relay: exec and attach need v5.channel.k8s.io or v4.channel.k8s.io, port-forward needs SPDY/3.1+portforward.k8s.io";
const SPDY_RECORDED: &str = "exec and attach over SPDY are refused while recording is required: this kubectl is older than 1.30 or fell back to SPDY after the API server refused the WebSocket exec; check your rights for pods/exec";
const RECORDER: &str =
    "the session recorder cannot start, so exec and attach are refused; try again later";
const TARGET: &str = "the namespace, pod or container of this exec is not a valid Kubernetes name";
const UPGRADE_FAILED: &str =
    "the Kubernetes API server answered the upgrade in a way Jaunt cannot relay";
const CHILD_FAILED: &str = "Jaunt could not open an exec session for this connection; try again";
const CHILD_ENDED: &str = "this session has ended or is unknown to Jaunt; reconnect";
const CHILD_INVALID: &str = "Jaunt refused the exec target as invalid";
const CHILD_BUSY: &str =
    "too many exec sessions are open for this session; close some and try again";
const CHILD_RATE: &str = "exec sessions are opened too often; try again shortly";
const DECISION: &str = "the access decision for this session cannot be applied; ask an administrator to check the Kubernetes roles";
const IMPERSONATE_HEADER: &str = "Impersonate-Uid, Impersonate-Extra-* and other impersonation headers cannot be set through Jaunt; only --as and --as-group are honoured";
const LOOKALIKE: &str = "header names with underscores that stand for identity headers are refused";
const SEVERAL_USERS: &str = "only one user can be chosen with --as";
const UNREACHABLE: &str = "the Kubernetes API server cannot be reached through the Jaunt agent";
const TIMEOUT: &str = "the Kubernetes API server did not answer in time";
const ENDING: &str = "the session is ending";
const BUSY: &str =
    "every connection from the Jaunt agent to the Kubernetes API server is busy; try again";
const CLIENT_STALLED: &str = "the client stopped sending the request body for too long";

fn status(code: StatusCode, reason: &str, message: &str) -> Response<ProxyBody> {
    let body = serde_json::json!({
        "kind": "Status",
        "apiVersion": "v1",
        "metadata": {},
        "status": "Failure",
        "message": message,
        "reason": reason,
        "code": code.as_u16(),
    })
    .to_string();
    let mut response = Response::new(ProxyBody::fixed(body));
    *response.status_mut() = code;
    response
        .headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    response
}

pub(crate) fn misdirected() -> Response<ProxyBody> {
    status(StatusCode::MISDIRECTED_REQUEST, "BadRequest", MISDIRECTED)
}

pub(crate) fn bad_path() -> Response<ProxyBody> {
    status(StatusCode::BAD_REQUEST, "BadRequest", BAD_PATH)
}

pub(crate) fn bad_framing() -> Response<ProxyBody> {
    status(StatusCode::BAD_REQUEST, "BadRequest", BAD_FRAMING)
}

pub(crate) fn method_not_allowed() -> Response<ProxyBody> {
    status(StatusCode::METHOD_NOT_ALLOWED, "MethodNotAllowed", METHOD)
}

pub(crate) fn upgrade_unsupported() -> Response<ProxyBody> {
    status(StatusCode::FORBIDDEN, "Forbidden", UPGRADE_UNSUPPORTED)
}

pub(crate) fn upgrade_malformed() -> Response<ProxyBody> {
    status(StatusCode::BAD_REQUEST, "BadRequest", UPGRADE_MALFORMED)
}

pub(crate) fn subprotocol_refused() -> Response<ProxyBody> {
    status(StatusCode::FORBIDDEN, "Forbidden", SUBPROTOCOL)
}

pub(crate) fn spdy_needs_recording() -> Response<ProxyBody> {
    status(StatusCode::FORBIDDEN, "Forbidden", SPDY_RECORDED)
}

pub(crate) fn recorder_unavailable() -> Response<ProxyBody> {
    retry_soon(status(
        StatusCode::SERVICE_UNAVAILABLE,
        "ServiceUnavailable",
        RECORDER,
    ))
}

pub(crate) fn invalid_target() -> Response<ProxyBody> {
    status(StatusCode::BAD_REQUEST, "BadRequest", TARGET)
}

pub(crate) fn upgrade_failed() -> Response<ProxyBody> {
    status(
        StatusCode::BAD_GATEWAY,
        "ServiceUnavailable",
        UPGRADE_FAILED,
    )
}

pub(crate) fn too_many_upgrades(limits: KubeLimits) -> Response<ProxyBody> {
    let message = format!(
        "too many exec, attach and port-forward streams are open at once through Jaunt: at most {} per connection and {} per user and cluster",
        limits.upgrades_per_connection, limits.upgrades_per_user
    );
    retry_soon(status(
        StatusCode::TOO_MANY_REQUESTS,
        "TooManyRequests",
        &message,
    ))
}

pub(crate) fn child_failed() -> Response<ProxyBody> {
    status(StatusCode::BAD_GATEWAY, "ServiceUnavailable", CHILD_FAILED)
}

pub(crate) fn child_refused(
    refusal: ChildSessionRefusal,
    retry_after: Option<Duration>,
) -> Response<ProxyBody> {
    match refusal {
        ChildSessionRefusal::UnknownParent
        | ChildSessionRefusal::ParentEnded
        | ChildSessionRefusal::NotKube => status(StatusCode::FORBIDDEN, "Forbidden", CHILD_ENDED),
        ChildSessionRefusal::Invalid => {
            status(StatusCode::BAD_REQUEST, "BadRequest", CHILD_INVALID)
        }
        ChildSessionRefusal::TooManyChildren => retry_soon(status(
            StatusCode::TOO_MANY_REQUESTS,
            "TooManyRequests",
            CHILD_BUSY,
        )),
        ChildSessionRefusal::RateLimited => {
            let mut response = status(StatusCode::TOO_MANY_REQUESTS, "TooManyRequests", CHILD_RATE);
            let seconds = retry_after.map_or(1, |after| after.as_secs().clamp(1, 3600));
            if let Ok(value) = HeaderValue::from_str(&seconds.to_string()) {
                response.headers_mut().insert(RETRY_AFTER, value);
            }
            response
        }
    }
}

pub(crate) fn decision_unusable() -> Response<ProxyBody> {
    status(StatusCode::FORBIDDEN, "Forbidden", DECISION)
}

pub(crate) fn refused(refused: Refused, decision: &Decision) -> Response<ProxyBody> {
    let users = || {
        decision
            .users()
            .iter()
            .map(|user| user.as_str())
            .collect::<Vec<_>>()
            .join(", ")
    };
    let message = match refused {
        Refused::Header => IMPERSONATE_HEADER.to_owned(),
        Refused::LookalikeHeader => LOOKALIKE.to_owned(),
        Refused::SeveralUsers => SEVERAL_USERS.to_owned(),
        Refused::ChooseUser => format!(
            "this session may act as several Kubernetes users; choose one with --as: {}",
            users()
        ),
        Refused::UserNotAllowed => format!(
            "the user chosen with --as is not allowed for this session; allowed users: {}",
            users()
        ),
        Refused::GroupNotAllowed => {
            let groups = decision
                .groups()
                .iter()
                .map(|group| group.as_str())
                .collect::<Vec<_>>();
            if groups.is_empty() {
                "this session may not choose groups with --as-group".to_owned()
            } else {
                format!(
                    "a group chosen with --as-group is not allowed for this session; allowed groups: {}",
                    groups.join(", ")
                )
            }
        }
    };
    status(StatusCode::FORBIDDEN, "Forbidden", &message)
}

fn retry_soon(mut response: Response<ProxyBody>) -> Response<ProxyBody> {
    response
        .headers_mut()
        .insert(RETRY_AFTER, HeaderValue::from_static("1"));
    response
}

pub(crate) fn too_many(limits: KubeLimits) -> Response<ProxyBody> {
    let message = format!(
        "too many requests are open at once through Jaunt: at most {} per user and {} per connection; finish or close some watches, log streams or downloads",
        limits.slots_per_user, limits.slots_per_connection
    );
    retry_soon(status(
        StatusCode::TOO_MANY_REQUESTS,
        "TooManyRequests",
        &message,
    ))
}

pub(crate) fn busy() -> Response<ProxyBody> {
    retry_soon(status(
        StatusCode::SERVICE_UNAVAILABLE,
        "ServiceUnavailable",
        BUSY,
    ))
}

pub(crate) fn client_stalled() -> Response<ProxyBody> {
    status(StatusCode::REQUEST_TIMEOUT, "Timeout", CLIENT_STALLED)
}

pub(crate) fn unreachable() -> Response<ProxyBody> {
    status(StatusCode::BAD_GATEWAY, "ServiceUnavailable", UNREACHABLE)
}

pub(crate) fn timeout() -> Response<ProxyBody> {
    status(StatusCode::GATEWAY_TIMEOUT, "Timeout", TIMEOUT)
}

pub(crate) fn ending() -> Response<ProxyBody> {
    status(
        StatusCode::SERVICE_UNAVAILABLE,
        "ServiceUnavailable",
        ENDING,
    )
}
