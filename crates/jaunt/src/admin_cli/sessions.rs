use clap::{Args, Subcommand, ValueEnum};
use reqwest::Method;
use serde_json::{Value, json};

use super::{
    Common, IdArgs, Outcome, Stop, confirm, emit, emit_listing, emit_raw, explained, path_of,
};
use super::{require_consent_possible, word};
use crate::admin::{AdminContext, AdminError};
use crate::admin_api::{call, get, list, parse_json};
use crate::admin_input::{
    DEFAULT_LIST_LIMIT, Query, parse_id, parse_limit, parse_session_filter, parse_terminate_reason,
};
use crate::admin_render::{render_session_detail, render_sessions};
use crate::consent::ConsentPrompt;
use crate::display::printable;

pub const SESSIONS_PATH: &str = "/v1/admin/sessions";
const SESSION_PAGE_MAX: usize = 200;
const UNDELIVERED: &str = "the session is ended but the order did not reach its node: run the command again to send the order again";

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum SessionKindArg {
    Ssh,
    Kube,
    Db,
    Tcp,
}

impl SessionKindArg {
    pub(super) const fn as_str(self) -> &'static str {
        match self {
            SessionKindArg::Ssh => "ssh",
            SessionKindArg::Kube => "kube",
            SessionKindArg::Db => "db",
            SessionKindArg::Tcp => "tcp",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum SessionStateArg {
    Routed,
    Active,
    Ended,
}

impl SessionStateArg {
    const fn as_str(self) -> &'static str {
        match self {
            SessionStateArg::Routed => "routed",
            SessionStateArg::Active => "active",
            SessionStateArg::Ended => "ended",
        }
    }
}

#[derive(Debug, Args)]
pub struct SessionsLsArgs {
    #[command(flatten)]
    pub common: Common,
    #[arg(long, value_enum)]
    pub kind: Option<SessionKindArg>,
    #[arg(long, value_name = "ID", value_parser = parse_id, allow_hyphen_values = true, help = "Keep the sessions of this service")]
    pub service: Option<String>,
    #[arg(long, value_name = "EMAIL_OR_ID", value_parser = parse_session_filter, help = "Keep the sessions of this user, by e-mail address or user id")]
    pub user: Option<String>,
    #[arg(long, value_name = "NAME_OR_ID", value_parser = parse_session_filter, help = "Keep the sessions on this node, by name or id")]
    pub node: Option<String>,
    #[arg(
        long,
        value_enum,
        help = "routed: authorized and waiting for the node, active: open, ended: closed"
    )]
    pub state: Option<SessionStateArg>,
    #[arg(long, value_name = "N", default_value_t = DEFAULT_LIST_LIMIT, value_parser = parse_limit, help = "Show at most this many rows, following the server's pages")]
    pub limit: usize,
    #[arg(long, help = "Print the answer of the server unchanged")]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct SessionTerminateArgs {
    #[command(flatten)]
    pub common: Common,
    #[arg(value_name = "ID", value_parser = parse_id, allow_hyphen_values = true)]
    pub id: String,
    #[arg(long, value_name = "TEXT", value_parser = parse_terminate_reason, help = "Why, 1 to 200 printable characters; it is audited")]
    pub reason: Option<String>,
    #[arg(
        long,
        help = "Do not ask; needed when standard input is not a terminal"
    )]
    pub yes: bool,
}

#[derive(Debug, Subcommand)]
pub enum SessionsCommand {
    #[command(about = "List sessions, newest first")]
    Ls(SessionsLsArgs),
    #[command(about = "Show a session")]
    Show(IdArgs),
    #[command(
        about = "End one session; the user can connect again",
        long_about = "End one session after confirmation. The question names the user and the node only when your roles may also read sessions; with --yes nothing is read first. The user is not revoked and can connect again; to cut a person off, use `jaunt admin revoke`. The server answers that the session is ended and the order reached its node, or that the session is ended but the order did not reach the node (the command exits with status 1 and a second run sends the order again), or that it had ended for another reason."
    )]
    Terminate(SessionTerminateArgs),
}

pub(super) fn run_ls(context: &AdminContext<'_>, args: &SessionsLsArgs) -> Outcome {
    let query = Query::new()
        .with_some("state", args.state.map(SessionStateArg::as_str))
        .with_some("user", args.user.clone())
        .with_some("node", args.node.clone())
        .with_some("kind", args.kind.map(SessionKindArg::as_str))
        .with_some("service_id", args.service.clone());
    let listing = list(
        context,
        SESSIONS_PATH,
        &query,
        "sessions",
        SESSION_PAGE_MAX,
        args.limit,
    )?;
    if args.json {
        return emit_listing(&listing);
    }
    emit(&render_sessions(listing.rows("sessions"), listing.more))
}

pub(super) fn run_show(context: &AdminContext<'_>, args: &IdArgs) -> Outcome {
    let body = get(context, &path_of(SESSIONS_PATH, &args.id, ""))?;
    if args.json {
        return emit_raw(&body);
    }
    emit(&render_session_detail(&parse_json(&body)?))
}

const TERMINATE_MEANINGS: &[(u16, &str, &str)] = &[
    (
        409,
        "already_ended",
        "the session had ended for another reason",
    ),
    (
        409,
        "child_session",
        "this is a child session, for example a kubectl exec: end its parent session",
    ),
    (404, "not_found", "no such session"),
    (
        422,
        "invalid_reason",
        "the server refuses a reason that looks like a secret or has characters that cannot be shown",
    ),
    (
        503,
        "unavailable",
        "the server runs no session killer; nothing was changed",
    ),
];

fn question_about(id: &str, session: Option<&Value>) -> String {
    match session {
        Some(session) => format!(
            "End the {} session {} of {} on {}? The user can connect again. [y/N]",
            word(session, "kind"),
            printable(id),
            word(session, "user_email"),
            word(session, "node_name")
        ),
        None => format!(
            "End the session {}? Its details could not be shown, because your roles may not read sessions. The user can connect again. [y/N]",
            printable(id)
        ),
    }
}

fn read_for_question(context: &AdminContext<'_>, id: &str) -> Result<Option<Value>, Stop> {
    match get(context, &path_of(SESSIONS_PATH, id, "")) {
        Ok(body) => Ok(Some(parse_json(&body)?)),
        Err(AdminError::Server { status: 403, .. }) => Ok(None),
        Err(err) => Err(Stop::from(err)),
    }
}

pub(super) fn run_terminate(
    context: &AdminContext<'_>,
    args: &SessionTerminateArgs,
    prompt: &dyn ConsentPrompt,
) -> Outcome {
    require_consent_possible(prompt, args.yes)?;
    if !args.yes {
        let session = read_for_question(context, &args.id)?;
        confirm(prompt, false, &question_about(&args.id, session.as_ref()))?;
    }
    let body = match &args.reason {
        Some(reason) => serde_json::to_vec(&json!({"reason": reason}))
            .map_err(|_| Stop::Failed("cannot encode the request".to_owned()))?,
        None => Vec::new(),
    };
    let reply = call(
        context,
        Method::POST,
        &path_of(SESSIONS_PATH, &args.id, "/terminate"),
        body,
    )
    .map_err(|err| explained(err, TERMINATE_MEANINGS))?;
    if !reply.is_empty() {
        let answer: Value = parse_json(&reply)?;
        if answer.get("delivered").and_then(Value::as_bool) == Some(false) {
            return Err(Stop::Failed(UNDELIVERED.to_owned()));
        }
        return Err(Stop::bad_answer());
    }
    emit(&format!(
        "Ended session {}; the order reached its node.",
        printable(&args.id)
    ))
}
