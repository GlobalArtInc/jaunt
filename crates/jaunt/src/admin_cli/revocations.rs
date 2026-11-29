use clap::{ArgGroup, Args, Subcommand};
use reqwest::Method;
use serde_json::json;

use super::require_consent_possible;
use super::{Common, Outcome, Stop, confirm, emit, emit_listing, emit_raw, path_of};
use crate::admin::AdminContext;
use crate::admin_api::{Paging, call, list_paged, parse_json};
use crate::admin_input::{
    DEFAULT_LIST_LIMIT, Query, parse_id, parse_limit, parse_revoke_reason, parse_serial,
};
use crate::admin_render::{render_revocations, render_revoked};
use crate::consent::ConsentPrompt;
use crate::display::printable;

pub const REVOCATIONS_PATH: &str = "/v1/admin/revocations";
const REVOCATION_PAGE_MAX: usize = 200;

#[derive(Debug, Args)]
pub struct RevocationsLsArgs {
    #[command(flatten)]
    pub common: Common,
    #[arg(long, value_name = "N", default_value_t = DEFAULT_LIST_LIMIT, value_parser = parse_limit, help = "Show at most this many rows, following the server's pages")]
    pub limit: usize,
    #[arg(long, help = "Print the answer of the server unchanged")]
    pub json: bool,
}

#[derive(Debug, Subcommand)]
pub enum RevocationsCommand {
    #[command(about = "List the revocations, newest first")]
    Ls(RevocationsLsArgs),
}

#[derive(Debug, Args)]
#[command(group = ArgGroup::new("subject").required(true).multiple(false).args(["user", "serial", "node"]))]
pub struct RevokeArgs {
    #[command(flatten)]
    pub common: Common,
    #[arg(long, value_name = "USER_ID", value_parser = parse_id, allow_hyphen_values = true, help = "Revoke a user: every certificate of the user, now and until the revocation is removed. The id is in `sessions ls --json` and in the audit events")]
    pub user: Option<String>,
    #[arg(long, value_name = "SERIAL", value_parser = parse_serial, help = "Revoke one certificate by its serial")]
    pub serial: Option<String>,
    #[arg(long, value_name = "NODE_ID", value_parser = parse_id, allow_hyphen_values = true, help = "Revoke a node: its tunnel closes, its sessions end and it leaves routing")]
    pub node: Option<String>,
    #[arg(long, value_name = "TEXT", value_parser = parse_revoke_reason, help = "Why, 1 to 256 characters without control characters. It is stored as written and anyone with sessions.read can read it: put no secrets in it")]
    pub reason: String,
    #[arg(
        long,
        help = "Do not ask; needed when standard input is not a terminal"
    )]
    pub yes: bool,
    #[arg(long, help = "Print the answer of the server unchanged")]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct UnrevokeArgs {
    #[command(flatten)]
    pub common: Common,
    #[arg(value_name = "ID", value_parser = parse_id, allow_hyphen_values = true)]
    pub id: String,
    #[arg(
        long,
        help = "Do not ask; needed when standard input is not a terminal"
    )]
    pub yes: bool,
}

pub(super) fn run_ls(context: &AdminContext<'_>, args: &RevocationsLsArgs) -> Outcome {
    let paging = Paging {
        rows_key: "revocations",
        next_key: "next",
        cursor_param: "after",
    };
    let listing = list_paged(
        context,
        REVOCATIONS_PATH,
        &Query::new(),
        paging,
        REVOCATION_PAGE_MAX,
        args.limit,
    )?;
    if args.json {
        return emit_listing(&listing);
    }
    emit(&render_revocations(
        listing.rows("revocations"),
        listing.more,
    ))
}

pub(super) fn run_revoke(
    context: &AdminContext<'_>,
    args: &RevokeArgs,
    prompt: &dyn ConsentPrompt,
) -> Outcome {
    require_consent_possible(prompt, args.yes)?;
    let (kind, subject) = match (&args.user, &args.serial, &args.node) {
        (Some(user), None, None) => ("user", user),
        (None, Some(serial), None) => ("serial", serial),
        (None, None, Some(node)) => ("node", node),
        _ => {
            return Err(Stop::Usage(
                "give exactly one of --user, --serial and --node".to_owned(),
            ));
        }
    };
    confirm(
        prompt,
        args.yes,
        &format!(
            "Revoke {kind} {}? Its live connections are cut at once and it is refused until the revocation is removed. [y/N]",
            printable(subject)
        ),
    )?;
    let body = serde_json::to_vec(&json!({
        "kind": kind,
        "subject": subject,
        "reason": args.reason,
    }))
    .map_err(|_| Stop::Failed("cannot encode the request".to_owned()))?;
    let reply = call(context, Method::POST, REVOCATIONS_PATH, body)?;
    if args.json {
        return emit_raw(&reply);
    }
    emit(&render_revoked(&parse_json(&reply)?))
}

pub(super) fn run_unrevoke(
    context: &AdminContext<'_>,
    args: &UnrevokeArgs,
    prompt: &dyn ConsentPrompt,
) -> Outcome {
    require_consent_possible(prompt, args.yes)?;
    confirm(
        prompt,
        args.yes,
        &format!(
            "Remove revocation {}? What it revoked can connect again. [y/N]",
            printable(&args.id)
        ),
    )?;
    call(
        context,
        Method::DELETE,
        &path_of(REVOCATIONS_PATH, &args.id, ""),
        Vec::new(),
    )?;
    emit(&format!("Removed revocation {}.", printable(&args.id)))
}
