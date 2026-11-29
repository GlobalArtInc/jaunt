use clap::{Args, Subcommand};
use jaunt_proto::{SERVICE_REJECTIONS_PATH, ServiceRejectionForgotten};
use reqwest::Method;

use super::{Common, Outcome, Stop, confirm, emit, emit_listing, emit_raw, explained, path_of};
use super::{pick_text_id, require_consent_possible};
use crate::admin::AdminContext;
use crate::admin_api::{call, list};
use crate::admin_input::{DEFAULT_LIST_LIMIT, Query, parse_id, parse_limit};
use crate::admin_render::{forgotten_text, render_rejections};
use crate::consent::ConsentPrompt;
use crate::display::printable;

const REJECTION_PAGE_MAX: usize = 200;
const FORGET_MEANINGS: &[(u16, &str, &str)] = &[
    (
        404,
        "not_found",
        "no such rejection, or it was forgotten already",
    ),
    (
        409,
        "too_many_services",
        "the node already has 64 waiting revisions; the rejection is kept",
    ),
    (
        409,
        "node_not_active",
        "the node is no longer active; the rejection was deleted and nothing was asked",
    ),
];

#[derive(Debug, Args)]
pub struct RejectionsLsArgs {
    #[command(flatten)]
    pub common: Common,
    #[arg(long, value_name = "NODE_ID", value_parser = parse_id, allow_hyphen_values = true, help = "The node whose remembered rejections to list; the server answers for one node at a time")]
    pub node: String,
    #[arg(long, value_name = "N", default_value_t = DEFAULT_LIST_LIMIT, value_parser = parse_limit, help = "Show at most this many rows, following the server's pages")]
    pub limit: usize,
    #[arg(long, help = "Print the answer of the server unchanged")]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct RejectionForgetArgs {
    #[command(flatten)]
    pub common: Common,
    #[arg(value_name = "ID", value_parser = parse_id, allow_hyphen_values = true)]
    pub id: String,
    #[arg(
        long,
        help = "Do not ask; needed when standard input is not a terminal"
    )]
    pub yes: bool,
    #[arg(long, help = "Print the answer of the server unchanged")]
    pub json: bool,
}

#[derive(Debug, Subcommand)]
pub enum RejectionsCommand {
    #[command(about = "List the rejections the server remembers for one node")]
    Ls(RejectionsLsArgs),
    #[command(
        about = "Forget a remembered rejection so the service is asked about again",
        long_about = "Forget a remembered rejection. When the agent still announces that configuration, a pending revision is created at once and waits for approval (see `jaunt admin services show`); otherwise nothing is asked until the agent announces the service again."
    )]
    Forget(RejectionForgetArgs),
}

pub(super) fn run_ls(context: &AdminContext<'_>, args: &RejectionsLsArgs) -> Outcome {
    let query = Query::new().with("node_id", args.node.clone());
    let listing = list(
        context,
        SERVICE_REJECTIONS_PATH,
        &query,
        "rejections",
        REJECTION_PAGE_MAX,
        args.limit,
    )?;
    if args.json {
        return emit_listing(&listing);
    }
    emit(&render_rejections(listing.rows("rejections"), listing.more))
}

pub(super) fn run_forget(
    context: &AdminContext<'_>,
    args: &RejectionForgetArgs,
    prompt: &dyn ConsentPrompt,
) -> Outcome {
    require_consent_possible(prompt, args.yes)?;
    confirm(
        prompt,
        args.yes,
        &format!(
            "Forget the rejection {}? The service it names may come back as a pending revision. [y/N]",
            printable(&args.id)
        ),
    )?;
    let reply = call(
        context,
        Method::DELETE,
        &path_of(SERVICE_REJECTIONS_PATH, &args.id, ""),
        Vec::new(),
    )
    .map_err(|err| explained(err, FORGET_MEANINGS))?;
    if args.json {
        return emit_raw(&reply);
    }
    let answer: ServiceRejectionForgotten =
        serde_json::from_slice(&reply).map_err(|_| Stop::bad_answer())?;
    let requested = answer.requested.as_deref().map(pick_text_id).transpose()?;
    emit(&forgotten_text(&printable(&args.id), requested))
}
