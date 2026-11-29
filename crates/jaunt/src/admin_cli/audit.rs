use clap::{Args, Subcommand};
use serde_json::Value;

use super::{Common, Outcome, Stop, emit, emit_err, emit_listing, emit_raw};
use crate::admin::AdminContext;
use crate::admin_api::{Cut, Listing, MAX_PAGES, Paging, list_paged};
use crate::admin_input::{
    AuditTime, DEFAULT_LIST_LIMIT, MAX_EXPORT_EVENTS, Query, parse_audit_text, parse_audit_time,
    parse_audit_type, parse_id, parse_limit,
};
use crate::admin_render::render_audit;

pub const AUDIT_PATH: &str = "/v1/admin/audit";
const AUDIT_PAGE_MAX: usize = 200;

#[derive(Debug, Args)]
pub struct AuditFilterArgs {
    #[arg(long = "type", value_name = "TYPE", value_parser = parse_audit_type, help = "An event type or a prefix such as session.")]
    pub event_type: Option<String>,
    #[arg(long, value_name = "ACTOR", value_parser = parse_audit_text, help = "The user id, node:<id>, system or anonymous")]
    pub actor: Option<String>,
    #[arg(long, value_name = "ID", value_parser = parse_id, allow_hyphen_values = true, help = "Keep the events of this node")]
    pub node: Option<String>,
    #[arg(long, value_name = "ID", value_parser = parse_id, allow_hyphen_values = true, help = "Keep the events of this session")]
    pub session: Option<String>,
    #[arg(long, value_name = "TIME", value_parser = parse_audit_time, help = "Events from this time on, RFC 3339 such as 2026-11-29T10:00:00Z; a time with an offset is converted to UTC")]
    pub since: Option<AuditTime>,
    #[arg(long, value_name = "TIME", value_parser = parse_audit_time, help = "Events before this time, RFC 3339; it must be later than --since")]
    pub until: Option<AuditTime>,
}

#[derive(Debug, Args)]
pub struct AuditQueryArgs {
    #[command(flatten)]
    pub common: Common,
    #[command(flatten)]
    pub filters: AuditFilterArgs,
    #[arg(long, value_name = "N", default_value_t = DEFAULT_LIST_LIMIT, value_parser = parse_limit, help = "Show at most this many events, following the server's pages")]
    pub limit: usize,
    #[arg(long, help = "Print the answer of the server unchanged")]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct AuditExportArgs {
    #[command(flatten)]
    pub common: Common,
    #[command(flatten)]
    pub filters: AuditFilterArgs,
    #[arg(long, value_name = "N", value_parser = parse_limit, help = "Print at most this many events (at most 10000)")]
    pub limit: Option<usize>,
}

#[derive(Debug, Subcommand)]
pub enum AuditCommand {
    #[command(about = "Read audit events, newest first, as a table")]
    Query(AuditQueryArgs),
    #[command(
        about = "Print audit events as JSON Lines, one event per line",
        long_about = "Print the audit events that match the filters as JSON Lines, one event per line, newest first, as the server returns them. One export prints at most 10000 events: without --limit, an export that reaches the cap stops with exit status 1 and a message after printing them, so that a cut trail is never taken for a whole one; narrow it with --since and --until."
    )]
    Export(AuditExportArgs),
}

fn fetch(
    context: &AdminContext<'_>,
    filters: &AuditFilterArgs,
    limit: usize,
) -> Result<Listing, Stop> {
    if let (Some(since), Some(until)) = (&filters.since, &filters.until)
        && since.millis >= until.millis
    {
        return Err(Stop::Usage(
            "--since must be earlier than --until".to_owned(),
        ));
    }
    let query = Query::new()
        .with_some("type", filters.event_type.clone())
        .with_some("actor", filters.actor.clone())
        .with_some("node", filters.node.clone())
        .with_some("session", filters.session.clone())
        .with_some("from", filters.since.as_ref().map(|time| time.text.clone()))
        .with_some("to", filters.until.as_ref().map(|time| time.text.clone()));
    let paging = Paging {
        rows_key: "events",
        next_key: "next_cursor",
        cursor_param: "cursor",
    };
    list_paged(context, AUDIT_PATH, &query, paging, AUDIT_PAGE_MAX, limit).map_err(Stop::from)
}

pub(super) fn run_query(context: &AdminContext<'_>, args: &AuditQueryArgs) -> Outcome {
    let listing = fetch(context, &args.filters, args.limit)?;
    if args.json {
        return emit_listing(&listing);
    }
    emit(&render_audit(listing.rows("events"), listing.more))
}

pub(super) fn run_export(context: &AdminContext<'_>, args: &AuditExportArgs) -> Outcome {
    let listing = fetch(
        context,
        &args.filters,
        args.limit.unwrap_or(MAX_EXPORT_EVENTS),
    )?;
    let mut lines = String::new();
    for event in listing.rows("events") {
        let line = serde_json::to_string::<Value>(event)
            .map_err(|_| Stop::Failed("cannot encode an event".to_owned()))?;
        lines.push_str(&line);
        lines.push('\n');
    }
    emit_raw(lines.as_bytes())?;
    match listing.more {
        Some(Cut::Pages) => Err(Stop::Failed(format!(
            "the export stopped after {MAX_PAGES} pages of the server and is not complete: narrow it with --since and --until"
        ))),
        Some(Cut::Limit) if args.limit.is_none() => Err(Stop::Failed(format!(
            "the export stopped at {MAX_EXPORT_EVENTS} events, the most one export prints, and is not complete: narrow it with --since and --until"
        ))),
        Some(Cut::Limit) => emit_err(
            "jaunt: more events exist than --limit printed; raise --limit or narrow the export with --since and --until",
        ),
        None => Ok(()),
    }
}
