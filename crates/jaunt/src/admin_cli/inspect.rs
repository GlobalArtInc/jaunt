use clap::{Args, Subcommand};
use reqwest::Method;
use serde_json::json;

use super::{Common, Outcome, ResourceKindArg, Stop, emit, emit_raw, run_read};
use crate::admin::AdminContext;
use crate::admin_api::{call, parse_json};
use crate::admin_input::{collect_labels, parse_label, parse_resource_name};
use crate::admin_render::{render_ca, render_preview};

pub const ACCESS_PREVIEW_PATH: &str = "/v1/admin/access/preview";
pub const CA_PATH: &str = "/v1/admin/ca";

#[derive(Debug, Args)]
pub struct AccessCheckArgs {
    #[command(flatten)]
    pub common: Common,
    #[arg(long, value_enum)]
    pub kind: ResourceKindArg,
    #[arg(long, value_name = "NAME", value_parser = parse_resource_name, help = "The name the resource has or will have")]
    pub name: String,
    #[arg(
        long,
        value_name = "KEY=VALUE",
        value_parser = parse_label,
        help = "A label the resource has or will have (repeatable, at most 16)"
    )]
    pub label: Vec<(String, String)>,
    #[arg(long, help = "Print the answer of the server unchanged")]
    pub json: bool,
}

#[derive(Debug, Subcommand)]
pub enum AccessCommand {
    #[command(
        about = "Show which roles would reach a resource with this kind, name and labels",
        long_about = "Show, for every role that reaches a resource of this kind with this name and these labels, who is a member and what the role allows and denies, under the policy the server has loaded now. The resource does not have to exist, so the command can compare two revisions before one is approved. The answer lists the e-mail addresses of role members and needs the policy.read right."
    )]
    Check(AccessCheckArgs),
}

#[derive(Debug, Args)]
pub struct CaStatusArgs {
    #[command(flatten)]
    pub common: Common,
    #[arg(long, help = "Print the answer of the server unchanged")]
    pub json: bool,
}

#[derive(Debug, Subcommand)]
pub enum CaCommand {
    #[command(about = "Show the keys of the certificate authorities and what a rotation waits for")]
    Status(CaStatusArgs),
}

pub(super) fn run_access_check(context: &AdminContext<'_>, args: &AccessCheckArgs) -> Outcome {
    let labels = collect_labels(&args.label).map_err(Stop::Usage)?;
    let body = serde_json::to_vec(&json!({
        "kind": args.kind.as_str(),
        "name": args.name,
        "labels": labels,
    }))
    .map_err(|_| Stop::Failed("cannot encode the request".to_owned()))?;
    let reply = call(context, Method::POST, ACCESS_PREVIEW_PATH, body)?;
    if args.json {
        return emit_raw(&reply);
    }
    emit(&render_preview(&parse_json(&reply)?))
}

pub(super) fn run_ca_status(context: &AdminContext<'_>, args: &CaStatusArgs) -> Outcome {
    run_read(context, CA_PATH, args.json, render_ca)
}
