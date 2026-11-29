use std::io::{self, IsTerminal, Write};
use std::process::ExitCode;
use std::time::SystemTime;

use clap::{ArgGroup, Args, Subcommand, ValueEnum};
use jaunt_proto::{
    JOIN_TOKENS_PATH, JoinTokenCreateRequest, JoinTokenCreated, JoinTokenDetail, JoinTokenList,
    JoinTokenScope, ServiceAllowance, join_token_path,
};
use reqwest::Method;
use serde_json::{Value, json};

use crate::admin::{AGENT_TIMEOUT, AdminContext, AdminError};
use crate::admin_api::{Listing, call, get, list, parse_json};
use crate::admin_input::{
    DEFAULT_LIST_LIMIT, Query, collect_labels, collect_services, is_id, is_join_secret, parse_code,
    parse_created_by, parse_id, parse_join_ttl, parse_join_uses, parse_label, parse_label_filter,
    parse_limit, parse_name_query, parse_node_name, parse_node_prefix, parse_service,
    percent_encode,
};
use crate::admin_render::{
    AddConfigFormat, created_summary, labels_text, render_access, render_add_config,
    render_join_token_detail, render_join_token_list, render_lookup, render_node_detail,
    render_node_list, render_pending, render_resources, render_revisions, render_service_detail,
    render_service_list,
};
use crate::client::ApiError;
use crate::commands::{Environment, home_for};
use crate::consent::{ConsentPrompt, TerminalPrompt};
use crate::display::printable;
use crate::profile::ProfileName;
use crate::secret::Secret;
use crate::store::ProfileStore;

mod audit;
mod inspect;
mod recordings;
mod rejections;
mod revocations;
mod sessions;

pub use audit::{AuditCommand, AuditExportArgs, AuditFilterArgs, AuditQueryArgs};
pub use inspect::{AccessCheckArgs, AccessCommand, CaCommand, CaStatusArgs};
pub use recordings::{
    RecordingDownloadArgs, RecordingPlayArgs, RecordingsCommand, RecordingsLsArgs,
};
pub use rejections::{RejectionForgetArgs, RejectionsCommand, RejectionsLsArgs};
pub use revocations::{RevocationsCommand, RevocationsLsArgs, RevokeArgs, UnrevokeArgs};
pub use sessions::{
    SessionKindArg, SessionStateArg, SessionTerminateArgs, SessionsCommand, SessionsLsArgs,
};

const EXIT_FAILED: u8 = 1;
const EXIT_USAGE: u8 = 2;
const EXIT_NOT_SIGNED_IN: u8 = 3;
const NODES_PATH: &str = "/v1/admin/nodes";
const SERVICES_PATH: &str = "/v1/admin/services";
const ENROLMENTS_PATH: &str = "/v1/admin/enrolments";
const PENDING_PATH: &str = "/v1/admin/pending";
const RESOURCES_PATH: &str = "/v1/admin/resources";
const ADD_CONFIG_PATH: &str = "/v1/admin/add-config";
const NODE_PAGE_MAX: usize = 200;
const SERVICE_PAGE_MAX: usize = 200;
const JOIN_TOKEN_PAGE_MAX: usize = 500;
const RESOURCE_PAGE_MAX: usize = 500;
const INTENT_GONE: &str = "the approval code expired or was replaced: run the command again";
const SECRET_REMINDER: &str =
    "jaunt: the join token secret is shown only this once and cannot be shown again: store it now";

#[derive(Debug, Args)]
pub struct Common {
    #[arg(
        long,
        value_name = "NAME",
        env = "JAUNT_PROFILE",
        default_value = "default"
    )]
    pub profile: ProfileName,
}

#[derive(Debug, Args)]
pub struct PendingArgs {
    #[command(flatten)]
    pub common: Common,
    #[arg(long, help = "Print the answer of the server unchanged")]
    pub json: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum NodeStateArg {
    Active,
    Removed,
}

impl NodeStateArg {
    const fn as_str(self) -> &'static str {
        match self {
            NodeStateArg::Active => "active",
            NodeStateArg::Removed => "removed",
        }
    }
}

#[derive(Debug, Args)]
pub struct NodesLsArgs {
    #[command(flatten)]
    pub common: Common,
    #[arg(long, value_enum)]
    pub state: Option<NodeStateArg>,
    #[arg(
        long,
        value_name = "KEY=VALUE",
        value_parser = parse_label_filter,
        help = "Keep nodes with this label (repeatable, at most 16)"
    )]
    pub label: Vec<(String, String)>,
    #[arg(long, value_name = "N", default_value_t = DEFAULT_LIST_LIMIT, value_parser = parse_limit, help = "Show at most this many rows, following the server's pages")]
    pub limit: usize,
    #[arg(long, help = "Print the answer of the server unchanged")]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct IdArgs {
    #[command(flatten)]
    pub common: Common,
    #[arg(value_name = "ID", value_parser = parse_id, allow_hyphen_values = true)]
    pub id: String,
    #[arg(long, help = "Print the answer of the server unchanged")]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct RemoveArgs {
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

#[derive(Debug, Args)]
pub struct JoinRemoveArgs {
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

#[derive(Debug, Subcommand)]
pub enum NodesCommand {
    #[command(about = "List the nodes")]
    Ls(NodesLsArgs),
    #[command(about = "Show a node and the services on it")]
    Show(IdArgs),
    #[command(about = "Show which roles reach a node and which denies apply")]
    Access(IdArgs),
    #[command(about = "Remove a node, closing its open sessions")]
    Rm(RemoveArgs),
}

#[derive(Debug, Args)]
pub struct CodeArgs {
    #[command(flatten)]
    pub common: Common,
    #[arg(value_name = "CODE", value_parser = parse_code)]
    pub code: String,
    #[arg(
        long,
        help = "Print the answer of the server without the approval intent"
    )]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct EnrolmentDecisionArgs {
    #[command(flatten)]
    pub common: Common,
    #[arg(value_name = "CODE", value_parser = parse_code)]
    pub code: String,
    #[arg(
        long,
        value_name = "KEY=VALUE",
        value_parser = parse_label,
        help = "Give the node exactly these labels instead of the ones the agent asked for (approve only, repeatable)"
    )]
    pub label: Vec<(String, String)>,
    #[arg(
        long,
        help = "Do not ask after printing the enrolment; for scripts that verified the machine out of band"
    )]
    pub yes: bool,
    #[arg(long, help = "Print the answer of the server unchanged")]
    pub json: bool,
}

#[derive(Debug, Subcommand)]
pub enum EnrolmentsCommand {
    #[command(
        about = "Show the enrolment behind a code without deciding",
        long_about = "Show the enrolment behind a code: node name, hostname, address, agent version and the key fingerprints to compare with the machine in front of you. Looking up an enrolment issues a new approval intent and discards the earlier one of the same enrolment, so a lookup that runs between the lookup and the decision of another command makes that command fail."
    )]
    Lookup(CodeArgs),
    #[command(
        about = "Look an enrolment up by its code, print it and approve it after confirmation",
        long_about = "Look an enrolment up by the code the agent printed, print what the server knows (name, hostname, address, key fingerprints) and ask on a terminal before approving. --yes prints the same and approves without asking: use it only in scripts that verified the machine out of band, because the code is what proves that you are approving the machine you see. Without a terminal and without --yes the command stops with exit status 2 before any request."
    )]
    Approve(EnrolmentDecisionArgs),
    #[command(
        about = "Look an enrolment up by its code, print it and reject it after confirmation",
        long_about = "Look an enrolment up by the code the agent printed, print it and ask on a terminal before rejecting it. --yes rejects without asking. Without a terminal and without --yes the command stops with exit status 2 before any request."
    )]
    Reject(EnrolmentDecisionArgs),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ServiceStateArg {
    Pending,
    Approved,
    Removed,
}

impl ServiceStateArg {
    const fn as_str(self) -> &'static str {
        match self {
            ServiceStateArg::Pending => "pending",
            ServiceStateArg::Approved => "approved",
            ServiceStateArg::Removed => "removed",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ServiceKindArg {
    Kubernetes,
    Postgres,
    Tcp,
}

impl ServiceKindArg {
    const fn as_str(self) -> &'static str {
        match self {
            ServiceKindArg::Kubernetes => "kubernetes",
            ServiceKindArg::Postgres => "postgres",
            ServiceKindArg::Tcp => "tcp",
        }
    }
}

#[derive(Debug, Args)]
pub struct ServicesLsArgs {
    #[command(flatten)]
    pub common: Common,
    #[arg(long, value_enum)]
    pub state: Option<ServiceStateArg>,
    #[arg(
        long,
        value_enum,
        conflicts_with = "json",
        help = "Keep one kind in the table (the server has no such filter, so it cannot be combined with --json)"
    )]
    pub kind: Option<ServiceKindArg>,
    #[arg(long, value_name = "ID", value_parser = parse_id, allow_hyphen_values = true, help = "Keep the services of this node")]
    pub node: Option<String>,
    #[arg(long, value_name = "N", default_value_t = DEFAULT_LIST_LIMIT, value_parser = parse_limit, help = "Show at most this many rows, following the server's pages")]
    pub limit: usize,
    #[arg(long, help = "Print the answer of the server unchanged")]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct ServiceApproveArgs {
    #[command(flatten)]
    pub common: Common,
    #[arg(value_name = "ID", value_parser = parse_id, allow_hyphen_values = true)]
    pub id: String,
    #[arg(
        long,
        value_name = "KEY=VALUE",
        value_parser = parse_label,
        help = "Approve with exactly these labels instead of the announced ones (repeatable)"
    )]
    pub label: Vec<(String, String)>,
    #[arg(long, help = "Print the answer of the server unchanged")]
    pub json: bool,
}

#[derive(Debug, Subcommand)]
pub enum ServicesCommand {
    #[command(about = "List the services of Kubernetes clusters, databases and TCP applications")]
    Ls(ServicesLsArgs),
    #[command(about = "Show a service")]
    Show(IdArgs),
    #[command(about = "Show the last revisions of a service")]
    Revisions(IdArgs),
    #[command(about = "Show which roles reach a service and which denies apply")]
    Access(IdArgs),
    #[command(about = "Approve a pending service revision")]
    Approve(ServiceApproveArgs),
    #[command(about = "Reject a pending service revision")]
    Reject(RemoveArgs),
    #[command(about = "Remove a service")]
    Rm(RemoveArgs),
    #[command(about = "List and forget the rejections the server remembers")]
    Rejections {
        #[command(subcommand)]
        command: RejectionsCommand,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum JoinStateArg {
    Active,
    Spent,
    Revoked,
}

impl JoinStateArg {
    const fn as_str(self) -> &'static str {
        match self {
            JoinStateArg::Active => "active",
            JoinStateArg::Spent => "spent",
            JoinStateArg::Revoked => "revoked",
        }
    }
}

#[derive(Debug, Args)]
#[command(group = ArgGroup::new("scope").required(true).multiple(false).args(["name", "prefix"]))]
pub struct JoinTokenCreateArgs {
    #[command(flatten)]
    pub common: Common,
    #[arg(long, value_name = "NAME", value_parser = parse_node_name, help = "The only node name the token accepts")]
    pub name: Option<String>,
    #[arg(long, value_name = "PREFIX", value_parser = parse_node_prefix, help = "Accept every node name that starts with this, for example web-")]
    pub prefix: Option<String>,
    #[arg(
        long,
        value_name = "KEY=VALUE",
        value_parser = parse_label,
        help = "A label every node enrolled with the token gets (repeatable, at most 16)"
    )]
    pub label: Vec<(String, String)>,
    #[arg(long, value_name = "N", value_parser = parse_join_uses, help = "How many nodes may enrol with the token, 1 to 1000 (default 1)")]
    pub uses: Option<u32>,
    #[arg(long, value_name = "DURATION", value_parser = parse_join_ttl, help = "Lifetime such as 30m or 2d, at most 7d (default 1h)")]
    pub ttl: Option<u64>,
    #[arg(
        long,
        value_name = "KIND:NAME[@K=V,...]",
        value_parser = parse_service,
        help = "A service the node announces that the token approves at once; only kubernetes (repeatable, at most 8)"
    )]
    pub service: Vec<ServiceAllowance>,
    #[arg(
        long,
        help = "Let the token replace an active node of the same name (read the operations guide first)"
    )]
    pub allow_replace: bool,
    #[arg(
        long,
        help = "Print the answer of the server unchanged, secret included"
    )]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct JoinTokensLsArgs {
    #[command(flatten)]
    pub common: Common,
    #[arg(long, value_enum)]
    pub state: Option<JoinStateArg>,
    #[arg(long, value_name = "CALLER", value_parser = parse_created_by, help = "Keep the tokens made by this caller, for example web:<user id>")]
    pub created_by: Option<String>,
    #[arg(long, value_name = "N", default_value_t = DEFAULT_LIST_LIMIT, value_parser = parse_limit, help = "Show at most this many rows, following the server's pages")]
    pub limit: usize,
    #[arg(long, help = "Print the answer of the server unchanged")]
    pub json: bool,
}

#[derive(Debug, Subcommand)]
pub enum JoinTokensCommand {
    #[command(
        about = "Create a join token and print its secret once",
        long_about = "Create a join token and print its secret once. The secret goes to standard output only, nothing else does; the summary goes to standard error. The server keeps only a hash, so the secret cannot be shown again. Put it in a file with mode 0600 on the node and run `jaunt-agent enroll --token-file`."
    )]
    Create(JoinTokenCreateArgs),
    #[command(about = "List the join tokens")]
    Ls(JoinTokensLsArgs),
    #[command(about = "Show a join token and the nodes enrolled with it")]
    Show(IdArgs),
    #[command(about = "Revoke a join token; revoking twice is not an error")]
    Rm(JoinRemoveArgs),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ResourceKindArg {
    Server,
    Kubernetes,
    Postgres,
    Tcp,
}

impl ResourceKindArg {
    const fn as_str(self) -> &'static str {
        match self {
            ResourceKindArg::Server => "server",
            ResourceKindArg::Kubernetes => "kubernetes",
            ResourceKindArg::Postgres => "postgres",
            ResourceKindArg::Tcp => "tcp",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ResourceStateArg {
    Connected,
    Offline,
    Pending,
    Removed,
}

impl ResourceStateArg {
    const fn as_str(self) -> &'static str {
        match self {
            ResourceStateArg::Connected => "connected",
            ResourceStateArg::Offline => "offline",
            ResourceStateArg::Pending => "pending",
            ResourceStateArg::Removed => "removed",
        }
    }
}

#[derive(Debug, Args)]
pub struct ResourcesLsArgs {
    #[command(flatten)]
    pub common: Common,
    #[arg(long, value_enum)]
    pub kind: Option<ResourceKindArg>,
    #[arg(long, value_enum)]
    pub state: Option<ResourceStateArg>,
    #[arg(
        long,
        value_name = "KEY=VALUE",
        value_parser = parse_label_filter,
        help = "Keep resources with this label (repeatable, at most 16)"
    )]
    pub label: Vec<(String, String)>,
    #[arg(short = 'q', long = "query", value_name = "TEXT", value_parser = parse_name_query, help = "Keep resources whose name starts with TEXT")]
    pub query: Option<String>,
    #[arg(long, value_name = "N", default_value_t = DEFAULT_LIST_LIMIT, value_parser = parse_limit, help = "Show at most this many rows, following the server's pages")]
    pub limit: usize,
    #[arg(long, help = "Print the answer of the server unchanged")]
    pub json: bool,
}

#[derive(Debug, Subcommand)]
pub enum ResourcesCommand {
    #[command(about = "List servers, clusters, databases and TCP applications in one table")]
    Ls(ResourcesLsArgs),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum AddConfigFormatArg {
    Shell,
    Json,
    Helm,
}

#[derive(Debug, Args)]
pub struct AddConfigArgs {
    #[command(flatten)]
    pub common: Common,
    #[arg(long, value_enum, default_value_t = AddConfigFormatArg::Shell, help = "shell prints JAUNT_SERVER, JAUNT_CA_PIN and JAUNT_SERVICES_DOMAIN assignments, helm prints the server and caPin values of deploy/helm/jaunt-kube-agent, json prints the answer unchanged")]
    pub format: AddConfigFormatArg,
}

#[derive(Debug, Subcommand)]
pub enum AdminOperation {
    #[command(about = "Show how many enrolments and service revisions wait for approval")]
    Pending(PendingArgs),
    #[command(about = "List, show and remove nodes")]
    Nodes {
        #[command(subcommand)]
        command: NodesCommand,
    },
    #[command(about = "Look up, approve and reject enrolments by their code")]
    Enrolments {
        #[command(subcommand)]
        command: EnrolmentsCommand,
    },
    #[command(about = "List, show, approve, reject and remove services")]
    Services {
        #[command(subcommand)]
        command: ServicesCommand,
    },
    #[command(name = "join-tokens", about = "Create, list and revoke join tokens")]
    JoinTokens {
        #[command(subcommand)]
        command: JoinTokensCommand,
    },
    #[command(about = "List everything the console lists as resources")]
    Resources {
        #[command(subcommand)]
        command: ResourcesCommand,
    },
    #[command(
        name = "add-config",
        about = "Print the server address, the CA pin and the services domain for enrolling nodes"
    )]
    AddConfig(AddConfigArgs),
    #[command(about = "List the revocations")]
    Revocations {
        #[command(subcommand)]
        command: RevocationsCommand,
    },
    #[command(
        about = "Revoke a user, a certificate or a node",
        long_about = "Revoke a user (every certificate of the user, now and until the revocation is removed), one certificate by its serial, or a node. The live connections of the subject are cut at once. The command asks on a terminal; without one it stops with exit status 2 unless --yes is given. It prints the id of the revocation, which `jaunt admin unrevoke` takes."
    )]
    Revoke(RevokeArgs),
    #[command(about = "Remove a revocation")]
    Unrevoke(UnrevokeArgs),
    #[command(about = "List, show and end sessions")]
    Sessions {
        #[command(subcommand)]
        command: SessionsCommand,
    },
    #[command(about = "List, show, download and play session recordings")]
    Recordings {
        #[command(subcommand)]
        command: RecordingsCommand,
    },
    #[command(about = "Read and export the audit trail")]
    Audit {
        #[command(subcommand)]
        command: AuditCommand,
    },
    #[command(about = "Ask who would reach a resource")]
    Access {
        #[command(subcommand)]
        command: AccessCommand,
    },
    #[command(about = "Show the certificate authorities")]
    Ca {
        #[command(subcommand)]
        command: CaCommand,
    },
}

impl AdminOperation {
    fn profile(&self) -> &ProfileName {
        match self {
            AdminOperation::Pending(args) => &args.common.profile,
            AdminOperation::Nodes { command } => match command {
                NodesCommand::Ls(args) => &args.common.profile,
                NodesCommand::Show(args) | NodesCommand::Access(args) => &args.common.profile,
                NodesCommand::Rm(args) => &args.common.profile,
            },
            AdminOperation::Enrolments { command } => match command {
                EnrolmentsCommand::Lookup(args) => &args.common.profile,
                EnrolmentsCommand::Approve(args) | EnrolmentsCommand::Reject(args) => {
                    &args.common.profile
                }
            },
            AdminOperation::Services { command } => match command {
                ServicesCommand::Ls(args) => &args.common.profile,
                ServicesCommand::Show(args)
                | ServicesCommand::Revisions(args)
                | ServicesCommand::Access(args) => &args.common.profile,
                ServicesCommand::Approve(args) => &args.common.profile,
                ServicesCommand::Reject(args) | ServicesCommand::Rm(args) => &args.common.profile,
                ServicesCommand::Rejections { command } => match command {
                    RejectionsCommand::Ls(args) => &args.common.profile,
                    RejectionsCommand::Forget(args) => &args.common.profile,
                },
            },
            AdminOperation::JoinTokens { command } => match command {
                JoinTokensCommand::Create(args) => &args.common.profile,
                JoinTokensCommand::Ls(args) => &args.common.profile,
                JoinTokensCommand::Show(args) => &args.common.profile,
                JoinTokensCommand::Rm(args) => &args.common.profile,
            },
            AdminOperation::Resources { command } => match command {
                ResourcesCommand::Ls(args) => &args.common.profile,
            },
            AdminOperation::AddConfig(args) => &args.common.profile,
            AdminOperation::Revocations { command } => match command {
                RevocationsCommand::Ls(args) => &args.common.profile,
            },
            AdminOperation::Revoke(args) => &args.common.profile,
            AdminOperation::Unrevoke(args) => &args.common.profile,
            AdminOperation::Sessions { command } => match command {
                SessionsCommand::Ls(args) => &args.common.profile,
                SessionsCommand::Show(args) => &args.common.profile,
                SessionsCommand::Terminate(args) => &args.common.profile,
            },
            AdminOperation::Recordings { command } => match command {
                RecordingsCommand::Ls(args) => &args.common.profile,
                RecordingsCommand::Show(args) => &args.common.profile,
                RecordingsCommand::Download(args) => &args.common.profile,
                RecordingsCommand::Play(args) => &args.common.profile,
            },
            AdminOperation::Audit { command } => match command {
                AuditCommand::Query(args) => &args.common.profile,
                AuditCommand::Export(args) => &args.common.profile,
            },
            AdminOperation::Access { command } => match command {
                AccessCommand::Check(args) => &args.common.profile,
            },
            AdminOperation::Ca { command } => match command {
                CaCommand::Status(args) => &args.common.profile,
            },
        }
    }
}

#[derive(Debug)]
enum Stop {
    Usage(String),
    Admin(AdminError),
    Aborted,
    Failed(String),
}

impl From<AdminError> for Stop {
    fn from(err: AdminError) -> Stop {
        Stop::Admin(err)
    }
}

impl Stop {
    fn bad_answer() -> Stop {
        Stop::Admin(AdminError::Api(ApiError::BadResponse))
    }

    fn exit(self) -> ExitCode {
        let (code, message) = match self {
            Stop::Usage(message) => (EXIT_USAGE, message),
            Stop::Admin(err) => {
                let code = match err {
                    AdminError::NotSignedIn | AdminError::NoKey(_) => EXIT_NOT_SIGNED_IN,
                    _ => EXIT_FAILED,
                };
                (code, err.to_string())
            }
            Stop::Aborted => (EXIT_FAILED, "aborted: nothing was changed".to_owned()),
            Stop::Failed(message) => (EXIT_FAILED, message),
        };
        eprintln!("jaunt: {message}");
        ExitCode::from(code)
    }
}

type Outcome = Result<(), Stop>;

fn emit(text: &str) -> Outcome {
    writeln!(io::stdout().lock(), "{text}")
        .map_err(|err| Stop::Failed(format!("cannot write to the terminal: {err}")))
}

fn emit_err(text: &str) -> Outcome {
    writeln!(io::stderr().lock(), "{text}")
        .map_err(|err| Stop::Failed(format!("cannot write to the terminal: {err}")))
}

fn emit_raw(bytes: &[u8]) -> Outcome {
    let mut out = io::stdout().lock();
    out.write_all(bytes)
        .and_then(|()| out.flush())
        .map_err(|err| Stop::Failed(format!("cannot write to the terminal: {err}")))
}

fn emit_listing(listing: &Listing) -> Outcome {
    match &listing.raw {
        Some(body) => emit_raw(body),
        None => emit(&listing.value.to_string()),
    }
}

fn word(value: &Value, key: &str) -> String {
    value
        .get(key)
        .and_then(Value::as_str)
        .map_or_else(|| "-".to_owned(), printable)
}

fn pick_id(value: &Value, key: &str) -> Result<String, Stop> {
    value
        .get(key)
        .and_then(Value::as_str)
        .filter(|id| is_id(id))
        .map(str::to_owned)
        .ok_or_else(Stop::bad_answer)
}

fn explained(err: AdminError, meanings: &[(u16, &str, &str)]) -> Stop {
    let AdminError::Server {
        status,
        code: Some(code),
        ..
    } = &err
    else {
        return Stop::from(err);
    };
    match meanings
        .iter()
        .find(|(known, name, _)| known == status && name == code)
    {
        Some((_, _, meaning)) => Stop::Failed(format!(
            "the server refused the request: HTTP {status} {code} ({meaning})"
        )),
        None => Stop::from(err),
    }
}

fn pick_text_id(text: &str) -> Result<&str, Stop> {
    if is_id(text) {
        Ok(text)
    } else {
        Err(Stop::bad_answer())
    }
}

fn require_consent_possible(prompt: &dyn ConsentPrompt, yes: bool) -> Outcome {
    if yes || prompt.interactive() {
        Ok(())
    } else {
        Err(Stop::Usage(
            "this changes things and needs a confirmation, but there is no terminal to ask on: pass --yes".to_owned(),
        ))
    }
}

fn confirm(prompt: &dyn ConsentPrompt, yes: bool, question: &str) -> Outcome {
    if yes {
        return Ok(());
    }
    match prompt.confirm(question) {
        Ok(true) => Ok(()),
        Ok(false) => Err(Stop::Aborted),
        Err(err) => Err(Stop::Failed(format!("cannot read the answer: {err}"))),
    }
}

fn path_of(prefix: &str, id: &str, suffix: &str) -> String {
    format!("{prefix}/{}{suffix}", percent_encode(id))
}

fn label_query(query: Query, labels: &[(String, String)]) -> Query {
    labels.iter().fold(query, |query, (key, value)| {
        query.with("label", format!("{key}:{value}"))
    })
}

pub fn run(operation: &AdminOperation, environment: &Environment) -> ExitCode {
    run_with(operation, environment, &TerminalPrompt)
}

pub fn run_with(
    operation: &AdminOperation,
    environment: &Environment,
    prompt: &dyn ConsentPrompt,
) -> ExitCode {
    run_on(operation, environment, prompt, io::stdout().is_terminal())
}

pub fn run_on(
    operation: &AdminOperation,
    environment: &Environment,
    prompt: &dyn ConsentPrompt,
    stdout_is_terminal: bool,
) -> ExitCode {
    let home = match home_for(environment) {
        Ok(home) => home,
        Err(code) => return code,
    };
    let store = ProfileStore::new(&home, operation.profile());
    let context = AdminContext {
        store: &store,
        agent_socket: environment.ssh_auth_sock.as_ref(),
        clock: &SystemTime::now,
        agent_timeout: AGENT_TIMEOUT,
    };
    match dispatch(&context, operation, prompt, stdout_is_terminal) {
        Ok(()) => ExitCode::SUCCESS,
        Err(stop) => stop.exit(),
    }
}

fn dispatch(
    context: &AdminContext<'_>,
    operation: &AdminOperation,
    prompt: &dyn ConsentPrompt,
    stdout_is_terminal: bool,
) -> Outcome {
    match operation {
        AdminOperation::Pending(args) => run_pending(context, args),
        AdminOperation::Nodes { command } => match command {
            NodesCommand::Ls(args) => run_nodes_ls(context, args),
            NodesCommand::Show(args) => run_node_show(context, args),
            NodesCommand::Access(args) => run_read(
                context,
                &path_of(NODES_PATH, &args.id, "/access"),
                args.json,
                render_access,
            ),
            NodesCommand::Rm(args) => run_node_rm(context, args, prompt),
        },
        AdminOperation::Enrolments { command } => match command {
            EnrolmentsCommand::Lookup(args) => run_lookup(context, args),
            EnrolmentsCommand::Approve(args) => {
                run_enrolment_decision(context, args, Decision::Approve, prompt)
            }
            EnrolmentsCommand::Reject(args) => {
                run_enrolment_decision(context, args, Decision::Reject, prompt)
            }
        },
        AdminOperation::Services { command } => match command {
            ServicesCommand::Ls(args) => run_services_ls(context, args),
            ServicesCommand::Show(args) => run_read(
                context,
                &path_of(SERVICES_PATH, &args.id, ""),
                args.json,
                render_service_detail,
            ),
            ServicesCommand::Revisions(args) => run_read(
                context,
                &path_of(SERVICES_PATH, &args.id, "/revisions"),
                args.json,
                render_revisions,
            ),
            ServicesCommand::Access(args) => run_read(
                context,
                &path_of(SERVICES_PATH, &args.id, "/access"),
                args.json,
                render_access,
            ),
            ServicesCommand::Approve(args) => run_service_approve(context, args),
            ServicesCommand::Reject(args) => run_service_decision(context, args, prompt, false),
            ServicesCommand::Rm(args) => run_service_decision(context, args, prompt, true),
            ServicesCommand::Rejections { command } => match command {
                RejectionsCommand::Ls(args) => rejections::run_ls(context, args),
                RejectionsCommand::Forget(args) => rejections::run_forget(context, args, prompt),
            },
        },
        AdminOperation::JoinTokens { command } => match command {
            JoinTokensCommand::Create(args) => run_join_token_create(context, args),
            JoinTokensCommand::Ls(args) => run_join_tokens_ls(context, args),
            JoinTokensCommand::Show(args) => run_join_token_show(context, args),
            JoinTokensCommand::Rm(args) => run_join_token_rm(context, args, prompt),
        },
        AdminOperation::Resources { command } => match command {
            ResourcesCommand::Ls(args) => run_resources_ls(context, args),
        },
        AdminOperation::AddConfig(args) => run_add_config(context, args),
        AdminOperation::Revocations { command } => match command {
            RevocationsCommand::Ls(args) => revocations::run_ls(context, args),
        },
        AdminOperation::Revoke(args) => revocations::run_revoke(context, args, prompt),
        AdminOperation::Unrevoke(args) => revocations::run_unrevoke(context, args, prompt),
        AdminOperation::Sessions { command } => match command {
            SessionsCommand::Ls(args) => sessions::run_ls(context, args),
            SessionsCommand::Show(args) => sessions::run_show(context, args),
            SessionsCommand::Terminate(args) => sessions::run_terminate(context, args, prompt),
        },
        AdminOperation::Recordings { command } => match command {
            RecordingsCommand::Ls(args) => recordings::run_ls(context, args),
            RecordingsCommand::Show(args) => recordings::run_show(context, args),
            RecordingsCommand::Download(args) => {
                recordings::run_download(context, args, stdout_is_terminal)
            }
            RecordingsCommand::Play(args) => {
                recordings::run_play(context, args, stdout_is_terminal)
            }
        },
        AdminOperation::Audit { command } => match command {
            AuditCommand::Query(args) => audit::run_query(context, args),
            AuditCommand::Export(args) => audit::run_export(context, args),
        },
        AdminOperation::Access { command } => match command {
            AccessCommand::Check(args) => inspect::run_access_check(context, args),
        },
        AdminOperation::Ca { command } => match command {
            CaCommand::Status(args) => inspect::run_ca_status(context, args),
        },
    }
}

fn run_read(
    context: &AdminContext<'_>,
    target: &str,
    json: bool,
    render: fn(&Value) -> String,
) -> Outcome {
    let body = get(context, target)?;
    if json {
        return emit_raw(&body);
    }
    emit(&render(&parse_json(&body)?))
}

fn run_pending(context: &AdminContext<'_>, args: &PendingArgs) -> Outcome {
    run_read(context, PENDING_PATH, args.json, render_pending)
}

fn run_nodes_ls(context: &AdminContext<'_>, args: &NodesLsArgs) -> Outcome {
    let query = label_query(
        Query::new().with_some("state", args.state.map(NodeStateArg::as_str)),
        &args.label,
    );
    let listing = list(
        context,
        NODES_PATH,
        &query,
        "nodes",
        NODE_PAGE_MAX,
        args.limit,
    )?;
    if args.json {
        return emit_listing(&listing);
    }
    emit(&render_node_list(
        &listing.value,
        listing.rows("nodes"),
        listing.more,
    ))
}

fn run_node_show(context: &AdminContext<'_>, args: &IdArgs) -> Outcome {
    let body = get(context, &path_of(NODES_PATH, &args.id, ""))?;
    let node = parse_json(&body)?;
    let query = Query::new().with("node_id", args.id.clone());
    let services = list(
        context,
        SERVICES_PATH,
        &query,
        "services",
        SERVICE_PAGE_MAX,
        DEFAULT_LIST_LIMIT,
    )?;
    if args.json {
        let combined = json!({
            "node": node,
            "services": services.rows("services"),
            "services_truncated": services.more.is_some(),
        });
        return emit(&combined.to_string());
    }
    emit(&render_node_detail(
        &node,
        services.rows("services"),
        services.more,
    ))
}

fn run_node_rm(
    context: &AdminContext<'_>,
    args: &RemoveArgs,
    prompt: &dyn ConsentPrompt,
) -> Outcome {
    require_consent_possible(prompt, args.yes)?;
    let node = parse_json(&get(context, &path_of(NODES_PATH, &args.id, ""))?)?;
    let name = node
        .get("name")
        .and_then(Value::as_str)
        .ok_or_else(Stop::bad_answer)?
        .to_owned();
    let open = node
        .get("sessions")
        .and_then(|sessions| sessions.get("open"))
        .and_then(Value::as_i64)
        .unwrap_or(0);
    confirm(
        prompt,
        args.yes,
        &format!(
            "Remove node {} ({}) and close its {open} open sessions? [y/N]",
            printable(&name),
            printable(&args.id)
        ),
    )?;
    let body = serde_json::to_vec(&json!({"confirm_name": name}))
        .map_err(|_| Stop::Failed("cannot encode the request".to_owned()))?;
    let reply = call(
        context,
        Method::DELETE,
        &path_of(NODES_PATH, &args.id, ""),
        body,
    )?;
    if args.json {
        return emit_raw(&reply);
    }
    let removed = parse_json(&reply)?;
    emit(&format!(
        "Removed node {} ({}).",
        word(&removed, "name"),
        word(&removed, "id")
    ))
}

fn run_lookup(context: &AdminContext<'_>, args: &CodeArgs) -> Outcome {
    let mut looked = look_up(context, &args.code)?;
    if args.json {
        if let Some(object) = looked.as_object_mut() {
            object.remove("intent");
            object.remove("intent_expires_at");
        }
        return emit(&looked.to_string());
    }
    emit(&render_lookup(&looked))
}

fn look_up(context: &AdminContext<'_>, code: &str) -> Result<Value, Stop> {
    let body = serde_json::to_vec(&json!({"code": code}))
        .map_err(|_| Stop::Failed("cannot encode the request".to_owned()))?;
    let reply = call(
        context,
        Method::POST,
        &format!("{ENROLMENTS_PATH}/lookup"),
        body,
    )?;
    parse_json(&reply).map_err(Stop::from)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Decision {
    Approve,
    Reject,
}

fn run_enrolment_decision(
    context: &AdminContext<'_>,
    args: &EnrolmentDecisionArgs,
    decision: Decision,
    prompt: &dyn ConsentPrompt,
) -> Outcome {
    require_consent_possible(prompt, args.yes)?;
    let labels = match decision {
        Decision::Approve if !args.label.is_empty() => {
            Some(collect_labels(&args.label).map_err(Stop::Usage)?)
        }
        Decision::Reject if !args.label.is_empty() => {
            return Err(Stop::Usage("--label applies to approve only".to_owned()));
        }
        _ => None,
    };
    let looked = look_up(context, &args.code)?;
    let enrolment = looked.get("enrolment").ok_or_else(Stop::bad_answer)?;
    let id = pick_id(enrolment, "id")?;
    let intent = Secret::new(
        looked
            .get("intent")
            .and_then(Value::as_str)
            .ok_or_else(Stop::bad_answer)?
            .to_owned(),
    );
    emit_err(&render_lookup(&looked))?;
    let (verb, route) = match decision {
        Decision::Approve => ("Approve", "approve"),
        Decision::Reject => ("Reject", "reject"),
    };
    let applied = match (&labels, decision) {
        (Some(chosen), _) => {
            let pairs: Vec<String> = chosen
                .iter()
                .map(|(key, value)| format!("{key}={value}"))
                .collect();
            format!(" with exactly the labels {}", pairs.join(","))
        }
        (None, Decision::Approve) => format!(
            " with the labels the agent asked for ({})",
            labels_text(enrolment.get("labels").unwrap_or(&Value::Null))
        ),
        (None, Decision::Reject) => String::new(),
    };
    confirm(
        prompt,
        args.yes,
        &format!(
            "{verb} the enrolment of node {} ({}) from {}{applied}? Compare the fingerprints above with the machine. [y/N]",
            word(enrolment, "name"),
            word(enrolment, "hostname"),
            word(enrolment, "peer_addr")
        ),
    )?;
    let mut request = json!({"intent": intent.expose()});
    if let Some(labels) = labels {
        request["labels"] = json!(labels);
    }
    let body = serde_json::to_vec(&request)
        .map_err(|_| Stop::Failed("cannot encode the request".to_owned()))?;
    let reply = call(
        context,
        Method::POST,
        &path_of(ENROLMENTS_PATH, &id, &format!("/{route}")),
        body,
    )
    .map_err(|err| match err {
        AdminError::Server {
            status: 422,
            code: Some(code),
            ..
        } if code == "invalid_intent" => Stop::Failed(INTENT_GONE.to_owned()),
        other => Stop::from(other),
    })?;
    if args.json {
        return emit_raw(&reply);
    }
    let decided = parse_json(&reply)?;
    match decision {
        Decision::Approve => {
            let node = decided.get("node").unwrap_or(&Value::Null);
            let mut text = format!(
                "Approved node {} ({}).",
                word(node, "name"),
                word(node, "id")
            );
            if let Some(replaced) = decided.get("replaced").filter(|value| !value.is_null()) {
                text.push_str(&format!(
                    "\nIt replaces node {} ({}).",
                    word(replaced, "name"),
                    word(replaced, "id")
                ));
            }
            emit(&text)
        }
        Decision::Reject => emit(&format!(
            "Rejected the enrolment of node {}.",
            word(&decided, "name")
        )),
    }
}

fn run_services_ls(context: &AdminContext<'_>, args: &ServicesLsArgs) -> Outcome {
    let query = Query::new()
        .with_some("state", args.state.map(ServiceStateArg::as_str))
        .with_some("node_id", args.node.clone());
    let listing = list(
        context,
        SERVICES_PATH,
        &query,
        "services",
        SERVICE_PAGE_MAX,
        args.limit,
    )?;
    if args.json {
        return emit_listing(&listing);
    }
    let rows: Vec<Value> = listing
        .rows("services")
        .iter()
        .filter(|service| {
            args.kind.is_none_or(|kind| {
                service.get("kind").and_then(Value::as_str) == Some(kind.as_str())
            })
        })
        .cloned()
        .collect();
    emit(&render_service_list(&rows, listing.more))
}

fn run_service_approve(context: &AdminContext<'_>, args: &ServiceApproveArgs) -> Outcome {
    let request = if args.label.is_empty() {
        json!({})
    } else {
        json!({"labels": collect_labels(&args.label).map_err(Stop::Usage)?})
    };
    let body = serde_json::to_vec(&request)
        .map_err(|_| Stop::Failed("cannot encode the request".to_owned()))?;
    let reply = call(
        context,
        Method::POST,
        &path_of(SERVICES_PATH, &args.id, "/approve"),
        body,
    )?;
    if args.json {
        return emit_raw(&reply);
    }
    let decided = parse_json(&reply)?;
    let service = decided.get("service").unwrap_or(&Value::Null);
    emit(&format!(
        "Approved {} service {} ({}), revision {}.",
        word(service, "kind"),
        word(service, "name"),
        word(service, "id"),
        service
            .get("revision")
            .and_then(Value::as_i64)
            .map_or_else(|| "-".to_owned(), |revision| revision.to_string())
    ))
}

fn run_service_decision(
    context: &AdminContext<'_>,
    args: &RemoveArgs,
    prompt: &dyn ConsentPrompt,
    remove: bool,
) -> Outcome {
    require_consent_possible(prompt, args.yes)?;
    let service = parse_json(&get(context, &path_of(SERVICES_PATH, &args.id, ""))?)?;
    let open = service
        .get("sessions")
        .and_then(|sessions| sessions.get("open"))
        .and_then(Value::as_i64)
        .unwrap_or(0);
    let (verb, done) = if remove {
        ("Remove", "Removed")
    } else {
        ("Reject", "Rejected")
    };
    confirm(
        prompt,
        args.yes,
        &format!(
            "{verb} the {} service {} ({}), which has {open} open sessions? [y/N]",
            word(&service, "kind"),
            word(&service, "name"),
            printable(&args.id)
        ),
    )?;
    let reply = if remove {
        call(
            context,
            Method::DELETE,
            &path_of(SERVICES_PATH, &args.id, ""),
            Vec::new(),
        )?
    } else {
        call(
            context,
            Method::POST,
            &path_of(SERVICES_PATH, &args.id, "/reject"),
            Vec::new(),
        )?
    };
    if args.json {
        return emit_raw(&reply);
    }
    emit(&format!(
        "{done} the {} service {} ({}).",
        word(&service, "kind"),
        word(&service, "name"),
        printable(&args.id)
    ))
}

fn run_join_token_create(context: &AdminContext<'_>, args: &JoinTokenCreateArgs) -> Outcome {
    let scope = match (&args.name, &args.prefix) {
        (Some(name), None) => JoinTokenScope::Exact(name.clone()),
        (None, Some(prefix)) => JoinTokenScope::Prefix(prefix.clone()),
        _ => {
            return Err(Stop::Usage(
                "give exactly one of --name and --prefix".to_owned(),
            ));
        }
    };
    let request = JoinTokenCreateRequest {
        scope,
        labels: collect_labels(&args.label).map_err(Stop::Usage)?,
        uses: args.uses.unwrap_or(jaunt_proto::JOIN_TOKEN_DEFAULT_USES),
        ttl_secs: args.ttl.unwrap_or(jaunt_proto::JOIN_TOKEN_DEFAULT_TTL_SECS),
        allow_replace: args.allow_replace,
        services: collect_services(&args.service).map_err(Stop::Usage)?,
    };
    let body = serde_json::to_vec(&request)
        .map_err(|_| Stop::Failed("cannot encode the request".to_owned()))?;
    let reply = call(context, Method::POST, JOIN_TOKENS_PATH, body)?;
    let created: JoinTokenCreated =
        serde_json::from_slice(&reply).map_err(|_| Stop::bad_answer())?;
    let id = printable(&created.token.id);
    let secret = Secret::new(created.secret);
    if !is_join_secret(secret.expose()) {
        return Err(Stop::Failed(format!(
            "the server answered with an unexpected secret; revoke the token {id}"
        )));
    }
    eprintln!("{}", created_summary(&created.token));
    let written = if args.json {
        emit_raw(&reply)
    } else {
        emit(secret.expose())
    };
    if written.is_err() {
        return Err(Stop::Failed(format!(
            "cannot write the secret to standard output; revoke the token {id}"
        )));
    }
    eprintln!("{SECRET_REMINDER}");
    Ok(())
}

fn run_join_tokens_ls(context: &AdminContext<'_>, args: &JoinTokensLsArgs) -> Outcome {
    let query = Query::new()
        .with_some("state", args.state.map(JoinStateArg::as_str))
        .with_some("created_by", args.created_by.clone());
    let listing = list(
        context,
        JOIN_TOKENS_PATH,
        &query,
        "join_tokens",
        JOIN_TOKEN_PAGE_MAX,
        args.limit,
    )?;
    if args.json {
        return emit_listing(&listing);
    }
    let tokens: JoinTokenList =
        serde_json::from_value(listing.value).map_err(|_| Stop::bad_answer())?;
    emit(&render_join_token_list(&tokens, listing.more))
}

fn run_join_token_show(context: &AdminContext<'_>, args: &IdArgs) -> Outcome {
    let body = get(context, &join_token_path(&percent_encode(&args.id)))?;
    if args.json {
        return emit_raw(&body);
    }
    let detail: JoinTokenDetail = serde_json::from_slice(&body).map_err(|_| Stop::bad_answer())?;
    emit(&render_join_token_detail(&detail))
}

fn run_join_token_rm(
    context: &AdminContext<'_>,
    args: &JoinRemoveArgs,
    prompt: &dyn ConsentPrompt,
) -> Outcome {
    require_consent_possible(prompt, args.yes)?;
    confirm(
        prompt,
        args.yes,
        &format!(
            "Revoke join token {}? Nodes that already enrolled with it stay. [y/N]",
            printable(&args.id)
        ),
    )?;
    call(
        context,
        Method::DELETE,
        &join_token_path(&percent_encode(&args.id)),
        Vec::new(),
    )?;
    emit(&format!("Revoked join token {}.", printable(&args.id)))
}

fn run_resources_ls(context: &AdminContext<'_>, args: &ResourcesLsArgs) -> Outcome {
    let query = label_query(
        Query::new()
            .with_some("kind", args.kind.map(ResourceKindArg::as_str))
            .with_some("state", args.state.map(ResourceStateArg::as_str))
            .with_some("q", args.query.clone()),
        &args.label,
    );
    let listing = list(
        context,
        RESOURCES_PATH,
        &query,
        "resources",
        RESOURCE_PAGE_MAX,
        args.limit,
    )?;
    if args.json {
        return emit_listing(&listing);
    }
    emit(&render_resources(
        &listing.value,
        listing.rows("resources"),
        listing.more,
    ))
}

fn run_add_config(context: &AdminContext<'_>, args: &AddConfigArgs) -> Outcome {
    let body = get(context, ADD_CONFIG_PATH)?;
    let format = match args.format {
        AddConfigFormatArg::Json => return emit_raw(&body),
        AddConfigFormatArg::Shell => AddConfigFormat::Shell,
        AddConfigFormatArg::Helm => AddConfigFormat::Helm,
    };
    let text = render_add_config(&parse_json(&body)?, format)
        .map_err(|err| Stop::Failed(err.to_string()))?;
    emit(&text)
}

#[cfg(test)]
mod tests {
    use std::io;

    use super::{Stop, confirm, require_consent_possible};
    use crate::consent::ConsentPrompt;

    struct Scripted {
        terminal: bool,
        answer: bool,
    }

    impl ConsentPrompt for Scripted {
        fn interactive(&self) -> bool {
            self.terminal
        }

        fn confirm(&self, _question: &str) -> io::Result<bool> {
            Ok(self.answer)
        }
    }

    #[test]
    fn a_change_asks_on_a_terminal_and_refuses_without_one_unless_yes_is_given() {
        let no_terminal = Scripted {
            terminal: false,
            answer: true,
        };
        assert!(matches!(
            require_consent_possible(&no_terminal, false),
            Err(Stop::Usage(_))
        ));
        assert!(require_consent_possible(&no_terminal, true).is_ok());
        let said_no = Scripted {
            terminal: true,
            answer: false,
        };
        assert!(require_consent_possible(&said_no, false).is_ok());
        assert!(matches!(
            confirm(&said_no, false, "Remove?"),
            Err(Stop::Aborted)
        ));
        assert!(confirm(&said_no, true, "Remove?").is_ok());
        let said_yes = Scripted {
            terminal: true,
            answer: true,
        };
        assert!(confirm(&said_yes, false, "Remove?").is_ok());
    }
}
