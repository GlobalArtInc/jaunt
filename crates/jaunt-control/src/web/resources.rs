use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

use axum::extract::State;
use axum::http::{StatusCode, Uri};
use axum::response::Response;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use jaunt_policy::{AdminPermission, Identity, PolicySet, ResourceInfo};
use jaunt_store::{
    Node, NodeState, RevocationKind, Service, ServiceKind, ServiceRejection, ServiceState,
    StoreError, User,
};
use serde::Serialize;

use crate::control::Control;
use crate::http::{json_response, server_error};
use crate::identity::policy_identity;
use crate::labels::Labels;
use crate::revocation::is_identifier;

use super::admin_common::{Refusal, once};
use super::admin_principal::AdminPrincipal;
use super::route_limits::LimitedRoute;
use super::session::{NodesApprove, RequireAdmin, WebSession};
use super::terminal::node_logins;

pub(crate) const DEFAULT_RESOURCE_PAGE: usize = 100;
pub(crate) const MAX_RESOURCE_PAGE: usize = 500;
pub(crate) const MAX_SCANNED_NODES: u32 = 10_000;
pub(crate) const MAX_SCANNED_SERVICES: u32 = 20_000;
const MAX_PREFIX_CHARS: usize = 128;
const MAX_LABEL_FILTERS: usize = 16;
const REVOCATION_BATCH: usize = 500;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum Kind {
    Server,
    Kubernetes,
    Postgres,
    Tcp,
}

impl Kind {
    const fn as_str(self) -> &'static str {
        match self {
            Kind::Server => "server",
            Kind::Kubernetes => "kubernetes",
            Kind::Postgres => "postgres",
            Kind::Tcp => "tcp",
        }
    }

    fn parse(value: &str) -> Option<Kind> {
        match value {
            "server" => Some(Kind::Server),
            "kubernetes" => Some(Kind::Kubernetes),
            "postgres" => Some(Kind::Postgres),
            "tcp" => Some(Kind::Tcp),
            _ => None,
        }
    }

    const fn of(kind: ServiceKind) -> Kind {
        match kind {
            ServiceKind::Kubernetes => Kind::Kubernetes,
            ServiceKind::Postgres => Kind::Postgres,
            ServiceKind::Tcp => Kind::Tcp,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Shown {
    Connected,
    Offline,
    Pending,
    Removed,
    Rejected,
    ChangeRejected,
}

impl Shown {
    const fn as_str(self) -> &'static str {
        match self {
            Shown::Connected => "connected",
            Shown::Offline => "offline",
            Shown::Pending => "pending",
            Shown::Removed => "removed",
            Shown::Rejected => "rejected",
            Shown::ChangeRejected => "change_rejected",
        }
    }

    fn parse(value: &str) -> Option<Shown> {
        match value {
            "connected" => Some(Shown::Connected),
            "offline" => Some(Shown::Offline),
            "pending" => Some(Shown::Pending),
            "removed" => Some(Shown::Removed),
            "rejected" => Some(Shown::Rejected),
            "change_rejected" => Some(Shown::ChangeRejected),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct SortKey {
    name: String,
    kind: Kind,
    id: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ListQuery {
    kind: Option<Kind>,
    state: Option<Shown>,
    prefix: Option<String>,
    labels: Vec<(String, String)>,
    after: Option<SortKey>,
    limit: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(untagged)]
enum Connect {
    Server {
        logins: Vec<String>,
    },
    Database {
        db_users: Vec<String>,
        db_names: Vec<String>,
    },
    Kubernetes {
        kube_groups: Vec<String>,
    },
    Tcp {},
}

#[derive(Debug, Serialize)]
struct HostBody {
    id: String,
    name: String,
}

#[derive(Debug, Serialize)]
struct AdminFields {
    id: String,
    revoked: bool,
    host: Option<HostBody>,
    hostname: Option<String>,
    address_hint: Option<String>,
    last_seen_at: Option<i64>,
    flags: Vec<&'static str>,
    in_sync: Option<bool>,
    rejection_id: Option<String>,
}

#[derive(Debug, Serialize)]
struct RowBody {
    kind: &'static str,
    name: String,
    labels: BTreeMap<String, String>,
    state: &'static str,
    connect: Option<Connect>,
    #[serde(flatten)]
    admin: Option<AdminFields>,
}

#[derive(Debug)]
struct Row {
    key: SortKey,
    state: Shown,
    body: RowBody,
}

#[derive(Debug, Default, PartialEq, Eq, Serialize)]
struct Counts {
    all: usize,
    server: usize,
    kubernetes: usize,
    postgres: usize,
    tcp: usize,
}

impl Counts {
    fn add(&mut self, kind: Kind) {
        self.all += 1;
        match kind {
            Kind::Server => self.server += 1,
            Kind::Kubernetes => self.kubernetes += 1,
            Kind::Postgres => self.postgres += 1,
            Kind::Tcp => self.tcp += 1,
        }
    }
}

#[derive(Serialize)]
struct ListBody {
    resources: Vec<RowBody>,
    counts: Counts,
    next: Option<String>,
    truncated: bool,
}

#[derive(Serialize)]
struct PendingBody {
    enrolments: i64,
    services: i64,
}

struct Inventory {
    nodes: Vec<Node>,
    services: Vec<Service>,
    rejections: Vec<ServiceRejection>,
    revoked: BTreeSet<String>,
    last_seen: BTreeMap<String, i64>,
    truncated: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Reach {
    CallerRoles,
    Withheld,
}

#[derive(Default)]
struct Reached {
    connect: Option<Connect>,
    not_reached: bool,
}

struct Viewer<'a> {
    control: &'a Control,
    policy: &'a PolicySet,
    identity: &'a Identity,
    reach: Reach,
    now: i64,
}

impl Viewer<'_> {
    fn reached(&self, usable: bool, connect: impl FnOnce() -> Option<Connect>) -> Reached {
        let connect = match self.reach {
            Reach::CallerRoles if usable => connect(),
            Reach::CallerRoles | Reach::Withheld => return Reached::default(),
        };
        Reached {
            not_reached: connect.is_none(),
            connect,
        }
    }

    fn connected_since(&self, node: &Node) -> Option<std::time::SystemTime> {
        match node.state {
            NodeState::Active => self.control.presence.connected_since(&node.id),
            NodeState::Removed => None,
        }
    }

    fn server_connect(&self, node: &Node) -> Option<Connect> {
        let logins = node_logins(self.policy, self.identity, node).logins;
        (!logins.is_empty()).then_some(Connect::Server { logins })
    }

    fn service_connect(&self, service: &Service) -> Option<Connect> {
        let resource = ResourceInfo {
            name: service.name.clone(),
            labels: service.labels.clone(),
        };
        match service.kind {
            ServiceKind::Postgres => {
                self.policy
                    .database_reach(self.identity, &resource)
                    .map(|reach| Connect::Database {
                        db_users: reach.users,
                        db_names: reach.names,
                    })
            }
            ServiceKind::Kubernetes => {
                let decision = self.policy.authorize_kube(self.identity, &resource);
                decision.allowed.then_some(Connect::Kubernetes {
                    kube_groups: decision.groups,
                })
            }
            ServiceKind::Tcp => self
                .policy
                .authorize_tcp(self.identity, &resource)
                .allowed
                .then_some(Connect::Tcp {}),
        }
    }
}

fn shown_for_presence(connected: bool) -> Shown {
    if connected {
        Shown::Connected
    } else {
        Shown::Offline
    }
}

fn person_rows(viewer: &Viewer<'_>, inventory: &Inventory) -> Vec<Row> {
    let usable: BTreeMap<&str, &Node> = inventory
        .nodes
        .iter()
        .filter(|node| node.state == NodeState::Active && !inventory.revoked.contains(&node.id))
        .map(|node| (node.id.as_str(), node))
        .collect();
    let mut rows = Vec::new();
    for node in usable.values().filter(|node| node.ssh_enabled) {
        let Some(connect) = viewer.server_connect(node) else {
            continue;
        };
        let state = shown_for_presence(viewer.connected_since(node).is_some());
        rows.push(Row {
            key: SortKey {
                name: node.name.clone(),
                kind: Kind::Server,
                id: String::new(),
            },
            state,
            body: RowBody {
                kind: Kind::Server.as_str(),
                name: node.name.clone(),
                labels: node.labels.clone(),
                state: state.as_str(),
                connect: Some(connect),
                admin: None,
            },
        });
    }
    let mut listed: BTreeSet<(Kind, &str)> = BTreeSet::new();
    for service in &inventory.services {
        if service.state != ServiceState::Approved || !service.announced {
            continue;
        }
        let Some(host) = usable.get(service.node_id.as_str()) else {
            continue;
        };
        let kind = Kind::of(service.kind);
        if listed.contains(&(kind, service.name.as_str())) {
            continue;
        }
        let Some(connect) = viewer.service_connect(service) else {
            continue;
        };
        listed.insert((kind, service.name.as_str()));
        let state = shown_for_presence(viewer.connected_since(host).is_some());
        rows.push(Row {
            key: SortKey {
                name: service.name.clone(),
                kind,
                id: String::new(),
            },
            state,
            body: RowBody {
                kind: kind.as_str(),
                name: service.name.clone(),
                labels: service.labels.clone(),
                state: state.as_str(),
                connect: Some(connect),
                admin: None,
            },
        });
    }
    rows
}

#[derive(Default)]
struct Slot<'a> {
    approved: Option<&'a Service>,
    pending: Option<&'a Service>,
    removed: Option<&'a Service>,
    rejection: Option<&'a ServiceRejection>,
}

fn admin_node_row(viewer: &Viewer<'_>, inventory: &Inventory, node: &Node) -> Row {
    let revoked = inventory.revoked.contains(&node.id);
    let connected_at = viewer.connected_since(node);
    let state = match node.state {
        NodeState::Removed => Shown::Removed,
        NodeState::Active => shown_for_presence(connected_at.is_some()),
    };
    let usable = node.state == NodeState::Active && !revoked && node.ssh_enabled;
    let reached = viewer.reached(usable, || viewer.server_connect(node));
    let mut flags = Vec::new();
    if !node.ssh_enabled {
        flags.push("no_ssh");
    }
    if connected_at.is_some()
        && viewer
            .control
            .host_accounts
            .capabilities
            .creates_accounts(&node.id, connected_at)
    {
        flags.push("creates_accounts");
    }
    if reached.not_reached {
        flags.push("not_reached");
    }
    let last_seen_at = if connected_at.is_some() {
        Some(viewer.now)
    } else {
        inventory.last_seen.get(&node.id).copied()
    };
    Row {
        key: SortKey {
            name: node.name.clone(),
            kind: Kind::Server,
            id: node.id.clone(),
        },
        state,
        body: RowBody {
            kind: Kind::Server.as_str(),
            name: node.name.clone(),
            labels: node.labels.clone(),
            state: state.as_str(),
            connect: reached.connect,
            admin: Some(AdminFields {
                id: node.id.clone(),
                revoked,
                host: None,
                hostname: Some(node.hostname.clone()),
                address_hint: None,
                last_seen_at,
                flags,
                in_sync: None,
                rejection_id: None,
            }),
        },
    }
}

fn admin_service_row(
    viewer: &Viewer<'_>,
    inventory: &Inventory,
    host: &Node,
    slot: &Slot<'_>,
    taken_elsewhere: bool,
) -> Option<Row> {
    let primary = slot.approved.or(slot.pending).or(slot.removed)?;
    let revoked = inventory.revoked.contains(&host.id);
    let connected_at = viewer.connected_since(host);
    let host_active = host.state == NodeState::Active;
    let change_rejected = slot
        .rejection
        .filter(|_| primary.state == ServiceState::Approved && !primary.in_sync)
        .filter(|_| slot.pending.is_none());
    let state = match primary.state {
        _ if !host_active => Shown::Removed,
        ServiceState::Removed => Shown::Removed,
        ServiceState::Pending => Shown::Pending,
        ServiceState::Approved if change_rejected.is_some() => Shown::ChangeRejected,
        ServiceState::Approved => shown_for_presence(connected_at.is_some() && primary.announced),
    };
    let usable = host_active && !revoked && primary.state == ServiceState::Approved;
    let reached = viewer.reached(usable, || viewer.service_connect(primary));
    let mut flags = Vec::new();
    if primary.state == ServiceState::Approved && slot.pending.is_some() {
        flags.push("change_waiting");
    }
    if primary.state == ServiceState::Pending && taken_elsewhere {
        flags.push("name_taken");
    }
    if primary.state == ServiceState::Approved && !primary.announced {
        flags.push("withdrawn");
    }
    if reached.not_reached {
        flags.push("not_reached");
    }
    let last_seen_at = if state == Shown::Connected {
        Some(viewer.now)
    } else if primary.announced {
        inventory.last_seen.get(&host.id).copied()
    } else {
        Some(primary.last_seen_at)
    };
    let kind = Kind::of(primary.kind);
    Some(Row {
        key: SortKey {
            name: primary.name.clone(),
            kind,
            id: primary.id.clone(),
        },
        state,
        body: RowBody {
            kind: kind.as_str(),
            name: primary.name.clone(),
            labels: primary.labels.clone(),
            state: state.as_str(),
            connect: reached.connect,
            admin: Some(AdminFields {
                id: primary.id.clone(),
                revoked,
                host: Some(HostBody {
                    id: host.id.clone(),
                    name: host.name.clone(),
                }),
                hostname: None,
                address_hint: primary.address_hint.clone(),
                last_seen_at,
                flags,
                in_sync: Some(primary.in_sync),
                rejection_id: change_rejected.map(|rejection| rejection.id.clone()),
            }),
        },
    })
}

fn admin_rejected_row(inventory: &Inventory, host: &Node, rejection: &ServiceRejection) -> Row {
    let kind = Kind::of(rejection.kind);
    Row {
        key: SortKey {
            name: rejection.name.clone(),
            kind,
            id: rejection.id.clone(),
        },
        state: Shown::Rejected,
        body: RowBody {
            kind: kind.as_str(),
            name: rejection.name.clone(),
            labels: rejection.labels.clone(),
            state: Shown::Rejected.as_str(),
            connect: None,
            admin: Some(AdminFields {
                id: rejection.id.clone(),
                revoked: inventory.revoked.contains(&host.id),
                host: Some(HostBody {
                    id: host.id.clone(),
                    name: host.name.clone(),
                }),
                hostname: None,
                address_hint: rejection.address_hint.clone(),
                last_seen_at: Some(rejection.last_announced_at),
                flags: Vec::new(),
                in_sync: None,
                rejection_id: Some(rejection.id.clone()),
            }),
        },
    }
}

fn admin_rows(viewer: &Viewer<'_>, inventory: &Inventory) -> Vec<Row> {
    let nodes: BTreeMap<&str, &Node> = inventory
        .nodes
        .iter()
        .map(|node| (node.id.as_str(), node))
        .collect();
    let mut rows: Vec<Row> = inventory
        .nodes
        .iter()
        .map(|node| admin_node_row(viewer, inventory, node))
        .collect();
    let mut slots: BTreeMap<(&str, ServiceKind, &str), Slot<'_>> = BTreeMap::new();
    let mut holders: BTreeMap<(ServiceKind, &str), BTreeSet<&str>> = BTreeMap::new();
    for service in &inventory.services {
        let slot = slots
            .entry((
                service.node_id.as_str(),
                service.kind,
                service.name.as_str(),
            ))
            .or_default();
        match service.state {
            ServiceState::Approved => {
                slot.approved = Some(service);
                if nodes
                    .get(service.node_id.as_str())
                    .is_some_and(|node| node.state == NodeState::Active)
                {
                    holders
                        .entry((service.kind, service.name.as_str()))
                        .or_default()
                        .insert(service.node_id.as_str());
                }
            }
            ServiceState::Pending => slot.pending = Some(service),
            ServiceState::Removed => {
                if slot
                    .removed
                    .is_none_or(|kept| kept.revision < service.revision)
                {
                    slot.removed = Some(service);
                }
            }
        }
    }
    for rejection in &inventory.rejections {
        if let Some(host) = nodes.get(rejection.node_id.as_str()) {
            rows.push(admin_rejected_row(inventory, host, rejection));
        }
        slots
            .entry((
                rejection.node_id.as_str(),
                rejection.kind,
                rejection.name.as_str(),
            ))
            .or_default()
            .rejection = Some(rejection);
    }
    for ((node_id, kind, name), slot) in &slots {
        let Some(host) = nodes.get(node_id) else {
            continue;
        };
        let taken_elsewhere = holders
            .get(&(*kind, *name))
            .is_some_and(|holding| holding.iter().any(|holder| holder != node_id));
        if let Some(row) = admin_service_row(viewer, inventory, host, slot, taken_elsewhere) {
            rows.push(row);
        }
    }
    rows
}

fn matches(row: &Row, query: &ListQuery) -> bool {
    query
        .prefix
        .as_deref()
        .is_none_or(|prefix| row.key.name.starts_with(prefix))
        && query
            .labels
            .iter()
            .all(|(key, value)| row.body.labels.get(key) == Some(value))
        && query.state.is_none_or(|state| state == row.state)
}

fn page(mut rows: Vec<Row>, query: &ListQuery) -> (Vec<RowBody>, Counts, Option<String>) {
    rows.retain(|row| matches(row, query));
    let mut counts = Counts::default();
    for row in &rows {
        counts.add(row.key.kind);
    }
    rows.retain(|row| query.kind.is_none_or(|kind| kind == row.key.kind));
    rows.sort_by(|left, right| left.key.cmp(&right.key));
    let mut remaining = rows
        .into_iter()
        .skip_while(|row| query.after.as_ref().is_some_and(|after| row.key <= *after))
        .peekable();
    let mut taken = Vec::new();
    let mut last = None;
    while taken.len() < query.limit {
        let Some(row) = remaining.next() else {
            break;
        };
        last = Some(row.key);
        taken.push(row.body);
    }
    let next = if remaining.peek().is_some() {
        last.as_ref().map(cursor_text)
    } else {
        None
    };
    (taken, counts, next)
}

async fn revoked_nodes(control: &Control, nodes: &[Node]) -> Result<BTreeSet<String>, StoreError> {
    let ids: Vec<String> = nodes.iter().map(|node| node.id.clone()).collect();
    let mut revoked = BTreeSet::new();
    for chunk in ids.chunks(REVOCATION_BATCH) {
        revoked.extend(
            control
                .store
                .revocations()
                .revoked_among(RevocationKind::Node, chunk)
                .await?,
        );
    }
    Ok(revoked)
}

pub(crate) struct ScanCaps {
    nodes: AtomicU32,
    services: AtomicU32,
}

impl Default for ScanCaps {
    fn default() -> Self {
        ScanCaps {
            nodes: AtomicU32::new(MAX_SCANNED_NODES),
            services: AtomicU32::new(MAX_SCANNED_SERVICES),
        }
    }
}

impl ScanCaps {
    #[cfg(feature = "test-support")]
    pub(crate) fn set(&self, nodes: u32, services: u32) {
        self.nodes.store(nodes.max(1), Ordering::Relaxed);
        self.services.store(services.max(1), Ordering::Relaxed);
    }

    fn nodes(&self) -> u32 {
        self.nodes.load(Ordering::Relaxed)
    }

    fn services(&self) -> u32 {
        self.services.load(Ordering::Relaxed)
    }
}

async fn scan_nodes(
    control: &Control,
    state: NodeState,
    truncated: &mut bool,
) -> Result<Vec<Node>, StoreError> {
    let cap = control.web.resource_scan.nodes();
    let mut nodes = control
        .store
        .nodes()
        .of_state(state, cap.saturating_add(1))
        .await?;
    if nodes.len() > cap as usize {
        nodes.truncate(cap as usize);
        *truncated = true;
    }
    Ok(nodes)
}

async fn load(control: &Control, admin: bool, removed: bool) -> Result<Inventory, StoreError> {
    let mut truncated = false;
    let mut nodes = scan_nodes(control, NodeState::Active, &mut truncated).await?;
    if admin && removed {
        nodes.extend(scan_nodes(control, NodeState::Removed, &mut truncated).await?);
    }
    let states: &[ServiceState] = match (admin, removed) {
        (false, _) => &[ServiceState::Approved],
        (true, false) => &[ServiceState::Pending, ServiceState::Approved],
        (true, true) => &[
            ServiceState::Pending,
            ServiceState::Approved,
            ServiceState::Removed,
        ],
    };
    let service_cap = control.web.resource_scan.services();
    let mut services = control
        .store
        .services()
        .of_states(states, service_cap.saturating_add(1))
        .await?;
    if services.len() > service_cap as usize {
        services.truncate(service_cap as usize);
        truncated = true;
    }
    let rejections = if admin {
        let mut rejections = control
            .store
            .services()
            .current_rejections(service_cap.saturating_add(1))
            .await?;
        if rejections.len() > service_cap as usize {
            rejections.truncate(service_cap as usize);
            truncated = true;
        }
        rejections
    } else {
        Vec::new()
    };
    let revoked = revoked_nodes(control, &nodes).await?;
    let last_seen = if admin {
        let ids: Vec<String> = nodes.iter().map(|node| node.id.clone()).collect();
        control.store.nodes().last_seen_among(&ids).await?
    } else {
        BTreeMap::new()
    };
    Ok(Inventory {
        nodes,
        services,
        rejections,
        revoked,
        last_seen,
        truncated,
    })
}

struct Listing {
    control: Control,
    policy: Arc<PolicySet>,
    identity: Identity,
    reach: Reach,
    query: ListQuery,
    now: i64,
}

impl Listing {
    fn new(control: Control, user: &User, reach: Reach, query: ListQuery) -> Option<Listing> {
        let Some(now) = control.now() else {
            tracing::error!(target: "jaunt::control", "the clock is before the unix epoch");
            return None;
        };
        let policy = control.policy_snapshot();
        Some(Listing {
            control,
            policy,
            identity: policy_identity(user),
            reach,
            query,
            now: now.secs,
        })
    }
}

pub(crate) async fn list(
    State(control): State<Control>,
    session: WebSession,
    uri: Uri,
) -> Response {
    let principal = AdminPrincipal::WebSession(session);
    if let Err(limited) =
        control
            .web
            .route_limits
            .admit(&control, LimitedRoute::Resources, &principal.actor())
    {
        return limited.into_response();
    }
    let query = match list_query(uri.query()) {
        Ok(query) => query,
        Err(refusal) => return refusal.into_response(),
    };
    let Some(listing) = Listing::new(control, principal.user(), Reach::CallerRoles, query) else {
        return server_error();
    };
    if listing
        .policy
        .admin_can(&listing.identity, AdminPermission::NodesApprove)
    {
        administrator_list(listing).await
    } else {
        person_list(listing).await
    }
}

pub(crate) async fn admin_list(
    State(control): State<Control>,
    admin: RequireAdmin<NodesApprove>,
    uri: Uri,
) -> Response {
    if let Err(limited) = control.web.route_limits.admit(
        &control,
        LimitedRoute::AdminResources,
        &admin.principal.actor(),
    ) {
        return limited.into_response();
    }
    let query = match list_query(uri.query()) {
        Ok(query) => query,
        Err(refusal) => return refusal.into_response(),
    };
    let reach = match &admin.principal {
        AdminPrincipal::WebSession(_) | AdminPrincipal::SignedRequest(_) => Reach::CallerRoles,
        AdminPrincipal::Token(_) => Reach::Withheld,
    };
    let Some(listing) = Listing::new(control, admin.principal.user(), reach, query) else {
        return server_error();
    };
    administrator_list(listing).await
}

async fn administrator_list(listing: Listing) -> Response {
    let removed = listing.query.state == Some(Shown::Removed);
    match load(&listing.control, true, removed).await {
        Ok(inventory) => respond(listing, inventory, admin_rows).await,
        Err(err) => load_failed(&err),
    }
}

async fn person_list(listing: Listing) -> Response {
    match load(&listing.control, false, false).await {
        Ok(inventory) => respond(listing, inventory, person_rows).await,
        Err(err) => load_failed(&err),
    }
}

fn load_failed(err: &StoreError) -> Response {
    tracing::error!(target: "jaunt::control", error = %err, "listing the resources failed");
    server_error()
}

async fn respond(
    listing: Listing,
    inventory: Inventory,
    rows: fn(&Viewer<'_>, &Inventory) -> Vec<Row>,
) -> Response {
    let built = tokio::task::spawn_blocking(move || {
        let viewer = Viewer {
            control: &listing.control,
            policy: &listing.policy,
            identity: &listing.identity,
            reach: listing.reach,
            now: listing.now,
        };
        let (resources, counts, next) = page(rows(&viewer, &inventory), &listing.query);
        ListBody {
            resources,
            counts,
            next,
            truncated: inventory.truncated,
        }
    })
    .await;
    match built {
        Ok(body) => json_response(StatusCode::OK, &body),
        Err(err) => {
            tracing::error!(target: "jaunt::control", error = %err, "building the resource list stopped");
            server_error()
        }
    }
}

pub(crate) async fn pending(
    State(control): State<Control>,
    admin: RequireAdmin<NodesApprove>,
) -> Response {
    if let Err(limited) =
        control
            .web
            .route_limits
            .admit(&control, LimitedRoute::Pending, &admin.principal.actor())
    {
        return limited.into_response();
    }
    let Some(now) = control.now() else {
        tracing::error!(target: "jaunt::control", "the clock is before the unix epoch");
        return server_error();
    };
    let counted = async {
        Ok::<_, StoreError>(PendingBody {
            enrolments: control.store.enrollments().count_pending(now.secs).await?,
            services: control.store.services().count_pending().await?,
        })
    }
    .await;
    match counted {
        Ok(body) => json_response(StatusCode::OK, &body),
        Err(err) => {
            tracing::error!(target: "jaunt::control", error = %err, "counting the pending approvals failed");
            server_error()
        }
    }
}

fn list_query(query: Option<&str>) -> Result<ListQuery, Refusal> {
    let mut kind = None;
    let mut state = None;
    let mut prefix = None;
    let mut after = None;
    let mut limit = None;
    let mut labels = Vec::new();
    for (key, value) in form_urlencoded::parse(query.unwrap_or_default().as_bytes()) {
        match key.as_ref() {
            "kind" => once(
                &mut kind,
                Kind::parse(&value).ok_or(Refusal::Invalid("invalid_kind"))?,
            )?,
            "state" => once(
                &mut state,
                Shown::parse(&value).ok_or(Refusal::Invalid("invalid_state"))?,
            )?,
            "q" => once(&mut prefix, name_prefix(&value)?)?,
            "limit" => once(&mut limit, page_limit(&value)?)?,
            "cursor" => once(&mut after, parse_cursor(&value).ok_or(Refusal::Malformed)?)?,
            "label" => {
                if labels.len() >= MAX_LABEL_FILTERS {
                    return Err(Refusal::Invalid("invalid_label"));
                }
                labels.push(label_filter(&value)?);
            }
            _ => return Err(Refusal::Malformed),
        }
    }
    Ok(ListQuery {
        kind,
        state,
        prefix,
        labels,
        after,
        limit: limit.unwrap_or(DEFAULT_RESOURCE_PAGE),
    })
}

fn page_limit(value: &str) -> Result<usize, Refusal> {
    let limit = value.parse::<usize>().map_err(|_| Refusal::Malformed)?;
    if limit == 0 || limit > MAX_RESOURCE_PAGE {
        return Err(Refusal::Invalid("invalid_limit"));
    }
    Ok(limit)
}

fn name_prefix(value: &str) -> Result<String, Refusal> {
    if value.is_empty()
        || value.chars().count() > MAX_PREFIX_CHARS
        || value.chars().any(char::is_control)
    {
        return Err(Refusal::Invalid("invalid_prefix"));
    }
    Ok(value.to_owned())
}

fn label_filter(value: &str) -> Result<(String, String), Refusal> {
    let (key, wanted) = value
        .split_once(':')
        .ok_or(Refusal::Invalid("invalid_label"))?;
    Labels::stored(BTreeMap::from([(key.to_owned(), wanted.to_owned())]))
        .map_err(|_| Refusal::Invalid("invalid_label"))?;
    Ok((key.to_owned(), wanted.to_owned()))
}

fn cursor_text(key: &SortKey) -> String {
    format!(
        "{}.{}.{}",
        URL_SAFE_NO_PAD.encode(&key.name),
        key.kind.as_str(),
        key.id
    )
}

fn parse_cursor(text: &str) -> Option<SortKey> {
    let mut parts = text.splitn(3, '.');
    let name = String::from_utf8(URL_SAFE_NO_PAD.decode(parts.next()?).ok()?).ok()?;
    let kind = Kind::parse(parts.next()?)?;
    let id = parts.next()?;
    let valid = !name.is_empty() && (id.is_empty() || is_identifier(id));
    valid.then(|| SortKey {
        name,
        kind,
        id: id.to_owned(),
    })
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::{
        Counts, Kind, ListQuery, Refusal, Row, RowBody, Shown, SortKey, cursor_text, list_query,
        page, parse_cursor,
    };

    fn row(name: &str, kind: Kind, id: &str, state: Shown, env: &str) -> Row {
        Row {
            key: SortKey {
                name: name.to_owned(),
                kind,
                id: id.to_owned(),
            },
            state,
            body: RowBody {
                kind: kind.as_str(),
                name: name.to_owned(),
                labels: BTreeMap::from([("env".to_owned(), env.to_owned())]),
                state: state.as_str(),
                connect: None,
                admin: None,
            },
        }
    }

    fn inventory() -> Vec<Row> {
        vec![
            row("web-02", Kind::Server, "b", Shown::Offline, "prod"),
            row("lk", Kind::Postgres, "c", Shown::Connected, "prod"),
            row("lk", Kind::Tcp, "d", Shown::Pending, "dev"),
            row("web-01", Kind::Server, "a", Shown::Connected, "prod"),
            row("grafana", Kind::Tcp, "e", Shown::Connected, "prod"),
        ]
    }

    fn names(bodies: &[RowBody]) -> Vec<String> {
        bodies
            .iter()
            .map(|body| format!("{}/{}", body.kind, body.name))
            .collect()
    }

    #[test]
    fn a_page_is_sorted_by_name_and_kind_counts_ignore_the_kind_filter_and_the_cursor_resumes() {
        let mut query = list_query(Some("limit=2")).unwrap();
        let (first, counts, next) = page(inventory(), &query);
        assert_eq!(names(&first), ["tcp/grafana", "postgres/lk"]);
        assert_eq!(
            counts,
            Counts {
                all: 5,
                server: 2,
                kubernetes: 0,
                postgres: 1,
                tcp: 2
            }
        );
        query.after = parse_cursor(&next.unwrap());
        let (second, _, next) = page(inventory(), &query);
        assert_eq!(names(&second), ["tcp/lk", "server/web-01"]);
        query.after = parse_cursor(&next.unwrap());
        let (third, _, next) = page(inventory(), &query);
        assert_eq!(names(&third), ["server/web-02"]);
        assert_eq!(next, None);

        let filtered = list_query(Some("kind=server&label=env:prod&state=connected")).unwrap();
        let (rows, counts, _) = page(inventory(), &filtered);
        assert_eq!(names(&rows), ["server/web-01"]);
        assert_eq!(
            (counts.all, counts.server, counts.postgres, counts.tcp),
            (3, 1, 1, 1)
        );
        let (rows, _, _) = page(inventory(), &list_query(Some("q=web")).unwrap());
        assert_eq!(names(&rows), ["server/web-01", "server/web-02"]);
        let (rows, counts, _) = page(inventory(), &list_query(Some("label=env:dev")).unwrap());
        assert_eq!(names(&rows), ["tcp/lk"]);
        assert_eq!(counts.all, 1);
        let (rows, _, _) = page(inventory(), &list_query(Some("label=env:prod")).unwrap());
        assert!(!names(&rows).contains(&"tcp/lk".to_owned()));
    }

    #[test]
    fn the_name_filter_is_a_prefix_and_not_a_substring() {
        let rows = vec![
            row("prod-web", Kind::Server, "a", Shown::Connected, "prod"),
            row("web-01", Kind::Server, "b", Shown::Connected, "prod"),
            row("webhooks", Kind::Tcp, "c", Shown::Connected, "prod"),
        ];
        let (found, counts, _) = page(rows, &list_query(Some("q=web")).unwrap());
        assert_eq!(names(&found), ["server/web-01", "tcp/webhooks"]);
        assert_eq!(counts.all, 2);
    }

    #[test]
    fn resource_queries_are_parsed_strictly() {
        let key = SortKey {
            name: "web.01".to_owned(),
            kind: Kind::Postgres,
            id: "67e55044-10b1-426f-9247-bb680e5fe0c8".to_owned(),
        };
        assert_eq!(parse_cursor(&cursor_text(&key)), Some(key.clone()));
        let anonymous = SortKey {
            id: String::new(),
            ..key
        };
        assert_eq!(parse_cursor(&cursor_text(&anonymous)), Some(anonymous));
        let parsed: ListQuery =
            list_query(Some("kind=tcp&state=pending&q=gr&label=team:ops&limit=500")).unwrap();
        assert_eq!(
            (parsed.kind, parsed.state, parsed.limit),
            (Some(Kind::Tcp), Some(Shown::Pending), 500)
        );
        assert_eq!(list_query(None).unwrap().limit, 100);
        for (query, refusal) in [
            ("kind=node", Refusal::Invalid("invalid_kind")),
            ("state=active", Refusal::Invalid("invalid_state")),
            ("limit=0", Refusal::Invalid("invalid_limit")),
            ("limit=501", Refusal::Invalid("invalid_limit")),
            ("q=", Refusal::Invalid("invalid_prefix")),
            ("label=env", Refusal::Invalid("invalid_label")),
            ("kind=tcp&kind=tcp", Refusal::Malformed),
            ("cursor=bm8.server.a/b", Refusal::Malformed),
            ("cursor=bm8.nodes.", Refusal::Malformed),
            ("other=1", Refusal::Malformed),
        ] {
            assert_eq!(list_query(Some(query)), Err(refusal), "{query}");
        }
        let many = (0..17)
            .map(|index| format!("label=k{index}:v"))
            .collect::<Vec<_>>()
            .join("&");
        assert_eq!(
            list_query(Some(&many)),
            Err(Refusal::Invalid("invalid_label"))
        );
    }
}
