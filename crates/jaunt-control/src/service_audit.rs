use jaunt_store::{Labels, RevisionChange, Service, ServiceChange, ServiceRejection};

fn labels_text(labels: &Labels) -> String {
    labels
        .iter()
        .map(|(key, value)| format!("{key}={value}"))
        .collect::<Vec<_>>()
        .join(",")
}

pub(crate) fn ssh_changed(node_id: &str, ssh_enabled: bool) {
    tracing::info!(
        target: "jaunt::audit",
        event = "node.ssh_changed",
        node_id,
        ssh_enabled
    );
}

pub(crate) fn announce_refused(node_id: &str, reason: &'static str) {
    tracing::info!(
        target: "jaunt::audit",
        event = "service.announce_refused",
        node_id,
        reason
    );
}

pub(crate) fn changed(change: &ServiceChange) {
    match change {
        ServiceChange::Requested { service, change } => requested(service, *change),
        ServiceChange::PreApproved {
            service,
            approved_by,
        } => approved(service, approved_by, false, None),
        ServiceChange::Superseded(service) => tracing::info!(
            target: "jaunt::audit",
            event = "service.superseded",
            node_id = service.node_id.as_str(),
            service_id = service.id.as_str(),
            kind = service.kind.as_str(),
            name = service.name.as_str(),
            revision = service.revision
        ),
        ServiceChange::Withdrawn(service) => tracing::info!(
            target: "jaunt::audit",
            event = "service.withdrawn",
            node_id = service.node_id.as_str(),
            service_id = service.id.as_str(),
            kind = service.kind.as_str(),
            name = service.name.as_str(),
            revision = service.revision,
            state = service.state.as_str()
        ),
        ServiceChange::Reannounced(service) => tracing::info!(
            target: "jaunt::audit",
            event = "service.reannounced",
            node_id = service.node_id.as_str(),
            service_id = service.id.as_str(),
            kind = service.kind.as_str(),
            name = service.name.as_str(),
            revision = service.revision,
            state = service.state.as_str()
        ),
        ServiceChange::OutOfSync(service) => tracing::info!(
            target: "jaunt::audit",
            event = "service.out_of_sync",
            node_id = service.node_id.as_str(),
            service_id = service.id.as_str(),
            kind = service.kind.as_str(),
            name = service.name.as_str(),
            revision = service.revision
        ),
        ServiceChange::InSync(service) => tracing::info!(
            target: "jaunt::audit",
            event = "service.in_sync",
            node_id = service.node_id.as_str(),
            service_id = service.id.as_str(),
            kind = service.kind.as_str(),
            name = service.name.as_str(),
            revision = service.revision
        ),
    }
}

pub(crate) fn requested(service: &Service, change: RevisionChange) {
    let labels = labels_text(&service.announced_labels);
    tracing::info!(
        target: "jaunt::audit",
        event = "service.requested",
        node_id = service.node_id.as_str(),
        service_id = service.id.as_str(),
        kind = service.kind.as_str(),
        name = service.name.as_str(),
        revision = service.revision,
        labels = labels.as_str(),
        change = change.as_str()
    );
}

pub(crate) fn approved(
    service: &Service,
    approved_by: &str,
    overridden: bool,
    replaced: Option<&Service>,
) {
    let labels = labels_text(&service.labels);
    tracing::info!(
        target: "jaunt::audit",
        event = "service.approved",
        node_id = service.node_id.as_str(),
        approved_by,
        service_id = service.id.as_str(),
        kind = service.kind.as_str(),
        name = service.name.as_str(),
        revision = service.revision,
        labels = labels.as_str(),
        labels_overridden = overridden,
        replaced_id = replaced.map(|old| old.id.as_str()),
        address = service.address_hint.as_deref(),
        settings = service.settings.as_str()
    );
}

pub(crate) fn rejected(service: &Service, rejected_by: &str, rejection: &ServiceRejection) {
    tracing::info!(
        target: "jaunt::audit",
        event = "service.rejected",
        node_id = service.node_id.as_str(),
        rejected_by,
        service_id = service.id.as_str(),
        kind = service.kind.as_str(),
        name = service.name.as_str(),
        revision = service.revision,
        address = service.address_hint.as_deref(),
        settings = service.settings.as_str(),
        rejection_id = rejection.id.as_str(),
        fingerprint = rejection.fingerprint.as_str()
    );
}

pub(crate) fn rejection_evicted(rejection: &ServiceRejection, evicted_by: &str) {
    tracing::info!(
        target: "jaunt::audit",
        event = "service.rejection_evicted",
        node_id = rejection.node_id.as_str(),
        evicted_by,
        rejection_id = rejection.id.as_str(),
        kind = rejection.kind.as_str(),
        name = rejection.name.as_str(),
        fingerprint = rejection.fingerprint.as_str(),
        rejected_at = rejection.rejected_at
    );
}

pub(crate) fn rejection_forgotten(
    rejection: &ServiceRejection,
    forgotten_by: &str,
    requested: Option<&Service>,
) {
    tracing::info!(
        target: "jaunt::audit",
        event = "service.rejection_forgotten",
        node_id = rejection.node_id.as_str(),
        forgotten_by,
        rejection_id = rejection.id.as_str(),
        kind = rejection.kind.as_str(),
        name = rejection.name.as_str(),
        fingerprint = rejection.fingerprint.as_str(),
        requested = requested.map(|service| service.id.as_str())
    );
}

pub(crate) fn removed(service: &Service, removed_by: &str) {
    tracing::info!(
        target: "jaunt::audit",
        event = "service.removed",
        node_id = service.node_id.as_str(),
        removed_by,
        service_id = service.id.as_str(),
        kind = service.kind.as_str(),
        name = service.name.as_str(),
        revision = service.revision
    );
}
