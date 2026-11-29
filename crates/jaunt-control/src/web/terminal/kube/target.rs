use jaunt_kube::KubeUser;
use jaunt_proto::{is_kube_container_name, is_kube_namespace, is_kube_pod_name, is_kube_principal};
use jaunt_store::{ServiceKind, User};
use jaunt_tunnel::ServiceName;

use crate::control::Control;
use crate::identity::policy_identity;
use crate::service_route::resource_of;
use crate::web::terminal::tickets::Target;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct KubeTarget {
    pub(crate) cluster: String,
    pub(crate) namespace: String,
    pub(crate) pod: String,
    pub(crate) container: Option<String>,
    pub(crate) kube_user: Option<String>,
}

pub(crate) struct Named {
    pub(crate) cluster: String,
    pub(crate) namespace: String,
    pub(crate) pod: String,
    pub(crate) container: Option<String>,
    pub(crate) kube_user: Option<String>,
}

fn is_container(name: &str) -> bool {
    !name.is_empty() && is_kube_container_name(name)
}

fn is_kube_user(name: &str) -> bool {
    is_kube_principal(name) && KubeUser::new(name).is_ok()
}

impl KubeTarget {
    pub(crate) fn parse(named: Named) -> Option<KubeTarget> {
        let valid = ServiceName::new(&named.cluster).is_ok()
            && is_kube_namespace(&named.namespace)
            && is_kube_pod_name(&named.pod)
            && named.container.as_deref().is_none_or(is_container)
            && named.kube_user.as_deref().is_none_or(is_kube_user);
        valid.then_some(KubeTarget {
            cluster: named.cluster,
            namespace: named.namespace,
            pod: named.pod,
            container: named.container,
            kube_user: named.kube_user,
        })
    }

    pub(crate) fn ticket_target(&self) -> Target {
        Target::Kube {
            cluster: self.cluster.clone(),
            namespace: self.namespace.clone(),
            pod: self.pod.clone(),
            container: self.container.clone(),
            kube_user: self.kube_user.clone(),
        }
    }

    pub(crate) fn impersonated(&self) -> Option<KubeUser> {
        self.kube_user
            .as_deref()
            .and_then(|name| KubeUser::new(name).ok())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Reach {
    Allowed { node_id: String },
    Refused(&'static str),
}

pub(crate) struct StoreFailed;

pub(crate) fn chosen_user(asked: Option<&str>, allowed: &[String]) -> bool {
    match (asked, allowed) {
        (None, [_]) => true,
        (None, _) => false,
        (Some(name), users) => users.iter().any(|user| user == name),
    }
}

pub(crate) async fn reach(
    control: &Control,
    user: &User,
    target: &KubeTarget,
) -> Result<Reach, StoreFailed> {
    let candidates = control
        .store
        .services()
        .serving(ServiceKind::Kubernetes, &target.cluster)
        .await
        .map_err(|err| {
            tracing::error!(target: "jaunt::control", error = %err, "loading a cluster for a web kube terminal failed");
            StoreFailed
        })?;
    let chosen = candidates
        .iter()
        .find(|service| control.presence.connected_since(&service.node_id).is_some())
        .or_else(|| candidates.first());
    let Some(service) = chosen else {
        return Ok(Reach::Refused("cluster_gone"));
    };
    let policy = control.policy_snapshot();
    let decision = policy.authorize_kube(&policy_identity(user), &resource_of(service));
    if !decision.allowed {
        return Ok(Reach::Refused("denied"));
    }
    if !chosen_user(target.kube_user.as_deref(), &decision.users) {
        return Ok(Reach::Refused("kube_user"));
    }
    Ok(Reach::Allowed {
        node_id: service.node_id.clone(),
    })
}

#[cfg(test)]
mod tests {
    use super::{KubeTarget, Named, chosen_user};

    fn named(
        cluster: &str,
        namespace: &str,
        pod: &str,
        container: Option<&str>,
        user: Option<&str>,
    ) -> Named {
        Named {
            cluster: cluster.to_owned(),
            namespace: namespace.to_owned(),
            pod: pod.to_owned(),
            container: container.map(str::to_owned),
            kube_user: user.map(str::to_owned),
        }
    }

    #[test]
    fn only_names_of_the_kubernetes_grammar_make_a_target() {
        let long_pod = format!("{}.b", "a".repeat(251));
        for accepted in [
            named("prod-eu", "shop", "api-7c9d8f-x2kq", Some("app"), None),
            named("prod-eu", "shop", "api.v2", None, Some("alice@example.com")),
            named("prod-eu", "kube-system", &long_pod, None, Some("oidc:ops")),
        ] {
            assert!(KubeTarget::parse(accepted).is_some());
        }
        let too_long_pod = format!("{}.bc", "a".repeat(251));
        for refused in [
            named("Prod-EU", "shop", "api", None, None),
            named("prod.eu", "shop", "api", None, None),
            named("", "shop", "api", None, None),
            named("prod-eu", "Shop", "api", None, None),
            named("prod-eu", "shop.v2", "api", None, None),
            named("prod-eu", "", "api", None, None),
            named("prod-eu", "shop", "-api", None, None),
            named("prod-eu", "shop", "api/../x", None, None),
            named("prod-eu", "shop", &too_long_pod, None, None),
            named("prod-eu", "shop", "api", Some(""), None),
            named("prod-eu", "shop", "api", Some("App"), None),
            named("prod-eu", "shop", "api", Some("a.b"), None),
            named("prod-eu", "shop", "api", None, Some("")),
            named("prod-eu", "shop", "api", None, Some("-alice")),
            named("prod-eu", "shop", "api", None, Some("alice\r\nx-a: b")),
            named("prod-eu", "shop", "api", None, Some("<b>alice</b>")),
        ] {
            assert!(
                KubeTarget::parse(refused).is_none(),
                "a name outside the grammar made a target"
            );
        }
    }

    #[test]
    fn a_kube_user_is_the_named_allowed_one_or_the_only_one_the_policy_gives() {
        let one = ["view".to_owned()];
        let two = ["view".to_owned(), "edit".to_owned()];
        for (asked, allowed, expected) in [
            (None, &one[..], true),
            (None, &two[..], false),
            (None, &[][..], false),
            (Some("edit"), &two[..], true),
            (Some("view"), &one[..], true),
            (Some("admin"), &two[..], false),
            (Some("view"), &[][..], false),
        ] {
            assert_eq!(
                chosen_user(asked, allowed),
                expected,
                "{asked:?} {allowed:?}"
            );
        }
    }
}
