use std::time::Duration;

use axum::response::Response;
use jaunt_limits::{DEFAULT_CAPACITY, Decision, Rate, RateLimiter};

use crate::control::Control;
use crate::limits::too_many_requests;

pub(crate) const CHEAP_PER_MINUTE: u32 = 60;
pub(crate) const COSTLY_PER_MINUTE: u32 = 30;
const CHEAP: Rate = Rate::clamped(CHEAP_PER_MINUTE, CHEAP_PER_MINUTE);
const COSTLY: Rate = Rate::clamped(COSTLY_PER_MINUTE, COSTLY_PER_MINUTE);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum LimitedRoute {
    Resources,
    AdminResources,
    Pending,
    ServiceAccess,
    NodeAccess,
    AccessPreview,
    ServiceDetail,
    ServiceRevisions,
    ServiceRejections,
    ServiceRejectionForget,
    JoinTokenList,
    JoinTokenDetail,
    JoinTokenCreate,
    JoinTokenRevoke,
    AddConfig,
    AdminAddConfig,
    DbClientRoots,
}

impl LimitedRoute {
    const fn costly(self) -> bool {
        matches!(
            self,
            LimitedRoute::Resources
                | LimitedRoute::AdminResources
                | LimitedRoute::Pending
                | LimitedRoute::ServiceAccess
                | LimitedRoute::NodeAccess
                | LimitedRoute::AccessPreview
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Limited(Duration);

impl Limited {
    pub(crate) fn into_response(self) -> Response {
        too_many_requests(self.0)
    }
}

pub(crate) struct RouteLimits {
    cheap: RateLimiter<(LimitedRoute, String)>,
    costly: RateLimiter<(LimitedRoute, String)>,
}

impl Default for RouteLimits {
    fn default() -> Self {
        RouteLimits {
            cheap: RateLimiter::new(CHEAP, DEFAULT_CAPACITY),
            costly: RateLimiter::new(COSTLY, DEFAULT_CAPACITY),
        }
    }
}

impl RouteLimits {
    pub(crate) fn admit(
        &self,
        control: &Control,
        route: LimitedRoute,
        principal: &str,
    ) -> Result<(), Limited> {
        let limiter = if route.costly() {
            &self.costly
        } else {
            &self.cheap
        };
        match limiter.check(&(route, principal.to_owned()), control.tick()) {
            Decision::Allowed => Ok(()),
            Decision::Limited { retry_after } => Err(Limited(retry_after)),
        }
    }

    pub(crate) fn sweep(&self, now: Duration) {
        self.cheap.sweep(now);
        self.costly.sweep(now);
    }
}

#[cfg(test)]
mod tests {
    use super::{CHEAP, COSTLY, LimitedRoute};

    #[test]
    fn lists_and_previews_are_the_costly_routes_and_their_rates_are_fixed() {
        for route in [
            LimitedRoute::Resources,
            LimitedRoute::AdminResources,
            LimitedRoute::Pending,
            LimitedRoute::ServiceAccess,
            LimitedRoute::NodeAccess,
            LimitedRoute::AccessPreview,
        ] {
            assert!(route.costly(), "{route:?}");
        }
        for route in [
            LimitedRoute::ServiceDetail,
            LimitedRoute::ServiceRevisions,
            LimitedRoute::ServiceRejections,
            LimitedRoute::ServiceRejectionForget,
            LimitedRoute::JoinTokenList,
            LimitedRoute::JoinTokenDetail,
            LimitedRoute::JoinTokenCreate,
            LimitedRoute::JoinTokenRevoke,
            LimitedRoute::AddConfig,
            LimitedRoute::AdminAddConfig,
            LimitedRoute::DbClientRoots,
        ] {
            assert!(!route.costly(), "{route:?}");
        }
        assert_eq!((CHEAP.burst(), CHEAP.per_minute()), (60, 60));
        assert_eq!((COSTLY.burst(), COSTLY.per_minute()), (30, 30));
    }
}
