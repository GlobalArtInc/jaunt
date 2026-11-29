use std::collections::{HashMap, VecDeque};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use jaunt_limits::LogThrottle;

pub(crate) const WEB_KUBE_SERIAL_TTL: Duration = Duration::from_secs(150);
pub(crate) const MAX_WEB_KUBE_SERIALS: usize = 4096;
const EVICTION_LOG_INTERVAL: Duration = Duration::from_secs(60);

type Key = (String, i64);

#[derive(Default)]
struct Table {
    expiries: HashMap<Key, Duration>,
    order: VecDeque<(Duration, Key)>,
}

impl Table {
    fn forget_front(&mut self) {
        let Some((expires, key)) = self.order.pop_front() else {
            return;
        };
        if self.expiries.get(&key) == Some(&expires) {
            self.expiries.remove(&key);
        }
    }
}

pub(crate) struct WebKubeSerials {
    capacity: usize,
    table: Mutex<Table>,
    evictions: LogThrottle,
}

impl Default for WebKubeSerials {
    fn default() -> Self {
        WebKubeSerials::with_capacity(MAX_WEB_KUBE_SERIALS)
    }
}

impl WebKubeSerials {
    fn with_capacity(capacity: usize) -> Self {
        WebKubeSerials {
            capacity: capacity.max(1),
            table: Mutex::new(Table::default()),
            evictions: LogThrottle::new(EVICTION_LOG_INTERVAL),
        }
    }

    fn locked(&self) -> MutexGuard<'_, Table> {
        self.table.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn register(&self, user_id: &str, serial: i64, now: Duration) {
        let expires = now.saturating_add(WEB_KUBE_SERIAL_TTL);
        let key = (user_id.to_owned(), serial);
        let mut table = self.locked();
        while table
            .order
            .front()
            .is_some_and(|(expiry, _)| *expiry <= now)
        {
            table.forget_front();
        }
        let mut evicted = false;
        while table.order.len() >= self.capacity {
            table.forget_front();
            evicted = true;
        }
        table.expiries.insert(key.clone(), expires);
        table.order.push_back((expires, key));
        drop(table);
        if evicted && let Some(suppressed) = self.evictions.admit(now) {
            tracing::warn!(
                target: "jaunt::web",
                event = "web.kube.serial_evicted",
                capacity = self.capacity,
                suppressed,
                "the table of serials issued for browser kube connections is full: the oldest live entry was dropped, so its session may be marked ssh"
            );
        }
    }

    pub(crate) fn holds(&self, user_id: &str, serial: i64, now: Duration) -> bool {
        self.locked()
            .expiries
            .get(&(user_id.to_owned(), serial))
            .is_some_and(|expires| *expires > now)
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.locked().order.len()
    }
}

#[cfg(test)]
mod tests {
    use std::fmt::Debug;
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use tracing::field::{Field, Visit};
    use tracing::span::{Attributes, Id, Record};
    use tracing::{Event, Level, Metadata, Subscriber};

    use super::{MAX_WEB_KUBE_SERIALS, WEB_KUBE_SERIAL_TTL, WebKubeSerials};

    const ALICE: &str = "alice-id";
    const BOB: &str = "bob-id";

    fn at(secs: u64) -> Duration {
        Duration::from_secs(secs)
    }

    type Line = (Level, Vec<(String, String)>);

    #[derive(Clone, Default)]
    struct Lines(Arc<Mutex<Vec<Line>>>);

    struct Fields<'a>(&'a mut Vec<(String, String)>);

    impl Visit for Fields<'_> {
        fn record_debug(&mut self, field: &Field, value: &dyn Debug) {
            self.0.push((field.name().to_owned(), format!("{value:?}")));
        }

        fn record_str(&mut self, field: &Field, value: &str) {
            self.0.push((field.name().to_owned(), value.to_owned()));
        }
    }

    impl Subscriber for Lines {
        fn enabled(&self, _: &Metadata<'_>) -> bool {
            true
        }

        fn new_span(&self, _: &Attributes<'_>) -> Id {
            Id::from_u64(1)
        }

        fn record(&self, _: &Id, _: &Record<'_>) {}

        fn record_follows_from(&self, _: &Id, _: &Id) {}

        fn event(&self, event: &Event<'_>) {
            let mut fields = Vec::new();
            event.record(&mut Fields(&mut fields));
            self.0
                .lock()
                .unwrap()
                .push((*event.metadata().level(), fields));
        }

        fn enter(&self, _: &Id) {}

        fn exit(&self, _: &Id) {}
    }

    fn logged(run: impl FnOnce()) -> Vec<Line> {
        let lines = Lines::default();
        tracing::subscriber::with_default(lines.clone(), run);
        lines.0.lock().unwrap().clone()
    }

    #[test]
    fn a_live_entry_pushed_out_of_a_full_table_is_reported_by_counts_only_and_throttled() {
        let serials = WebKubeSerials::with_capacity(2);
        let logged = logged(|| {
            serials.register(ALICE, 11, at(0));
            serials.register(ALICE, 12, at(0));
            serials.register(BOB, 13, at(1));
            serials.register(BOB, 14, at(2));
            serials.register(BOB, 15, at(61));
        });
        let suppressed: Vec<&str> = logged
            .iter()
            .filter_map(|(_, fields)| {
                fields
                    .iter()
                    .find(|(name, _)| name == "suppressed")
                    .map(|(_, value)| value.as_str())
            })
            .collect();
        assert_eq!(suppressed, ["0", "1"], "{logged:?}");
        for (level, fields) in &logged {
            assert_eq!(*level, Level::WARN);
            let mut names: Vec<&str> = fields.iter().map(|(name, _)| name.as_str()).collect();
            names.sort_unstable();
            assert_eq!(names, ["capacity", "event", "message", "suppressed"]);
            assert!(fields.contains(&("event".to_owned(), "web.kube.serial_evicted".to_owned())));
            assert!(fields.contains(&("capacity".to_owned(), "2".to_owned())));
            for (_, value) in fields {
                for named in [ALICE, BOB, "11", "12", "13"] {
                    assert!(!value.contains(named), "{value}");
                }
            }
        }
    }

    #[test]
    fn a_serial_is_held_only_for_its_user_and_only_until_it_expires() {
        assert_eq!(WEB_KUBE_SERIAL_TTL, at(150));
        let serials = WebKubeSerials::default();
        serials.register(ALICE, 7, at(10));
        assert!(serials.holds(ALICE, 7, at(10)));
        assert!(serials.holds(ALICE, 7, at(159)));
        assert!(!serials.holds(ALICE, 7, at(160)));
        assert!(!serials.holds(BOB, 7, at(10)));
        assert!(!serials.holds(ALICE, 8, at(10)));
    }

    #[test]
    fn the_table_never_grows_past_its_cap_and_drops_expired_entries_first() {
        assert_eq!(MAX_WEB_KUBE_SERIALS, 4096);
        assert_eq!(WebKubeSerials::default().capacity, 4096);
        let serials = WebKubeSerials::with_capacity(3);
        let evictions = logged(|| {
            serials.register(ALICE, 1, at(0));
            serials.register(ALICE, 2, at(100));
            serials.register(BOB, 3, at(100));
            assert_eq!(serials.len(), 3);
            serials.register(BOB, 4, at(150));
            assert_eq!(serials.len(), 3);
            assert!(!serials.holds(ALICE, 1, at(149)));
            assert!(serials.holds(ALICE, 2, at(150)));
            serials.register(BOB, 5, at(151));
            assert_eq!(serials.len(), 3);
            assert!(!serials.holds(ALICE, 2, at(151)));
            for kept in [3, 4, 5] {
                assert!(serials.holds(BOB, kept, at(151)), "{kept}");
            }
            serials.register(ALICE, 6, at(400));
            assert_eq!(serials.len(), 1);
            assert!(serials.holds(ALICE, 6, at(400)));
        });
        assert_eq!(evictions.len(), 1, "{evictions:?}");
    }
}
