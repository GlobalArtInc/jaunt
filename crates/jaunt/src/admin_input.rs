use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use crate::display::printable;
use chrono::{DateTime, SecondsFormat, Timelike, Utc};
use jaunt_proto::{
    MAX_JOIN_TOKEN_SERVICES, MAX_JOIN_TOKEN_SERVICES_TEXT, ServiceAllowance, ServiceKind,
    service_allowances_text,
};

pub const MAX_ID_LEN: usize = 64;
pub const MAX_CODE_LEN: usize = 32;
pub const MAX_LABELS: usize = 16;
pub const MAX_JOIN_USES: u32 = 1000;
pub const MAX_JOIN_TTL_SECS: u64 = 7 * 24 * 60 * 60;
pub const MAX_LIST_LIMIT: usize = 10_000;
pub const DEFAULT_LIST_LIMIT: usize = 200;
const JOIN_SECRET_PREFIX: &str = "jt1.";
const JOIN_SECRET_ENCODED_LEN: usize = 43;
const MAX_TTL_TEXT_LEN: usize = 16;
const MAX_LABEL_KEY_LEN: usize = 63;
const MAX_LABEL_VALUE_LEN: usize = 63;
const MAX_NAME_LEN: usize = 63;
const MAX_QUERY_PREFIX_CHARS: usize = 128;
const MAX_CREATED_BY_LEN: usize = 128;
const MAX_CURSOR_LEN: usize = 512;
const RESERVED_LABEL_KEY: &str = "name";
const MAX_REVOKE_REASON_CHARS: usize = 256;
const MAX_TERMINATE_REASON_CHARS: usize = 200;
const MAX_SESSION_FILTER_CHARS: usize = 256;
const MAX_AUDIT_TEXT_CHARS: usize = 128;
const MAX_AUDIT_TYPE_CHARS: usize = 64;
const MAX_SERIAL_DIGITS: usize = 19;
const LAST_AUDIT_SECOND: i64 = 253_402_300_799;
const LAST_AUDIT_NANOS: u32 = 999_000_000;
pub const MAX_EXPORT_EVENTS: usize = 10_000;
pub const MIN_PLAY_SPEED: f64 = 0.1;
pub const MAX_PLAY_SPEED: f64 = 20.0;
pub const MAX_IDLE_LIMIT_SECS: f64 = 3600.0;
const MAX_NUMBER_TEXT_LEN: usize = 16;
const TTL_USAGE: &str = "use a whole number followed by s, m, h or d, for example 30m or 2d";

pub fn is_id(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= MAX_ID_LEN
        && text
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
}

pub fn parse_id(text: &str) -> Result<String, String> {
    if is_id(text) {
        Ok(text.to_owned())
    } else {
        Err("an id is 1 to 64 letters, digits or -".to_owned())
    }
}

pub fn parse_code(text: &str) -> Result<String, String> {
    let well_formed = !text.is_empty()
        && text.len() <= MAX_CODE_LEN
        && text
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-');
    if well_formed {
        Ok(text.to_owned())
    } else {
        Err("an enrolment code is 1 to 32 letters, digits or -, as the agent printed it".to_owned())
    }
}

pub fn is_join_secret(text: &str) -> bool {
    text.strip_prefix(JOIN_SECRET_PREFIX)
        .is_some_and(|encoded| {
            encoded.len() == JOIN_SECRET_ENCODED_LEN
                && encoded
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        })
}

pub fn is_cursor(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= MAX_CURSOR_LEN
        && text.bytes().all(|byte| (0x21..=0x7e).contains(&byte))
}

fn is_label_key(key: &str) -> bool {
    let bytes = key.as_bytes();
    bytes.len() <= MAX_LABEL_KEY_LEN
        && bytes.first().is_some_and(u8::is_ascii_lowercase)
        && bytes.iter().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'_' | b'.' | b'-')
        })
}

fn is_label_value(value: &str) -> bool {
    value.len() <= MAX_LABEL_VALUE_LEN
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b'-'))
}

pub fn parse_label_filter(text: &str) -> Result<(String, String), String> {
    let (key, value) = text
        .split_once('=')
        .ok_or_else(|| "write a label as key=value".to_owned())?;
    if !is_label_key(key) {
        return Err("a label key must match [a-z][a-z0-9_.-]{0,62}".to_owned());
    }
    if !is_label_value(value) {
        return Err("a label value must match [A-Za-z0-9._-]{0,63}".to_owned());
    }
    Ok((key.to_owned(), value.to_owned()))
}

pub fn parse_label(text: &str) -> Result<(String, String), String> {
    let (key, value) = parse_label_filter(text)?;
    if key == RESERVED_LABEL_KEY {
        return Err(
            "the label key `name` is reserved: policy selectors match it against the resource name"
                .to_owned(),
        );
    }
    Ok((key, value))
}

pub fn collect_labels(pairs: &[(String, String)]) -> Result<BTreeMap<String, String>, String> {
    if pairs.len() > MAX_LABELS {
        return Err(format!("at most {MAX_LABELS} labels are allowed"));
    }
    let mut map = BTreeMap::new();
    for (key, value) in pairs {
        if map.insert(key.clone(), value.clone()).is_some() {
            return Err(format!("the label key {key} is given more than once"));
        }
    }
    Ok(map)
}

pub fn is_dns_label(text: &str) -> bool {
    let bytes = text.as_bytes();
    let edge = |byte: &u8| byte.is_ascii_lowercase() || byte.is_ascii_digit();
    bytes.len() <= MAX_NAME_LEN
        && bytes.first().is_some_and(edge)
        && bytes.last().is_some_and(edge)
        && bytes.iter().all(|byte| edge(byte) || *byte == b'-')
}

pub fn parse_node_name(text: &str) -> Result<String, String> {
    if is_dns_label(text) {
        Ok(text.to_owned())
    } else {
        Err(
            "a node name is 1 to 63 lowercase letters, digits or -, starting and ending with a letter or digit"
                .to_owned(),
        )
    }
}

pub fn parse_resource_name(text: &str) -> Result<String, String> {
    if is_dns_label(text) {
        Ok(text.to_owned())
    } else {
        Err(
            "a resource name is 1 to 63 lowercase letters, digits or -, starting and ending with a letter or digit"
                .to_owned(),
        )
    }
}

pub fn parse_node_prefix(text: &str) -> Result<String, String> {
    let bytes = text.as_bytes();
    let well_formed = bytes.len() <= MAX_NAME_LEN
        && bytes
            .first()
            .is_some_and(|first| first.is_ascii_lowercase() || first.is_ascii_digit())
        && bytes
            .iter()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || *byte == b'-');
    if well_formed {
        Ok(text.to_owned())
    } else {
        Err(
            "a prefix is 1 to 63 lowercase letters, digits or -, starting with a letter or digit; write web-, not web"
                .to_owned(),
        )
    }
}

const SERVICE_SYNTAX: &str = "a --service is written as kind:name or kind:name@key=value,..., for example kubernetes:prod-eu@env=prod";

pub fn parse_service(text: &str) -> Result<ServiceAllowance, String> {
    let (head, assignments) = match text.split_once('@') {
        Some((head, assignments)) => (head, Some(assignments)),
        None => (text, None),
    };
    let (kind, name) = head
        .split_once(':')
        .ok_or_else(|| SERVICE_SYNTAX.to_owned())?;
    let kind = match kind {
        "kubernetes" => ServiceKind::Kubernetes,
        "postgres" => ServiceKind::Postgres,
        "tcp" => ServiceKind::Tcp,
        _ => return Err(SERVICE_SYNTAX.to_owned()),
    };
    let labels = match assignments {
        None => BTreeMap::new(),
        Some("") => return Err(SERVICE_SYNTAX.to_owned()),
        Some(assignments) => {
            let pairs = assignments
                .split(',')
                .map(parse_label)
                .collect::<Result<Vec<_>, _>>()
                .map_err(|err| format!("invalid labels in --service: {err}"))?;
            collect_labels(&pairs).map_err(|err| format!("invalid labels in --service: {err}"))?
        }
    };
    if kind != ServiceKind::Kubernetes {
        return Err(
            "only a kubernetes service may be pre-approved: a postgres or tcp service carries an address the node chooses and waits for an administrator"
                .to_owned(),
        );
    }
    if !is_dns_label(name) {
        return Err(
            "a service name must be 1 to 63 lowercase letters, digits or -, starting and ending with a letter or digit"
                .to_owned(),
        );
    }
    Ok(ServiceAllowance {
        kind,
        name: name.to_owned(),
        labels,
    })
}

pub fn collect_services(items: &[ServiceAllowance]) -> Result<Vec<ServiceAllowance>, String> {
    if items.len() > MAX_JOIN_TOKEN_SERVICES {
        return Err(format!(
            "at most {MAX_JOIN_TOKEN_SERVICES} services may be pre-approved by one token"
        ));
    }
    let mut seen = BTreeSet::new();
    for item in items {
        if !seen.insert((item.kind, item.name.as_str())) {
            return Err("a service is pre-approved more than once".to_owned());
        }
    }
    if service_allowances_text(items).len() > MAX_JOIN_TOKEN_SERVICES_TEXT {
        return Err(format!(
            "the pre-approved services of one token, written as kind:name@labels, take at most {MAX_JOIN_TOKEN_SERVICES_TEXT} characters"
        ));
    }
    Ok(items.to_vec())
}

pub fn parse_join_ttl(text: &str) -> Result<u64, String> {
    let malformed = || TTL_USAGE.to_owned();
    if text.is_empty() || text.len() > MAX_TTL_TEXT_LEN {
        return Err(malformed());
    }
    let unit = text.chars().last().ok_or_else(malformed)?;
    let scale: u64 = match unit {
        's' => 1,
        'm' => 60,
        'h' => 3_600,
        'd' => 86_400,
        _ => return Err(malformed()),
    };
    let digits = &text[..text.len() - unit.len_utf8()];
    let well_formed = !digits.is_empty() && digits.bytes().all(|byte| byte.is_ascii_digit());
    if !well_formed {
        return Err(malformed());
    }
    let secs = digits
        .parse::<u64>()
        .ok()
        .and_then(|count| count.checked_mul(scale))
        .ok_or_else(malformed)?;
    if (1..=MAX_JOIN_TTL_SECS).contains(&secs) {
        Ok(secs)
    } else {
        Err("a join token lives at least one second and at most seven days".to_owned())
    }
}

pub fn parse_join_uses(text: &str) -> Result<u32, String> {
    match text.parse::<u32>() {
        Ok(uses) if (1..=MAX_JOIN_USES).contains(&uses) => Ok(uses),
        _ => Err(format!("uses is a whole number from 1 to {MAX_JOIN_USES}")),
    }
}

pub fn parse_limit(text: &str) -> Result<usize, String> {
    match text.parse::<usize>() {
        Ok(limit) if (1..=MAX_LIST_LIMIT).contains(&limit) => Ok(limit),
        _ => Err(format!(
            "the limit is a whole number from 1 to {MAX_LIST_LIMIT}"
        )),
    }
}

pub fn parse_name_query(text: &str) -> Result<String, String> {
    if text.is_empty()
        || text.chars().count() > MAX_QUERY_PREFIX_CHARS
        || text.chars().any(char::is_control)
    {
        Err("the text is 1 to 128 characters without control characters".to_owned())
    } else {
        Ok(text.to_owned())
    }
}

pub fn parse_created_by(text: &str) -> Result<String, String> {
    let visible = text.bytes().all(|byte| (0x21..=0x7e).contains(&byte));
    if text.is_empty() || text.len() > MAX_CREATED_BY_LEN || !visible {
        Err(
            "the creator is 1 to 128 visible ASCII characters, for example web:<user id>"
                .to_owned(),
        )
    } else {
        Ok(text.to_owned())
    }
}

pub fn parse_serial(text: &str) -> Result<String, String> {
    let canonical = !text.is_empty()
        && text.len() <= MAX_SERIAL_DIGITS
        && text.bytes().all(|byte| byte.is_ascii_digit())
        && !text.starts_with('0')
        && text.parse::<i64>().is_ok_and(|serial| serial > 0);
    if canonical {
        Ok(text.to_owned())
    } else {
        Err("a certificate serial is a positive whole number without leading zeros".to_owned())
    }
}

pub fn parse_revoke_reason(text: &str) -> Result<String, String> {
    if text.trim().is_empty()
        || text.chars().count() > MAX_REVOKE_REASON_CHARS
        || text.chars().any(char::is_control)
    {
        Err(format!(
            "the reason is 1 to {MAX_REVOKE_REASON_CHARS} characters without control characters"
        ))
    } else {
        Ok(text.to_owned())
    }
}

pub fn parse_terminate_reason(text: &str) -> Result<String, String> {
    if text.trim().is_empty()
        || text.chars().count() > MAX_TERMINATE_REASON_CHARS
        || printable(text) != text
    {
        Err(format!(
            "the reason is 1 to {MAX_TERMINATE_REASON_CHARS} printable characters, without control or invisible characters"
        ))
    } else {
        Ok(text.to_owned())
    }
}

pub fn parse_session_filter(text: &str) -> Result<String, String> {
    if text.is_empty()
        || text.chars().count() > MAX_SESSION_FILTER_CHARS
        || text.chars().any(char::is_control)
    {
        Err(format!(
            "the filter is 1 to {MAX_SESSION_FILTER_CHARS} characters without control characters"
        ))
    } else {
        Ok(text.to_owned())
    }
}

pub fn parse_audit_type(text: &str) -> Result<String, String> {
    let well_formed = !text.is_empty()
        && text.chars().count() <= MAX_AUDIT_TYPE_CHARS
        && text
            .chars()
            .all(|ch| ch.is_ascii_lowercase() || ch.is_ascii_digit() || matches!(ch, '.' | '_'));
    if well_formed {
        Ok(text.to_owned())
    } else {
        Err(format!(
            "an event type or prefix is 1 to {MAX_AUDIT_TYPE_CHARS} lower-case letters, digits, . or _, for example session."
        ))
    }
}

pub fn parse_audit_text(text: &str) -> Result<String, String> {
    if text.is_empty()
        || text.chars().count() > MAX_AUDIT_TEXT_CHARS
        || text.chars().any(char::is_control)
    {
        Err(format!(
            "the filter is 1 to {MAX_AUDIT_TEXT_CHARS} characters without control characters"
        ))
    } else {
        Ok(text.to_owned())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditTime {
    pub text: String,
    pub millis: i64,
}

pub fn parse_audit_time(text: &str) -> Result<AuditTime, String> {
    let malformed = || {
        "give a time as RFC 3339, for example 2026-11-29T10:00:00Z or 2026-11-29T13:00:00+03:00"
            .to_owned()
    };
    let parsed = DateTime::parse_from_rfc3339(text).map_err(|_| malformed())?;
    let utc = parsed.with_timezone(&Utc);
    if utc.nanosecond() >= 1_000_000_000 {
        return Err(malformed());
    }
    let secs = utc.timestamp();
    let in_range = secs >= 0
        && (secs < LAST_AUDIT_SECOND
            || (secs == LAST_AUDIT_SECOND && utc.nanosecond() <= LAST_AUDIT_NANOS));
    if !in_range {
        return Err(
            "the time must be between 1970-01-01T00:00:00Z and 9999-12-31T23:59:59.999Z".to_owned(),
        );
    }
    Ok(AuditTime {
        text: utc.to_rfc3339_opts(SecondsFormat::AutoSi, true),
        millis: utc.timestamp_millis(),
    })
}

fn decimal(text: &str) -> Option<f64> {
    let well_formed = !text.is_empty()
        && text.len() <= MAX_NUMBER_TEXT_LEN
        && text
            .bytes()
            .all(|byte| byte.is_ascii_digit() || byte == b'.')
        && text.bytes().filter(|byte| *byte == b'.').count() <= 1
        && text.bytes().any(|byte| byte.is_ascii_digit());
    text.parse::<f64>()
        .ok()
        .filter(|number| well_formed && number.is_finite())
}

pub fn parse_speed(text: &str) -> Result<f64, String> {
    decimal(text)
        .filter(|speed| (MIN_PLAY_SPEED..=MAX_PLAY_SPEED).contains(speed))
        .ok_or_else(|| format!("the speed is a number from {MIN_PLAY_SPEED} to {MAX_PLAY_SPEED}"))
}

pub fn parse_idle_limit(text: &str) -> Result<Duration, String> {
    decimal(text)
        .filter(|secs| (0.0..=MAX_IDLE_LIMIT_SECS).contains(secs))
        .and_then(|secs| Duration::try_from_secs_f64(secs).ok())
        .ok_or_else(|| {
            format!("the idle limit is a number of seconds from 0 to {MAX_IDLE_LIMIT_SECS}")
        })
}

pub fn percent_encode(text: &str) -> String {
    let mut encoded = String::with_capacity(text.len());
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            encoded.push(char::from(byte));
        } else {
            encoded.push_str(&format!("%{byte:02X}"));
        }
    }
    encoded
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Query(Vec<(&'static str, String)>);

impl Query {
    pub fn new() -> Query {
        Query::default()
    }

    pub fn with(mut self, key: &'static str, value: impl Into<String>) -> Query {
        self.0.push((key, value.into()));
        self
    }

    pub fn with_some(self, key: &'static str, value: Option<impl Into<String>>) -> Query {
        match value {
            Some(value) => self.with(key, value),
            None => self,
        }
    }

    pub fn suffix(&self) -> String {
        if self.0.is_empty() {
            return String::new();
        }
        let pairs: Vec<String> = self
            .0
            .iter()
            .map(|(key, value)| format!("{key}={}", percent_encode(value)))
            .collect();
        format!("?{}", pairs.join("&"))
    }
}

#[cfg(test)]
mod tests {
    const AGREEMENT: &[(&str, &[&str], bool)] = &[
        ("ttl", &["1s"], true),
        ("ttl", &["30m"], true),
        ("ttl", &["7d"], true),
        ("ttl", &["604800s"], true),
        ("ttl", &["00000000000001s"], true),
        ("ttl", &[""], false),
        ("ttl", &["s"], false),
        ("ttl", &["0s"], false),
        ("ttl", &["8d"], false),
        ("ttl", &["604801s"], false),
        ("ttl", &["60"], false),
        ("ttl", &["1w"], false),
        ("ttl", &["-1h"], false),
        ("ttl", &["1.5h"], false),
        ("ttl", &["1 h"], false),
        ("ttl", &["9999999999999d"], false),
        ("ttl", &["0000000000000001s"], false),
        ("label", &["env=prod"], true),
        ("label", &["a.b-c_d="], true),
        ("label", &["env=prod", "tier=web"], true),
        (
            "label",
            &[
                "a=1", "b=1", "c=1", "d=1", "e=1", "f=1", "g=1", "h=1", "i=1", "j=1", "k=1", "l=1",
                "m=1", "n=1", "o=1", "p=1",
            ],
            true,
        ),
        (
            "label",
            &[
                "a=1", "b=1", "c=1", "d=1", "e=1", "f=1", "g=1", "h=1", "i=1", "j=1", "k=1", "l=1",
                "m=1", "n=1", "o=1", "p=1", "q=1",
            ],
            false,
        ),
        ("label", &["env"], false),
        ("label", &["=x"], false),
        ("label", &["Env=x"], false),
        ("label", &["1env=x"], false),
        ("label", &["name=x"], false),
        ("label", &["env=a b"], false),
        ("label", &["env=a,b"], false),
        ("label", &["env=\u{e9}"], false),
        ("label", &["env=a", "env=b"], false),
        ("service", &["kubernetes:prod-eu"], true),
        ("service", &["kubernetes:prod-eu@env=prod"], true),
        (
            "service",
            &["kubernetes:prod-eu@team=payments,env=prod"],
            true,
        ),
        ("service", &["kubernetes:a@k="], true),
        (
            "service",
            &["kubernetes:prod-us", "kubernetes:prod-eu@env=prod"],
            true,
        ),
        (
            "service",
            &[
                "kubernetes:c0",
                "kubernetes:c1",
                "kubernetes:c2",
                "kubernetes:c3",
                "kubernetes:c4",
                "kubernetes:c5",
                "kubernetes:c6",
                "kubernetes:c7",
            ],
            true,
        ),
        ("service", &["prod-eu"], false),
        ("service", &["kube:prod-eu"], false),
        ("service", &["Kubernetes:prod-eu"], false),
        ("service", &["kubernetes:prod-eu@"], false),
        ("service", &["kubernetes:prod-eu@env"], false),
        ("service", &["kubernetes:prod-eu@name=x"], false),
        ("service", &["kubernetes:prod-eu@env=prod,env=dev"], false),
        ("service", &["tcp:grafana"], false),
        ("service", &["postgres:lk"], false),
        ("service", &["kubernetes:Prod"], false),
        ("service", &["kubernetes:"], false),
        ("service", &["kubernetes:a:b"], false),
        (
            "service",
            &["kubernetes:prod-eu", "kubernetes:prod-eu@env=prod"],
            false,
        ),
        (
            "service",
            &[
                "kubernetes:c0",
                "kubernetes:c1",
                "kubernetes:c2",
                "kubernetes:c3",
                "kubernetes:c4",
                "kubernetes:c5",
                "kubernetes:c6",
                "kubernetes:c7",
                "kubernetes:c8",
            ],
            false,
        ),
    ];

    use super::{
        Query, collect_labels, collect_services, is_cursor, is_id, is_join_secret,
        parse_audit_text, parse_audit_time, parse_audit_type, parse_code, parse_created_by,
        parse_idle_limit, parse_join_ttl, parse_join_uses, parse_label, parse_label_filter,
        parse_limit, parse_node_name, parse_node_prefix, parse_resource_name, parse_revoke_reason,
        parse_serial, parse_service, parse_session_filter, parse_speed, parse_terminate_reason,
        percent_encode,
    };

    #[test]
    fn playback_speed_and_idle_limit_stay_in_their_ranges() {
        for (text, speed) in [
            ("0.1", 0.1),
            ("1", 1.0),
            ("2.5", 2.5),
            ("20", 20.0),
            ("20.0", 20.0),
        ] {
            assert_eq!(parse_speed(text), Ok(speed), "{text}");
        }
        for bad in [
            "0", "0.09", "20.01", "-1", "", ".", "1e1", "NaN", "inf", "1.2.3", " 1", "+2",
        ] {
            assert!(parse_speed(bad).is_err(), "{bad}");
        }
        for (text, millis) in [("0", 0), ("2", 2000), ("0.5", 500), ("3600", 3_600_000)] {
            assert_eq!(
                parse_idle_limit(text),
                Ok(std::time::Duration::from_millis(millis)),
                "{text}"
            );
        }
        for bad in ["3600.1", "-0.5", "", "1e3", "infinity", "1s"] {
            assert!(parse_idle_limit(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn ids_and_codes_have_a_fixed_shape() {
        for good in ["a", "5b0c0a3e-8d4f-4b1a-9c27-3f6e1d2a7b90", &"x".repeat(64)] {
            assert!(is_id(good), "{good}");
        }
        for bad in ["", "../x", "a/b", "a b", "a?b", "é", &"x".repeat(65)] {
            assert!(!is_id(bad), "{bad}");
        }
        assert!(parse_code("ABCD-2345").is_ok());
        for bad in ["", "AB CD", "a/b", &"A".repeat(33)] {
            assert!(parse_code(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn labels_follow_the_server_rules() {
        assert_eq!(
            parse_label("env=prod"),
            Ok(("env".to_owned(), "prod".to_owned()))
        );
        assert_eq!(parse_label("a.b-c_d=").unwrap().1, "");
        for bad in [
            "env", "=x", "Env=x", "1env=x", "name=x", "env=a b", "env=a,b", "env=é",
        ] {
            assert!(parse_label(bad).is_err(), "{bad}");
        }
        assert!(parse_label_filter("name=web").is_ok());
        let sixteen: Vec<(String, String)> = (0..16)
            .map(|index| (format!("k{index}"), "v".to_owned()))
            .collect();
        assert_eq!(collect_labels(&sixteen).unwrap().len(), 16);
        let mut seventeen = sixteen.clone();
        seventeen.push(("k16".to_owned(), "v".to_owned()));
        assert!(collect_labels(&seventeen).is_err());
        let twice = vec![
            ("env".to_owned(), "a".to_owned()),
            ("env".to_owned(), "b".to_owned()),
        ];
        assert!(collect_labels(&twice).is_err());
    }

    #[test]
    fn join_token_lifetimes_run_from_one_second_to_seven_days() {
        for (text, secs) in [
            ("1s", 1),
            ("30m", 1_800),
            ("2h", 7_200),
            ("2d", 172_800),
            ("7d", 604_800),
            ("604800s", 604_800),
            ("00000000000001s", 1),
        ] {
            assert_eq!(parse_join_ttl(text), Ok(secs), "{text}");
        }
        for bad in [
            "",
            "s",
            "0s",
            "8d",
            "604801s",
            "60",
            "1w",
            "-1h",
            "1.5h",
            "1 h",
            "h1",
            "9999999999999d",
            "0000000000000001s",
        ] {
            assert!(parse_join_ttl(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn names_prefixes_uses_and_limits_are_checked() {
        assert!(parse_node_name("web-01").is_ok());
        for bad in ["", "Web", "-web", "web-", "we b", "a.b", &"a".repeat(64)] {
            assert!(parse_node_name(bad).is_err(), "{bad}");
        }
        assert!(parse_node_prefix("web-").is_ok());
        for bad in ["", "Web-", "-web", "web_", &"a".repeat(64)] {
            assert!(parse_node_prefix(bad).is_err(), "{bad}");
        }
        assert_eq!(parse_join_uses("1000"), Ok(1000));
        for bad in ["0", "1001", "-1", "x", ""] {
            assert!(parse_join_uses(bad).is_err(), "{bad}");
        }
        assert_eq!(parse_limit("200"), Ok(200));
        for bad in ["0", "10001", "x"] {
            assert!(parse_limit(bad).is_err(), "{bad}");
        }
        assert!(parse_created_by("web:u-1").is_ok());
        assert!(parse_created_by("a b").is_err());
    }

    fn widest_services(last_value_len: usize) -> Vec<String> {
        let label = |index: usize, value_len: usize| {
            format!("k{index:02}{}={}", "a".repeat(60), "v".repeat(value_len))
        };
        (0..4)
            .map(|entry| {
                let labels: Vec<String> = if entry < 3 {
                    (0..16).map(|index| label(index, 63)).collect()
                } else {
                    (0..13)
                        .map(|index| label(index, 63))
                        .chain([label(13, last_value_len)])
                        .collect()
                };
                format!("kubernetes:{}{entry}@{}", "c".repeat(62), labels.join(","))
            })
            .collect()
    }

    fn parse_all(texts: &[String]) -> Result<Vec<jaunt_proto::ServiceAllowance>, String> {
        let parsed = texts
            .iter()
            .map(|text| parse_service(text))
            .collect::<Result<Vec<_>, _>>()?;
        collect_services(&parsed)
    }

    #[test]
    fn services_are_accepted_and_refused_as_the_daemon_command_does() {
        let accepted = [
            "kubernetes:prod-eu",
            "kubernetes:prod-eu@env=prod",
            "kubernetes:prod-eu@team=payments,env=prod",
            "kubernetes:a@k=",
        ];
        for text in accepted {
            let parsed = parse_service(text).unwrap();
            assert_eq!(parsed.kind, jaunt_proto::ServiceKind::Kubernetes, "{text}");
        }
        let nine: Vec<String> = (0..9).map(|index| format!("kubernetes:c{index}")).collect();
        let too_wide = widest_services(21);
        assert_eq!(too_wide.join(";").len(), 8193);
        let widest = widest_services(20);
        assert_eq!(widest.join(";").len(), 8192);
        assert_eq!(parse_all(&widest).unwrap().len(), 4);
        for (texts, expected) in [
            (vec!["prod-eu".to_owned()], "kind:name"),
            (vec!["kube:prod-eu".to_owned()], "kind:name"),
            (vec!["Kubernetes:prod-eu".to_owned()], "kind:name"),
            (vec!["kubernetes:prod-eu@".to_owned()], "kind:name"),
            (
                vec!["kubernetes:prod-eu@env".to_owned()],
                "invalid labels in --service",
            ),
            (
                vec!["kubernetes:prod-eu@name=x".to_owned()],
                "invalid labels in --service",
            ),
            (
                vec!["kubernetes:prod-eu@env=prod,env=dev".to_owned()],
                "invalid labels in --service",
            ),
            (vec!["tcp:grafana".to_owned()], "only a kubernetes service"),
            (vec!["postgres:lk".to_owned()], "only a kubernetes service"),
            (vec!["kubernetes:Prod".to_owned()], "service name"),
            (vec!["kubernetes:".to_owned()], "service name"),
            (vec!["kubernetes:a:b".to_owned()], "service name"),
            (
                vec![
                    "kubernetes:prod-eu".to_owned(),
                    "kubernetes:prod-eu@env=prod".to_owned(),
                ],
                "more than once",
            ),
            (nine, "at most 8 services"),
            (too_wide, "at most 8192 characters"),
        ] {
            let refused = parse_all(&texts).unwrap_err();
            assert!(refused.contains(expected), "{expected}: {refused}");
        }
    }

    #[test]
    fn a_join_secret_is_the_prefix_and_forty_three_url_safe_characters() {
        let good = format!("jt1.{}", "aB3-_".repeat(8) + "xyz");
        assert!(is_join_secret(&good));
        for bad in [
            String::new(),
            "jt1.".to_owned(),
            good[..46].to_owned(),
            format!("{good}A"),
            format!("jt2.{}", &good[4..]),
            format!("{}+", &good[..46]),
            format!("{}\u{e9}", &good[..45]),
            good.replace("jt1.", ""),
        ] {
            assert!(!is_join_secret(&bad), "{bad:?}");
        }
        assert!(is_cursor("c1.AbC_-"));
        for bad in ["", "a b", "a\u{1b}", "\u{e9}"] {
            assert!(!is_cursor(bad), "{bad:?}");
        }
        assert!(!is_cursor(&"c".repeat(513)));
        assert!(is_cursor(&"c".repeat(512)));
    }

    #[test]
    fn query_values_are_percent_encoded() {
        assert_eq!(percent_encode("a b&c=d/é"), "a%20b%26c%3Dd%2F%C3%A9");
        let query = Query::new()
            .with("label", "env:prod")
            .with_some("q", Some("web 1"))
            .with_some("state", None::<String>);
        assert_eq!(query.suffix(), "?label=env%3Aprod&q=web%201");
        assert_eq!(Query::new().suffix(), "");
    }

    #[test]
    fn the_cli_and_the_daemon_command_accept_and_refuse_the_same_inputs() {
        for (kind, inputs, accepted) in AGREEMENT {
            let outcome = match *kind {
                "ttl" => parse_join_ttl(inputs[0]).is_ok(),
                "label" => inputs
                    .iter()
                    .map(|text| parse_label(text))
                    .collect::<Result<Vec<_>, _>>()
                    .and_then(|pairs| collect_labels(&pairs))
                    .is_ok(),
                _ => {
                    let texts: Vec<String> = inputs.iter().map(|text| (*text).to_owned()).collect();
                    parse_all(&texts).is_ok()
                }
            };
            assert_eq!(outcome, *accepted, "{kind} {inputs:?}");
        }
    }

    #[test]
    fn serials_reasons_and_filters_follow_the_routes() {
        for good in ["1", "42", "9223372036854775807"] {
            assert!(parse_serial(good).is_ok(), "{good}");
        }
        for bad in [
            "",
            "0",
            "007",
            "-1",
            "+1",
            "1.0",
            "x",
            "9223372036854775808",
        ] {
            assert!(parse_serial(bad).is_err(), "{bad}");
        }
        let longest = "\u{e9}".repeat(256);
        assert!(parse_revoke_reason("left the company").is_ok());
        assert!(parse_revoke_reason(&longest).is_ok());
        assert!(parse_revoke_reason("zero\u{200b}width").is_ok());
        for bad in ["", "  ", "a\nb", "bell\u{7}", &"x".repeat(257)] {
            assert!(parse_revoke_reason(bad).is_err(), "{bad:?}");
        }
        assert!(parse_terminate_reason(&"\u{e9}".repeat(200)).is_ok());
        for bad in [
            "",
            "  ",
            "a\nb",
            "zero\u{200b}width",
            "right\u{202e}left",
            &"x".repeat(201),
        ] {
            assert!(parse_terminate_reason(bad).is_err(), "{bad:?}");
        }
        assert!(parse_session_filter("ann@example.com").is_ok());
        for bad in ["", "a\nb", &"x".repeat(257)] {
            assert!(parse_session_filter(bad).is_err(), "{bad:?}");
        }
        assert!(parse_resource_name("prod-eu").is_ok());
        for bad in ["", "Prod", "-a", "a-", "a.b", &"a".repeat(64)] {
            assert!(parse_resource_name(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn audit_filters_follow_the_route() {
        for good in ["session.", "login.started", "a_b", &"a".repeat(64)] {
            assert!(parse_audit_type(good).is_ok(), "{good}");
        }
        for bad in ["", "Session.", "a%", "a b", "a-b", &"a".repeat(65)] {
            assert!(parse_audit_type(bad).is_err(), "{bad}");
        }
        assert!(parse_audit_text("node:n-1").is_ok());
        assert!(parse_audit_text(&"a".repeat(128)).is_ok());
        for bad in ["", "a\nb", &"a".repeat(129)] {
            assert!(parse_audit_text(bad).is_err(), "{bad:?}");
        }
        for (given, sent, millis) in [
            (
                "2023-11-14T22:13:20Z",
                "2023-11-14T22:13:20Z",
                1_700_000_000_000,
            ),
            (
                "2023-11-14T22:13:20.5Z",
                "2023-11-14T22:13:20.500Z",
                1_700_000_000_500,
            ),
            (
                "2023-11-14T23:13:20+01:00",
                "2023-11-14T22:13:20Z",
                1_700_000_000_000,
            ),
            (
                "2023-11-14t22:13:20z",
                "2023-11-14T22:13:20Z",
                1_700_000_000_000,
            ),
        ] {
            let parsed = parse_audit_time(given).unwrap();
            assert_eq!(
                (parsed.text.as_str(), parsed.millis),
                (sent, millis),
                "{given}"
            );
        }
        for bad in [
            "",
            "yesterday",
            "2023-11-14",
            "2023-11-14T22:13:20",
            "2023-13-14T22:13:20Z",
            "2023-11-14T22:13:60Z",
            "1700000000",
            "1969-12-31T23:59:59Z",
            "1970-01-01T00:00:00+01:00",
            "0000-01-01T00:00:00Z",
            "9999-12-31T23:59:59-01:00",
            "9999-12-31T23:59:59.9991Z",
        ] {
            assert!(parse_audit_time(bad).is_err(), "{bad}");
        }
    }
}
