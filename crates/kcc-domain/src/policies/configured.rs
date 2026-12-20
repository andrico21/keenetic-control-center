//! The configured lines of one connection policy, from `show rc ip policy`.
//!
//! A router answers each policy either as rows of command words (`["permit", "global",
//! "ISP"]` or `{"command": [...]}`) or, as firmware 5.1 does, as one object with
//! `description`, `permit` rows and `rate-limit` rows. Both read as the command words the
//! running configuration holds under `ip policy <name>`, so a read-back compares them with
//! the words a plan writes.

use alloc::vec;

use serde_json::{Map, Value};

use crate::{DomainError, Result};

mod dns;

/// The members of a policy object that kcc reads.
const MEMBERS: [&str; 7] = [
    "description",
    "dns-proxy",
    "multipath",
    "permit",
    "rate-limit",
    "route",
    "standalone",
];

/// The members of a policy object the catalog documents and kcc neither writes nor reads:
/// `ipv6` holds the policy's IPv6 routes (`ip policy <name> ipv6 route`).
///
/// Ignoring them cannot let a read-back of kcc's own writes report a false success: every
/// line kcc writes, and so every key a read-back compares, starts with `description`,
/// `multipath`, `standalone`, `permit global`, `rate-limit`, `route` or `dns-proxy route`, and no line of
/// these members could start that way.
const IGNORED: [&str; 1] = ["ipv6"];

/// The command words of the policy entry `entry` of `show rc ip policy`.
///
/// In the object form a `permit` row that is `no` or not `enabled` reads as
/// `no permit global <interface>`; it has an order only when the row has an `order`
/// member (a row's position is not read as an order). A `permit` row without an
/// interface that is `auto` reads as `permit auto` (`ip policy <name> permit auto`). A
/// `rate-limit` row reads as one line per direction, `auto` or its rate. `multipath` and
/// `standalone` read when `true`, the `dns-proxy` member reads as one `dns-proxy route
/// object-group` line per route, a `route` row is read like a row of `show rc ip route`
/// (with its `auto` and `reject` words when they are `true`), and the `ipv6` member (the
/// policy's IPv6 routes) is ignored.
///
/// # Errors
///
/// Returns [`DomainError::InvalidResponse`] when the entry or one of its rows has another
/// shape, when the object has a member other than `description`, `permit`, `rate-limit`,
/// `multipath`, `standalone`, `route` and `ipv6`, or when a flag (`auto`, `enabled`, `no`,
/// `reject`, `multipath`, `standalone`) is not a boolean: a setting kcc cannot read must
/// not read as absent, which would let its removal verify.
#[inline]
pub fn lines(entry: &Value) -> Result<Vec<Vec<String>>> {
    match entry {
        Value::Array(rows) => rows.iter().map(word_row).collect(),
        Value::Object(fields) => object_lines(fields),
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => {
            Err(DomainError::InvalidResponse)
        }
    }
}

/// The words of a row of words or of a `{command}` row.
///
/// # Errors
///
/// Returns [`DomainError::InvalidResponse`] for another row or a word that is not text.
fn word_row(row: &Value) -> Result<Vec<String>> {
    let words = match row {
        Value::Array(words) => words,
        Value::Object(fields) => fields
            .get("command")
            .and_then(Value::as_array)
            .ok_or(DomainError::InvalidResponse)?,
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => {
            return Err(DomainError::InvalidResponse);
        }
    };
    words
        .iter()
        .map(|word| {
            word.as_str()
                .map(ToOwned::to_owned)
                .ok_or(DomainError::InvalidResponse)
        })
        .collect()
}

/// The lines of the object form `fields`.
///
/// # Errors
///
/// Returns [`DomainError::InvalidResponse`] when a member has another shape.
fn object_lines(fields: &Map<String, Value>) -> Result<Vec<Vec<String>>> {
    if fields
        .keys()
        .any(|key| !MEMBERS.contains(&key.as_str()) && !IGNORED.contains(&key.as_str()))
    {
        return Err(DomainError::InvalidResponse);
    }
    let mut lines = Vec::new();
    if let Some(description) = fields.get("description") {
        lines.push(vec!["description".to_owned(), text(description)?]);
    }
    for name in ["multipath", "standalone"] {
        if flag(fields, name)? == Some(true) {
            lines.push(vec![name.to_owned()]);
        }
    }
    for row in rows(fields, "permit")? {
        lines.push(permit(row)?);
    }
    for row in rows(fields, "rate-limit")? {
        lines.extend(rate_limits(row)?);
    }
    for row in rows(fields, "route")? {
        lines.push(route(row)?);
    }
    if let Some(member) = fields.get("dns-proxy") {
        lines.extend(dns::lines(member)?);
    }
    Ok(lines)
}

/// The object rows of the list member `key` of `fields`; none when it is absent.
///
/// # Errors
///
/// Returns [`DomainError::InvalidResponse`] when the member is not a list of objects.
fn rows<'fields>(
    fields: &'fields Map<String, Value>,
    key: &str,
) -> Result<Vec<&'fields Map<String, Value>>> {
    match fields.get(key) {
        None => Ok(Vec::new()),
        Some(Value::Array(rows)) => rows
            .iter()
            .map(|row| row.as_object().ok_or(DomainError::InvalidResponse))
            .collect(),
        Some(_) => Err(DomainError::InvalidResponse),
    }
}

/// A text or a number as a command word.
///
/// # Errors
///
/// Returns [`DomainError::InvalidResponse`] for another kind.
fn text(value: &Value) -> Result<String> {
    match value {
        Value::String(text) => Ok(text.clone()),
        Value::Number(number) => Ok(number.to_string()),
        Value::Null | Value::Bool(_) | Value::Array(_) | Value::Object(_) => {
            Err(DomainError::InvalidResponse)
        }
    }
}

/// The boolean member `key` of `fields`; `None` when it is absent.
///
/// # Errors
///
/// Returns [`DomainError::InvalidResponse`] when it is not a boolean.
fn flag(fields: &Map<String, Value>, key: &str) -> Result<Option<bool>> {
    fields
        .get(key)
        .map(|value| value.as_bool().ok_or(DomainError::InvalidResponse))
        .transpose()
}

/// The word of the member `key` of `row`.
///
/// # Errors
///
/// Returns [`DomainError::InvalidResponse`] when it is absent or not a text or number.
fn field(row: &Map<String, Value>, key: &str) -> Result<String> {
    row.get(key)
        .ok_or(DomainError::InvalidResponse)
        .and_then(text)
}

/// `permit global <interface> [order <n>]`, or `permit auto` for an `auto` row without an
/// interface, after `no` when the row is `no` or not `enabled`.
///
/// # Errors
///
/// Returns [`DomainError::InvalidResponse`] without an interface (unless `auto`), for an
/// `auto` row with an interface or an order, with another order, or when `auto`, `no` or
/// `enabled` is not a boolean.
fn permit(row: &Map<String, Value>) -> Result<Vec<String>> {
    let negated = flag(row, "no")? == Some(true) || flag(row, "enabled")? == Some(false);
    let mut words = Vec::new();
    if negated {
        words.push("no".to_owned());
    }
    words.push("permit".to_owned());
    match flag(row, "auto")? {
        None => {
            words.extend(["global".to_owned(), field(row, "interface")?]);
            if let Some(order) = row.get("order") {
                words.extend(["order".to_owned(), text(order)?]);
            }
        }
        Some(true) if !row.contains_key("interface") && !row.contains_key("order") => {
            words.push("auto".to_owned());
        }
        Some(_) => return Err(DomainError::InvalidResponse),
    }
    Ok(words)
}

/// `rate-limit <interface> input|output auto|<rate>` for each direction of `row`.
///
/// # Errors
///
/// Returns [`DomainError::InvalidResponse`] without an interface, or for a direction that
/// is neither `auto` nor has a rate.
fn rate_limits(row: &Map<String, Value>) -> Result<Vec<Vec<String>>> {
    let interface = field(row, "interface")?;
    ["input", "output"]
        .into_iter()
        .filter_map(|direction| Some((direction, row.get(direction)?)))
        .map(|(direction, limit)| {
            let value = if limit.get("auto") == Some(&Value::Bool(true)) {
                "auto".to_owned()
            } else {
                limit
                    .get("rate")
                    .ok_or(DomainError::InvalidResponse)
                    .and_then(text)?
            };
            Ok(vec![
                "rate-limit".to_owned(),
                interface.clone(),
                direction.to_owned(),
                value,
            ])
        })
        .collect()
}

/// `route <network> <mask>|<host> <gateway>|<interface> [auto] [<metric>] [reject]`.
///
/// The `auto` and `reject` words are read from the row's flags when they are `true`, so a
/// route the router keeps as automatic or rejecting never reads as the plain route kcc
/// writes.
///
/// # Errors
///
/// Returns [`DomainError::InvalidResponse`] when the destination or the next hop is
/// missing, or when `auto` or `reject` is not a boolean.
fn route(row: &Map<String, Value>) -> Result<Vec<String>> {
    let mut words = vec!["route".to_owned()];
    if let Some(network) = row.get("network") {
        words.extend([text(network)?, field(row, "mask")?]);
    } else {
        words.push(field(row, "host")?);
    }
    let gateway = row
        .get("gateway")
        .map(text)
        .transpose()?
        .filter(|gateway| !gateway.is_empty());
    words.push(match gateway {
        Some(next_hop) => next_hop,
        None => field(row, "interface")?,
    });
    if flag(row, "auto")? == Some(true) {
        words.push("auto".to_owned());
    }
    if let Some(metric) = row.get("metric") {
        words.push(text(metric)?);
    }
    if flag(row, "reject")? == Some(true) {
        words.push("reject".to_owned());
    }
    Ok(words)
}

#[cfg(test)]
#[expect(
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
mod tests {
    use serde_json::{Value, json};

    use super::lines;

    /// Todo 16: the object form and the command words read as the same lines; the IPv6
    /// routes of a policy are not read.
    #[test]
    fn the_object_form_and_the_command_words_read_alike() {
        let object = json!({
            "description": "policy-0",
            "permit": [
                {"enabled": true, "interface": "ISP", "no": false},
                {"enabled": true, "interface": "Bridge0", "order": 2_u32},
                {"enabled": false, "interface": "PPPoE0"},
                {"enabled": true, "interface": "Wireguard0", "no": true},
                {"auto": true}
            ],
            "ipv6": {"route": [{"prefix": "2001:db8:1::/64", "interface": "ISP"}]},
            "rate-limit": [{"interface": "ISP", "input": {"auto": true}, "output": {"rate": "2048"}}],
            "route": [{"network": "203.0.113.0", "mask": "255.255.255.0", "interface": "ISP", "metric": 11_u32}],
            "multipath": true
        });
        let words = json!([
            ["description", "policy-0"],
            ["multipath"],
            ["permit", "global", "ISP"],
            {"command": ["permit", "global", "Bridge0", "order", "2"]},
            ["no", "permit", "global", "PPPoE0"],
            ["no", "permit", "global", "Wireguard0"],
            ["permit", "auto"],
            ["rate-limit", "ISP", "input", "auto"],
            ["rate-limit", "ISP", "output", "2048"],
            ["route", "203.0.113.0", "255.255.255.0", "ISP", "11"]
        ]);

        let from_object = lines(&object).ok();

        assert!(from_object.is_some());
        assert_eq!(from_object, lines(&words).ok());
        assert_eq!(lines(&json!({})).ok(), Some(Vec::new()));
        assert_eq!(lines(&json!({"permit": [{"enabled": true}]})).ok(), None);
        assert_eq!(lines(&json!("policy-0")).ok(), None);
    }

    /// Todo 16: a member the object form does not have, or a flag that is not a boolean, is
    /// refused rather than read as no setting or as a permitted interface.
    #[test]
    fn an_unknown_member_or_a_flag_that_is_not_a_boolean_is_refused() {
        let refused = [
            json!({"description": "policy-0", "multi-path": true}),
            json!({"permit": [{"enabled": "false", "interface": "ISP"}]}),
            json!({"permit": [{"enabled": true, "interface": "ISP", "no": "true"}]}),
            json!({"permit": [{"enabled": 0_u32, "interface": "ISP"}]}),
            json!({"multipath": "true"}),
            json!({"standalone": 1_u32}),
            json!({"permit": [{"auto": "true"}]}),
            json!({"permit": [{"auto": false}]}),
            json!({"permit": [{"auto": true, "interface": "ISP"}]}),
            json!({"permit": [{"auto": true, "order": 1_u32}]}),
        ];
        for entry in &refused {
            assert_eq!(lines(entry).ok(), None, "{entry}");
        }
        let flags = json!({"multipath": false, "standalone": true, "permit": [], "route": []});
        assert_eq!(
            lines(&flags).ok(),
            Some(vec![vec!["standalone".to_owned()]])
        );
    }

    /// Todo 16 follow-up: a route row reads its `auto` and `reject` flags as the words of
    /// the command form, in the catalog's order, and refuses a flag that is not a boolean.
    #[test]
    fn a_route_row_reads_its_auto_and_reject_flags() {
        let route = |flags: Value| {
            let mut row =
                json!({"network": "198.51.100.0", "mask": "255.255.255.0", "interface": "ISP"});
            if let (Some(fields), Value::Object(extra)) = (row.as_object_mut(), flags) {
                fields.extend(extra);
            }
            json!({"route": [row]})
        };
        let words = |tail: &[&str]| {
            let mut line = ["route", "198.51.100.0", "255.255.255.0", "ISP"].to_vec();
            line.extend(tail);
            json!([line])
        };

        for (flags, tail) in [
            (json!({"auto": false, "reject": false}), &[][..]),
            (json!({"reject": true}), &["reject"][..]),
            (json!({"auto": true}), &["auto"][..]),
            (
                json!({"auto": true, "metric": 5_u32, "reject": true}),
                &["auto", "5", "reject"][..],
            ),
        ] {
            let from_object = lines(&route(flags.clone())).ok();
            assert!(from_object.is_some(), "{flags}");
            assert_eq!(from_object, lines(&words(tail)).ok(), "{flags}");
        }
        for flags in [json!({"reject": "true"}), json!({"auto": 1_u32})] {
            assert_eq!(lines(&route(flags.clone())).ok(), None, "{flags}");
        }
    }
}
