//! The `dns-proxy` member of a policy object: its routes by domain list.

use serde_json::{Map, Value};

use super::{field, flag};
use crate::{DomainError, Result, policies::dns_route::model::PolicyDnsRoute};

/// The command words of every route of the `dns-proxy` member `member` of a policy object.
///
/// A route row is `{group, gateway?, interface?, auto?, reject?}` as a row of
/// `show rc dns-proxy`; the member may hold no routes (`{}`, `{"route": []}`), which is how
/// a router can answer after the last route is removed.
///
/// # Errors
///
/// Returns [`DomainError::InvalidResponse`] when the member has another shape, a member
/// other than `route` and `rule`, a row without a group, or a flag that is not a boolean: a route
/// kcc cannot read must not read as absent, which would let its removal verify. The `rule`
/// member (a route's `disable` and `order`, which kcc does not change) is left as it is and
/// reads as no line.
pub(super) fn lines(member: &Value) -> Result<Vec<Vec<String>>> {
    let fields = member.as_object().ok_or(DomainError::InvalidResponse)?;
    if fields
        .keys()
        .any(|key| !matches!(key.as_str(), "route" | "rule"))
    {
        return Err(DomainError::InvalidResponse);
    }
    let rows = match fields.get("route") {
        None => &[][..],
        Some(Value::Array(rows)) => rows.as_slice(),
        Some(_) => return Err(DomainError::InvalidResponse),
    };
    rows.iter()
        .map(|row| {
            row.as_object()
                .ok_or(DomainError::InvalidResponse)
                .and_then(route)
                .map(|route| route.words())
        })
        .collect()
}

/// The route of one row.
///
/// # Errors
///
/// Returns [`DomainError::InvalidResponse`] without a group or with a flag that is not a
/// boolean.
fn route(row: &Map<String, Value>) -> Result<PolicyDnsRoute> {
    let text = |key: &str| {
        row.get(key)
            .map(|_value| field(row, key))
            .transpose()
            .map(|found| found.filter(|word| !word.is_empty()))
    };
    Ok(PolicyDnsRoute {
        group: field(row, "group")?,
        gateway: text("gateway")?,
        interface: text("interface")?,
        auto: flag(row, "auto")? == Some(true),
        reject: flag(row, "reject")? == Some(true),
    })
}

#[cfg(test)]
#[expect(
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
mod tests {
    use serde_json::json;

    use super::lines;

    /// A router answers a policy without routes by domain list as no member, an empty one or
    /// an empty list, and none of them reads as a route.
    #[test]
    fn every_absent_form_reads_as_no_routes() {
        for member in [json!({}), json!({"route": []})] {
            assert_eq!(lines(&member).ok(), Some(Vec::new()), "{member}");
        }
    }

    /// A route row reads as the words of its line, the flags only when they are `true`.
    #[test]
    fn a_route_row_reads_as_its_line() {
        let member = json!({"route": [
            {"group": "list-1", "interface": "ISP", "auto": true, "reject": false, "comment": "", "index": "0"},
            {"group": "list-2", "gateway": "192.0.2.1", "interface": "Bridge0", "reject": true}
        ]});

        let read = lines(&member).ok();

        assert_eq!(
            read,
            Some(vec![
                [
                    "dns-proxy",
                    "route",
                    "object-group",
                    "list-1",
                    "ISP",
                    "auto"
                ]
                .map(str::to_owned)
                .to_vec(),
                [
                    "dns-proxy",
                    "route",
                    "object-group",
                    "list-2",
                    "192.0.2.1",
                    "Bridge0",
                    "reject"
                ]
                .map(str::to_owned)
                .to_vec(),
            ])
        );
    }

    /// A route's `rule` member is not a line kcc changes: it neither fails the read nor reads
    /// as a route.
    #[test]
    fn a_rule_member_is_left_alone() {
        let member = json!({"rule": [{"index": "0", "disable": true}], "route": [
            {"group": "list-1", "interface": "ISP"}
        ]});

        let read = lines(&member).ok();

        assert_eq!(
            read.map(|found| found.len()),
            Some(1),
            "only the route is a line"
        );
        assert_eq!(lines(&json!({"rule": []})).ok(), Some(Vec::new()));
    }

    /// A member or a row kcc cannot read is refused, never read as absent.
    #[test]
    fn an_unreadable_member_or_row_is_refused() {
        for member in [
            json!("route"),
            json!({"order": []}),
            json!({"route": {"group": "list-1"}}),
            json!({"route": [{"interface": "ISP"}]}),
            json!({"route": [{"group": "list-1", "auto": "true"}]}),
            json!({"route": ["list-1"]}),
        ] {
            assert_eq!(lines(&member).ok(), None, "{member}");
        }
    }
}
