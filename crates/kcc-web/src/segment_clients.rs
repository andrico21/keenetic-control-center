//! The dashboard card of the clients per segment.
//!
//! It counts the `show ip hotspot` rows the poller already keeps: a host the router attaches
//! to an interface (`interface.id`, with its `description` or `name`) counts for that segment,
//! and a host with no interface (an offline or unattached record) counts for none. The label
//! is the first description any of its hosts carries in sorted order, else the first name,
//! else the id, so it does not depend on the order of the hosts.

use alloc::collections::{BTreeMap, BTreeSet};

use kcc_i18n::{bundle::tr, format, keys, locale::Locale};
use serde_json::Value;

use crate::table::{cells::Cell, head::Head, view::TableView};

/// The clients of one segment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SegmentRow {
    /// What people read: the segment's description, else its name, else its id.
    label: String,
    /// Hosts attached to it.
    clients: u64,
}

impl SegmentRow {
    /// Description, name or id.
    pub(crate) fn label(&self) -> &str {
        &self.label
    }

    /// Hosts attached to the segment.
    pub(crate) const fn clients(&self) -> u64 {
        self.clients
    }
}

/// What the hosts of one segment say about it.
#[derive(Default)]
struct Seen {
    /// The descriptions its hosts carry.
    descriptions: BTreeSet<String>,
    /// The names its hosts carry.
    names: BTreeSet<String>,
    /// Hosts attached to it.
    clients: u64,
}

/// The text member `name` of `node`, when it is a non-empty string.
fn text(node: &Value, name: &str) -> Option<String> {
    node.get(name)
        .and_then(Value::as_str)
        .filter(|found| !found.is_empty())
        .map(str::to_owned)
}

/// The segments of a hotspot answer (`{"host": [...]}` or a bare list), the busiest first,
/// then by label.
pub(crate) fn segments(hotspot: &Value) -> Vec<SegmentRow> {
    let hosts = hotspot
        .as_array()
        .or_else(|| hotspot.get("host").and_then(Value::as_array))
        .map_or(&[][..], Vec::as_slice);
    let mut counted: BTreeMap<String, Seen> = BTreeMap::new();
    for interface in hosts.iter().filter_map(|host| host.get("interface")) {
        let Some(id) = text(interface, "id") else {
            continue;
        };
        let seen = counted.entry(id).or_default();
        seen.clients = seen.clients.saturating_add(1);
        seen.descriptions.extend(text(interface, "description"));
        seen.names.extend(text(interface, "name"));
    }
    let mut rows: Vec<SegmentRow> = counted
        .into_iter()
        .map(|(id, seen)| SegmentRow {
            label: seen
                .descriptions
                .first()
                .or_else(|| seen.names.first())
                .cloned()
                .unwrap_or(id),
            clients: seen.clients,
        })
        .collect();
    rows.sort_by(|left, right| {
        right
            .clients
            .cmp(&left.clients)
            .then_with(|| left.label.cmp(&right.label))
    });
    rows
}

/// The table of `rows` in `locale`: segment and clients.
pub(crate) fn table(rows: &[SegmentRow], locale: Locale) -> TableView {
    let start = TableView::new("table").compact().nested();
    let headed = start
        .head(Head::plain(tr(
            locale,
            keys::WEB_DASHBOARD_SEGMENTS_SEGMENT,
            None,
        )))
        .head(Head::plain(tr(locale, keys::DOMAINS_CLIENTS, None)));
    rows.iter().fold(headed, |view, row| {
        view.row(vec![
            Cell::text(row.label().to_owned()),
            Cell::text(format::integer(locale, row.clients())).class("numeric"),
        ])
    })
}

#[cfg(test)]
#[expect(
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
mod tests {
    use serde_json::json;

    use super::segments;

    #[test]
    fn hosts_count_for_their_segment_and_a_host_without_one_for_none() {
        let hotspot = json!({"host": [
            {"hostname": "a", "interface": {"id": "Bridge1", "name": "Guest", "description": "Guests"}},
            {"hostname": "b", "interface": {"id": "Bridge0", "name": "Home"}},
            {"hostname": "c", "interface": {"id": "Bridge0", "name": "Home", "description": "Home segment"}},
            {"hostname": "d"},
            {"hostname": "e", "interface": {"name": "no id"}},
        ]});

        let rows = segments(&hotspot);

        let found: Vec<(&str, u64)> = rows
            .iter()
            .map(|row| (row.label(), row.clients()))
            .collect();
        assert_eq!(found, [("Home segment", 2), ("Guests", 1)]);
    }

    /// The label does not depend on the order the hosts come in.
    #[test]
    fn the_label_of_a_segment_does_not_depend_on_the_order_of_its_hosts() {
        let first = json!({"id": "Bridge0", "name": "Home"});
        let second = json!({"id": "Bridge0", "name": "Home", "description": "Home segment"});
        for hosts in [[&first, &second], [&second, &first]] {
            let hotspot = json!({"host": hosts.map(|interface| json!({"interface": interface}))});
            let labels: Vec<String> = segments(&hotspot)
                .iter()
                .map(|row| row.label().to_owned())
                .collect();
            assert_eq!(labels, ["Home segment"], "{hosts:?}");
        }
    }

    #[test]
    fn a_bare_list_reads_and_an_answer_without_hosts_gives_none() {
        let bare = json!([{"interface": {"id": "Bridge0"}}]);
        assert_eq!(
            segments(&bare).first().map(super::SegmentRow::label),
            Some("Bridge0")
        );
        for none in [json!({}), json!({"host": {}}), json!(null), json!("x")] {
            assert!(segments(&none).is_empty(), "{none}");
        }
    }
}
