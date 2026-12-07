//! The dashboard card of the clients per segment.
//!
//! It counts the `show ip hotspot` rows the poller already keeps: a host the router attaches
//! to an interface (`interface.id`, with its `description` or `name`) counts for that segment,
//! and a host with no interface (an offline or unattached record) counts for none.

use alloc::collections::BTreeMap;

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
    let mut counted: BTreeMap<String, SegmentRow> = BTreeMap::new();
    for interface in hosts.iter().filter_map(|host| host.get("interface")) {
        let Some(id) = text(interface, "id") else {
            continue;
        };
        let label = text(interface, "description")
            .or_else(|| text(interface, "name"))
            .unwrap_or_else(|| id.clone());
        let row = counted
            .entry(id)
            .or_insert(SegmentRow { label, clients: 0 });
        row.clients = row.clients.saturating_add(1);
    }
    let mut rows: Vec<SegmentRow> = counted.into_values().collect();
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
        assert_eq!(found, [("Home", 2), ("Guests", 1)]);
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
