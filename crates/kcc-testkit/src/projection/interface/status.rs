//! The members `show interface` reports for a bridge.
//!
//! A bridge lists its members under `bridge.interface[]` (`interface`, `link`, and
//! `inherited` for an inherited one), the shape of the run-10 capture. The link is assumed:
//! the fake reports every member's link up.

use serde_json::{Value, json};

use super::matching;

/// Adds the bridge member rows the configuration lines `include` and `inherit` describe to
/// the interfaces of `projected`, keyed by name.
pub(super) fn bridge_members(projected: &mut Value, command_lines: &[Vec<String>]) {
    let Some(rows) = projected.as_object_mut() else {
        return;
    };
    for words in matching(command_lines, &["interface"]) {
        let [bridge, keyword, member] = words else {
            continue;
        };
        if !matches!(keyword.as_str(), "include" | "inherit") {
            continue;
        }
        let mut row = json!({"interface": member, "link": true});
        if keyword == "inherit"
            && let Some(fields) = row.as_object_mut()
        {
            drop(fields.insert("inherited".to_owned(), json!(bridge)));
        }
        if let Some(held) = rows
            .entry(bridge.clone())
            .or_insert_with(|| json!({"id": bridge, "interface-name": bridge}))
            .as_object_mut()
            .map(|fields| {
                fields
                    .entry("bridge")
                    .or_insert_with(|| json!({"interface": []}))
            })
            .and_then(|node| node.get_mut("interface"))
            .and_then(Value::as_array_mut)
        {
            held.push(row);
        }
    }
}

/// Drops the `bridge` members of every `configured` row whose `listed` row already reports
/// them: a fixture's own members are the router's state, the configuration only adds.
pub(in crate::projection) fn keep_listed_members(listed: &Value, configured: &mut Value) {
    for (name, row) in configured.as_object_mut().into_iter().flatten() {
        let reported = listed
            .get(name)
            .and_then(|found| found.pointer("/bridge/interface"))
            .is_some();
        if let (true, Some(fields)) = (reported, row.as_object_mut()) {
            drop(fields.remove("bridge"));
        }
    }
}

#[cfg(test)]
#[expect(
    clippy::missing_panics_doc,
    reason = "a test fails by panicking and is not rendered API documentation"
)]
mod tests {
    use serde_json::json;

    use super::keep_listed_members;
    use crate::projection::interface::shown;

    /// The lines of one configuration, split into words.
    fn lines(text: &[&str]) -> Vec<Vec<String>> {
        text.iter()
            .map(|line| line.split_whitespace().map(str::to_owned).collect())
            .collect()
    }

    /// A bridge lists the members it includes and inherits, as the run-10 capture shapes them,
    /// and a configured WireGuard connection reports no status node.
    #[test]
    fn show_interface_reports_the_members_of_a_bridge() {
        let shown = shown(&lines(&[
            "interface Bridge0 include port-a",
            "interface Bridge0 inherit port-b",
            "interface Wireguard0 wireguard listen-port 51820",
        ]));
        assert_eq!(
            shown.pointer("/Bridge0/bridge/interface"),
            Some(&json!([
                {"interface": "port-a", "link": true},
                {"interface": "port-b", "link": true, "inherited": "Bridge0"},
            ]))
        );
        assert_eq!(shown.pointer("/Wireguard0/wireguard"), None);
    }

    /// A bridge the listed fixture already reports members for keeps them, and one it does not
    /// takes the configured members.
    #[test]
    fn a_fixtures_own_bridge_members_win_over_the_configuration() {
        let listed =
            json!({"Bridge0": {"bridge": {"interface": [{"interface": "own"}]}}, "Bridge1": {}});
        let mut configured = shown(&lines(&[
            "interface Bridge0 include port-a",
            "interface Bridge1 include port-b",
        ]));
        keep_listed_members(&listed, &mut configured);
        assert_eq!(configured.pointer("/Bridge0/bridge"), None);
        assert_eq!(
            configured.pointer("/Bridge1/bridge/interface/0/interface"),
            Some(&json!("port-b"))
        );
    }
}
