//! The router's ping-check profiles on the internet page, read-only.

use kcc_i18n::{bundle::tr, keys, locale::Locale};
use serde_json::Value;

use crate::{
    net_change::scalar,
    table::{cells::Cell, head::Head, view::TableView},
};

/// One ping-check profile, as reported.
#[derive(Debug, Clone)]
pub(crate) struct Profile {
    /// Profile name.
    name: String,
    /// Hosts checked, comma-separated.
    hosts: Option<String>,
    /// Check method.
    mode: Option<String>,
    /// Seconds between checks.
    interval: Option<String>,
}

/// The ping-check profiles of a `show ping-check` `profile` member: a list, or an object
/// keyed by profile name.
pub(crate) fn profiles(value: &Value) -> Vec<Profile> {
    let named: Vec<(String, &Value)> = match value {
        Value::Array(items) => items
            .iter()
            .enumerate()
            .map(|(index, item)| {
                let name =
                    scalar(item.get("name")).unwrap_or_else(|| index.saturating_add(1).to_string());
                (name, item)
            })
            .collect(),
        Value::Object(map) => map
            .iter()
            .map(|(name, item)| (name.clone(), item))
            .collect(),
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => Vec::new(),
    };
    named
        .into_iter()
        .map(|(name, item)| Profile {
            name,
            hosts: hosts(item.get("host")),
            mode: scalar(item.get("mode")),
            interval: scalar(item.get("update-interval")).or_else(|| scalar(item.get("interval"))),
        })
        .collect()
}

/// The hosts of a profile: one host, or a list of hosts.
fn hosts(value: Option<&Value>) -> Option<String> {
    match value? {
        Value::Array(items) => {
            let listed: Vec<String> = items.iter().filter_map(|item| scalar(Some(item))).collect();
            (!listed.is_empty()).then(|| listed.join(", "))
        }
        other @ (Value::Null
        | Value::Bool(_)
        | Value::Number(_)
        | Value::String(_)
        | Value::Object(_)) => scalar(Some(other)),
    }
}

/// The ping-check profiles: name, hosts, mode and interval of each.
pub(crate) fn ping_view(profiles: &[Profile], locale: Locale) -> TableView {
    let mut view = TableView::new("table").nested();
    if profiles.is_empty() {
        return view.blank(
            "panel__note",
            tr(locale, keys::WEB_INTERNET_PING_NONE, None),
        );
    }
    for key in [
        keys::WEB_INTERNET_PING_PROFILE,
        keys::WEB_INTERNET_PING_HOSTS,
        keys::WEB_INTERNET_PING_MODE,
        keys::WEB_INTERNET_PING_INTERVAL,
    ] {
        view = view.head(Head::plain(tr(locale, key, None)));
    }
    for profile in profiles {
        view = view.row(vec![
            Cell::code(profile.name.clone()).head(),
            Cell::reported(locale, profile.hosts.clone()).class("mono"),
            Cell::reported(locale, profile.mode.clone()),
            Cell::reported(locale, profile.interval.clone()).class("numeric"),
        ]);
    }
    view
}
