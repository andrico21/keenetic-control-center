//! Round planning, heavy-item caching and the items read only for a metrics subscription.

use core::time::Duration;
use std::{
    sync::{LazyLock, Mutex, PoisonError},
    time::Instant as WallInstant,
};

use kcc_rci::{Admit, Deduper, RciBody, RciClient, RciPath, capabilities::RouterInfo};
use serde_json::{Map, Value, json};
use tokio::time::Instant;

use super::{MetricsCadence, PollError, PollIntervals, show_json};
use crate::registry::RouterRegistry;

/// Collapses repeated fallback lines of the same router and item.
static SEEN: LazyLock<Mutex<Deduper>> = LazyLock::new(|| Mutex::new(Deduper::default()));

/// `read`, or `fallback` once the missing item is logged for the router of `client`.
fn or_logged(
    read: Result<Value, PollError>,
    fallback: Value,
    (client, item): (&RciClient, &str),
) -> Value {
    read.unwrap_or_else(|error| {
        let key = (
            client.log_id().to_owned(),
            "show".to_owned(),
            item.to_owned(),
            error.class().to_owned(),
        );
        let admit = SEEN
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .admit(key, WallInstant::now());
        if let Admit::Log { suppressed } = admit {
            tracing::debug!(
                router = %client.log_id(),
                item = %item,
                cause = %error.class(),
                suppressed,
                "telemetry item unavailable, using an empty value"
            );
        }
        fallback
    })
}

/// Timing and item set of one polling round.
#[derive(Clone, Copy, Debug)]
pub(super) struct Round {
    /// Delay until the next light round.
    pub light: Duration,
    /// Maximum age of heavy items.
    pub heavy: Duration,
    /// Fetch the metrics-only items.
    pub extended: bool,
}

/// Heavy-cadence items cached between light rounds.
#[derive(Debug)]
pub(super) struct HeavyItems {
    /// Detected identity.
    pub info: RouterInfo,
    /// `show interface` (used on the heavy cadence without a metrics subscription).
    pub interfaces: Value,
    /// `show ip hotspot`.
    pub hotspot: Value,
    /// `show ip dhcp bindings`.
    pub dhcp_bindings: Value,
    /// `show media`.
    pub media: Value,
    /// `show ndns`.
    pub ndns: Value,
    /// `show mws member`.
    pub mesh_members: Value,
    /// Whether the metrics-only items were fetched.
    pub extended: bool,
    /// When these items were fetched.
    pub fetched: Instant,
}

/// Picks the cadence and item set: UI subscribers get the default cadence, a metrics
/// subscription its own (the faster of the two wins when both are present).
pub(super) fn round(
    intervals: &PollIntervals,
    metrics: Option<MetricsCadence>,
    ui_subscribed: bool,
) -> Round {
    match (metrics, ui_subscribed) {
        (None, _) => Round {
            light: intervals.light,
            heavy: intervals.heavy,
            extended: false,
        },
        (Some(cadence), false) => Round {
            light: cadence.light,
            heavy: cadence.heavy,
            extended: true,
        },
        (Some(cadence), true) => Round {
            light: cadence.light.min(intervals.light),
            heavy: cadence.heavy.min(intervals.heavy),
            extended: true,
        },
    }
}

/// Fetches the heavy-cadence items.
///
/// The dashboard cards' `show media` and `show ndns` are read always, the metrics-only
/// items with a metrics subscription, and `show interface` only without one (with one it
/// is a light item) and only when capability detection found it.
///
/// # Errors
/// [`PollError`] when the router cannot be detected or a required read fails.
// NOT cancel-safe: it only reads router state, but it may sign in first, and a sign-in dropped
// mid-way can leave an orphaned router session.
pub(super) async fn fetch_heavy(
    registry: &RouterRegistry,
    router: &str,
    client: &RciClient,
    extended: bool,
) -> Result<HeavyItems, PollError> {
    let info = registry.poll_info(router).await?;
    let interfaces = if extended || info.interfaces.is_none() {
        Value::Null
    } else {
        let interfaces = show_json(client, &["show", "interface"]).await;
        or_logged(interfaces, Value::Null, (client, "show interface"))
    };
    let listed = show_json(client, &["show", "ip", "hotspot"]).await;
    let hotspot = or_logged(listed, json!({}), (client, "show ip hotspot"));
    let (media, ndns) = card_items(client).await;
    let (dhcp_bindings, mesh_members) = if extended {
        heavy_items(client).await
    } else {
        (Value::Null, Value::Null)
    };
    Ok(HeavyItems {
        info,
        interfaces,
        hotspot,
        dhcp_bindings,
        media,
        ndns,
        mesh_members,
        extended,
        fetched: Instant::now(),
    })
}

/// Ids of the interfaces a `show interface` response reports in state `up`.
fn up_interface_ids(interfaces: &Value) -> Vec<String> {
    let entries: Vec<&Value> = match interfaces {
        Value::Object(map) => map.values().collect(),
        Value::Array(items) => items.iter().collect(),
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => Vec::new(),
    };
    entries
        .into_iter()
        .filter(|entry| entry.get("state").and_then(Value::as_str) == Some("up"))
        .filter_map(|entry| entry.get("id").and_then(Value::as_str).map(str::to_owned))
        .collect()
}

/// Reads `show interface stat` of every up interface, keyed by interface id.
///
/// Uses a plain GET per interface: an interface without counters answers 404 and is
/// skipped, and the request never takes the query-less POST fallback of
/// [`RciClient::show`], which would return the whole table.
// NOT cancel-safe: it only reads interface counters, but it may sign in first, and a sign-in
// dropped mid-way can leave an orphaned router session.
pub(super) async fn up_interface_counters(client: &RciClient, interfaces: &Value) -> Value {
    let mut counters = Map::new();
    let Ok(path) = RciPath::from_segments(["show", "interface", "stat"]) else {
        return Value::Object(counters);
    };
    for id in up_interface_ids(interfaces) {
        if let Ok(RciBody::Json(response)) = client.get(&path, &[("name", id.as_str())]).await {
            drop(counters.insert(id, response.value));
        }
    }
    Value::Object(counters)
}

/// The entries of `counters` whose key is one of `ids`.
pub(super) fn wan_subset(counters: &Value, ids: &[String]) -> Value {
    Value::Object(
        ids.iter()
            .filter_map(|id| {
                counters
                    .get(id.as_str())
                    .map(|value| (id.clone(), value.clone()))
            })
            .collect(),
    )
}

/// Reads `show ip dhcp bindings` and `show mws member`; unreadable items are `Null`.
// NOT cancel-safe: it only sends `show` reads, but it may sign in first, and a sign-in dropped
// mid-way can leave an orphaned router session.
pub(super) async fn heavy_items(client: &RciClient) -> (Value, Value) {
    let bindings = show_json(client, &["show", "ip", "dhcp", "bindings"]).await;
    let dhcp = or_logged(bindings, Value::Null, (client, "show ip dhcp bindings"));
    let members = show_json(client, &["show", "mws", "member"]).await;
    let mesh = or_logged(members, Value::Null, (client, "show mws member"));
    (dhcp, mesh)
}

/// Reads the dashboard cards' `show media` and `show ndns`; unreadable items are `Null`.
// NOT cancel-safe: it only sends `show` reads, but it may sign in first, and a sign-in dropped
// mid-way can leave an orphaned router session.
pub(super) async fn card_items(client: &RciClient) -> (Value, Value) {
    let volumes = show_json(client, &["show", "media"]).await;
    let media = or_logged(volumes, Value::Null, (client, "show media"));
    let name = show_json(client, &["show", "ndns"]).await;
    let ndns = or_logged(name, Value::Null, (client, "show ndns"));
    (media, ndns)
}

#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    reason = "test code is not rendered API documentation and fails by panicking"
)]
mod tests;
