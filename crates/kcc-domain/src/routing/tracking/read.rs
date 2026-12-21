//! The tracking configuration of the router: `show rc track`, the `vrrp` members of
//! `show rc interface`, and the state `show track object` reports.

use serde_json::{Map, Value, json};

use super::model::{TrackKind, TrackObject, Tracking, VrrpTrack};
use crate::{DomainError, Result, RouterCtx, lenient, rc_nodes, read_show};

/// Reads the tracking objects (with their reported state), the VRRP groups and the
/// attachments; a router without `track` or `interface` configuration has none.
///
/// A configured object reads as `{"ip-routing": {"interface": <name>}}` or
/// `{"list-boolean": {"composition": <type>}}` under its id, and a group as a row of the
/// interface's `vrrp` member (`group` and a `track` list of `{track, decrement}`): these
/// shapes are assumed, since no router that kcc captured keeps one, so a row of another shape
/// is refused and never read as absent.
///
/// # Errors
///
/// Returns the read's errors, and [`DomainError::InvalidResponse`] for a row of another
/// shape.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, reads only; cancellation changes nothing on the router.
#[inline]
pub async fn tracking(router: &RouterCtx) -> Result<Tracking> {
    let mut found = configured(router).await?;
    let shown: Value = read_show(&router.client, &["show", "track", "object"]).await?;
    let states = states(&shown);
    for object in &mut found.objects {
        object.state = states
            .iter()
            .find(|(id, _state)| *id == object.id)
            .and_then(|(_id, state)| state.clone());
    }
    Ok(found)
}

/// The configured tracking objects, groups and attachments, without any reported state.
///
/// # Errors
///
/// As [`tracking`].
// NOT cancel-safe: see [`tracking`].
pub(super) async fn configured(router: &RouterCtx) -> Result<Tracking> {
    let nodes = rc_nodes::read(router, &[("track", json!({})), ("interface", json!({}))]).await?;
    let mut answers = nodes.into_iter();
    parse(
        answers.next().flatten().as_ref(),
        answers.next().flatten().as_ref(),
    )
}

/// The tracking configuration of the `track` and `interface` nodes of the running
/// configuration, each absent when the router keeps none.
///
/// # Errors
///
/// [`DomainError::InvalidResponse`] for a node or a row of another shape.
pub(super) fn parse(track: Option<&Value>, interfaces: Option<&Value>) -> Result<Tracking> {
    let mut found = Tracking::default();
    if let Some(entries) = track.map(entries).transpose()? {
        for (id, entry) in entries {
            found.objects.push(object(id, entry)?);
        }
    }
    if let Some(entries) = interfaces.map(entries).transpose()? {
        for (key, entry) in entries {
            vrrp(&mut found, key, entry)?;
        }
    }
    Ok(found)
}

/// The members of the object `node` that are objects themselves.
///
/// # Errors
///
/// [`DomainError::InvalidResponse`] when the node is not an object of objects.
fn entries(node: &Value) -> Result<&Map<String, Value>> {
    let map = node.as_object().ok_or(DomainError::InvalidResponse)?;
    if map.values().all(Value::is_object) {
        Ok(map)
    } else {
        Err(DomainError::InvalidResponse)
    }
}

/// The id and state of each row of a `show track object` answer: the rows keyed by id, or a
/// list of rows with an `id`. A state is a text member `state`.
fn states(shown: &Value) -> Vec<(String, Option<String>)> {
    lenient::keyed_rows(shown, "id")
        .as_array()
        .map_or_default(|rows| {
            rows.iter()
                .filter_map(|row| {
                    let id = word(row.get("id")?)?;
                    Some((id, row.get("state").and_then(word)))
                })
                .collect()
        })
}

/// A text or a number as a word.
fn word(value: &Value) -> Option<String> {
    match value {
        Value::String(text) => Some(text.clone()),
        Value::Number(number) => Some(number.to_string()),
        Value::Null | Value::Bool(_) | Value::Array(_) | Value::Object(_) => None,
    }
}

/// The object `id` of `entry`.
///
/// # Errors
///
/// [`DomainError::InvalidResponse`] for an entry that is neither kind of object.
fn object(id: &str, entry: &Value) -> Result<TrackObject> {
    let text = |value: Option<&Value>| {
        value
            .and_then(word)
            .filter(|found| !found.is_empty())
            .ok_or(DomainError::InvalidResponse)
    };
    let kind = match (entry.get("ip-routing"), entry.get("list-boolean")) {
        (Some(routing), None) => TrackKind::IpRouting(text(routing.get("interface"))?),
        (None, Some(list)) => TrackKind::ListBoolean(text(
            list.get("composition")
                .or_else(|| list.is_string().then_some(list)),
        )?),
        _ => return Err(DomainError::InvalidResponse),
    };
    Ok(TrackObject {
        id: id.to_owned(),
        kind,
        state: None,
    })
}

/// The members a VRRP group row may carry.
///
/// They are its number, the list of tracked objects and the group's own settings (`priority`,
/// `ip`, `advertise`), which kcc does not change. Another member could be an attachment list
/// kcc does not know, so a row with one is refused rather than read as holding no attachment.
const GROUP_MEMBERS: [&str; 5] = ["group", "track", "priority", "ip", "advertise"];

/// Adds the VRRP groups and attachments of the interface entry `entry` (named by its `id`,
/// or by `key`).
///
/// # Errors
///
/// [`DomainError::InvalidResponse`] for a `vrrp` member of another shape.
fn vrrp(found: &mut Tracking, key: &str, entry: &Value) -> Result<()> {
    let Some(groups) = entry.get("vrrp").and_then(|vrrp| vrrp.get("group")) else {
        return Ok(());
    };
    let interface = entry
        .get("id")
        .and_then(word)
        .unwrap_or_else(|| key.to_owned());
    let rows = lenient::keyed_rows(groups, "group");
    for row in rows.as_array().ok_or(DomainError::InvalidResponse)? {
        if row.as_object().is_none_or(|members| {
            members
                .keys()
                .any(|name| !GROUP_MEMBERS.contains(&name.as_str()))
        }) {
            return Err(DomainError::InvalidResponse);
        }
        let group = row
            .get("group")
            .and_then(word)
            .and_then(|text| text.parse::<u32>().ok())
            .ok_or(DomainError::InvalidResponse)?;
        found.groups.push((interface.clone(), group));
        let Some(listed) = row.get("track") else {
            continue;
        };
        let tracked = lenient::keyed_rows(listed, "track");
        for attached in tracked.as_array().ok_or(DomainError::InvalidResponse)? {
            let track = attached
                .get("track")
                .and_then(word)
                .ok_or(DomainError::InvalidResponse)?;
            let decrement = attached
                .get("decrement")
                .and_then(word)
                .and_then(|text| text.parse::<u32>().ok())
                .ok_or(DomainError::InvalidResponse)?;
            found
                .attachments
                .push(VrrpTrack::new(&interface, group, &track, decrement));
        }
    }
    Ok(())
}

#[cfg(test)]
#[expect(
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
mod tests {
    use serde_json::json;

    use super::parse;
    use crate::routing::tracking::model::{TrackKind, Tracking, VrrpTrack};

    /// A router with no tracking object and no VRRP group answers no node or an empty one.
    #[test]
    fn every_absent_form_reads_as_nothing() {
        let empty = json!({});
        for (track, interfaces) in [
            (None, None),
            (Some(&empty), None),
            (None, Some(&empty)),
            (Some(&empty), Some(&json!({"Bridge0": {"id": "Bridge0"}}))),
        ] {
            assert_eq!(parse(track, interfaces).ok(), Some(Tracking::default()));
        }
    }

    /// Objects, groups and attachments decode, with the group and its tracked objects given as
    /// rows or keyed by their number and id.
    #[test]
    fn objects_groups_and_attachments_decode() {
        let track = json!({
            "1": {"ip-routing": {"interface": "ISP"}},
            "2": {"list-boolean": {"composition": "and"}}
        });
        let rows = json!({"Bridge0": {"id": "Bridge0", "vrrp": {"group": [
            {"group": 1_u32, "track": [{"track": "1", "decrement": 10_u32}]}
        ]}}});
        let keyed = json!({"0": {"id": "Bridge0", "vrrp": {"group": {
            "1": {"track": {"1": {"decrement": "10"}}}
        }}}});

        for interfaces in [rows, keyed] {
            let read = parse(Some(&track), Some(&interfaces)).ok();

            let found = read.unwrap_or_default();
            let kinds: Vec<_> = found
                .objects
                .iter()
                .map(|object| object.kind.clone())
                .collect();
            assert_eq!(
                kinds,
                [
                    TrackKind::IpRouting("ISP".to_owned()),
                    TrackKind::ListBoolean("and".to_owned())
                ]
            );
            assert_eq!(found.groups, [("Bridge0".to_owned(), 1)]);
            assert_eq!(found.attachments, [VrrpTrack::new("Bridge0", 1, "1", 10)]);
        }
    }

    /// A group's own settings are not attachments and do not fail the read.
    #[test]
    fn a_groups_own_settings_are_left_alone() {
        let interfaces = json!({"Bridge0": {"vrrp": {"group": [
            {"group": 1_u32, "priority": 100_u32, "ip": "192.0.2.1", "advertise": 1_u32}
        ]}}});

        let found = parse(None, Some(&interfaces)).unwrap_or_default();

        assert_eq!(found.groups, [("Bridge0".to_owned(), 1)]);
    }

    /// A node or row of another shape is refused, never read as no object.
    #[test]
    fn another_shape_is_refused() {
        for track in [
            json!({"1": {"ping": {}}}),
            json!({"1": {"ip-routing": {}}}),
            json!({"1": "ip-routing"}),
            json!("track"),
        ] {
            assert!(parse(Some(&track), None).is_err(), "{track}");
        }
        for interfaces in [
            json!({"Bridge0": {"vrrp": {"group": [{"group": "x"}]}}}),
            json!({"Bridge0": {"vrrp": {"group": [{"group": 1_u32, "track": [{"track": "1"}]}]}}}),
            json!({"Bridge0": {"vrrp": {"group": [{"group": 1_u32, "tracks": []}]}}}),
        ] {
            assert!(parse(None, Some(&interfaces)).is_err(), "{interfaces}");
        }
    }
}
