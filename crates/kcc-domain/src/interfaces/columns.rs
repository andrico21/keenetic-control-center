//! What `show interface` reports of a bridge's members and a WireGuard connection's peers,
//! read for the Network page's columns.
//!
//! Both are read only and tolerant: a member or peer of an unexpected shape is left out and
//! never fails the page. No key is read: the columns carry names, flags, counters and ages.

use serde_json::Value;

use super::Interface;

/// The most bridge members one row lists; the rest are counted in [`BridgeMembers::more`].
pub const MAX_MEMBERS: usize = 24;

/// The `last-handshake` a router reports for a peer it never shook hands with.
pub const NEVER: u64 = 0x7fff_ffff;

/// One interface that belongs to a bridge.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct BridgeMember {
    /// The member's interface id.
    pub name: String,
    /// Whether the member's link is up, when reported.
    pub link: Option<bool>,
    /// Whether the member belongs through an inherited bridge, as the router marks it.
    pub inherited: bool,
}

/// The members of one bridge, at most [`MAX_MEMBERS`] of them.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct BridgeMembers {
    /// The members listed, in the router's order.
    pub listed: Vec<BridgeMember>,
    /// How many further members the router reports.
    pub more: usize,
}

/// The state of one WireGuard connection, over all its peers.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct WireGuardColumn {
    /// The connection's status word.
    pub status: Option<String>,
    /// How many peers the router reports.
    pub peers: usize,
    /// How many of them are online.
    pub online: usize,
    /// Seconds since the freshest handshake of any peer, [`NEVER`] when none shook hands;
    /// none when no peer reports one.
    pub handshake: Option<u64>,
    /// Bytes received from all peers.
    pub received: u64,
    /// Bytes sent to all peers.
    pub sent: u64,
}

/// The members of `interface` when it is a bridge the router lists members for.
#[inline]
#[must_use]
pub fn bridge_members(interface: &Interface) -> Option<BridgeMembers> {
    let rows = interface
        .extra
        .get("bridge")?
        .get("interface")?
        .as_array()?;
    let mut members = rows.iter().filter_map(member);
    let listed: Vec<BridgeMember> = members.by_ref().take(MAX_MEMBERS).collect();
    Some(BridgeMembers {
        listed,
        more: members.count(),
    })
}

/// One member row: its interface id, its link flag and whether it is inherited.
fn member(row: &Value) -> Option<BridgeMember> {
    Some(BridgeMember {
        name: row.get("interface")?.as_str()?.to_owned(),
        link: row.get("link").and_then(Value::as_bool),
        inherited: row.get("inherited").is_some(),
    })
}

/// The status of `interface` when the router reports a `wireguard` node for it.
#[inline]
#[must_use]
pub fn wireguard_status(interface: &Interface) -> Option<WireGuardColumn> {
    let node = interface.extra.get("wireguard")?.as_object()?;
    let mut column = WireGuardColumn {
        status: node
            .get("status")
            .and_then(Value::as_str)
            .map(str::to_owned),
        ..WireGuardColumn::default()
    };
    let peers = node
        .get("peer")
        .and_then(Value::as_array)
        .map_or(&[][..], Vec::as_slice);
    for peer in peers.iter().filter(|peer| peer.is_object()) {
        column.peers = column.peers.saturating_add(1);
        if peer.get("online").and_then(Value::as_bool) == Some(true) {
            column.online = column.online.saturating_add(1);
        }
        if let Some(age) = peer.get("last-handshake").and_then(Value::as_u64) {
            column.handshake = Some(column.handshake.map_or(age, |known| known.min(age)));
        }
        column.received = column
            .received
            .saturating_add(peer.get("rxbytes").and_then(Value::as_u64).unwrap_or(0));
        column.sent = column
            .sent
            .saturating_add(peer.get("txbytes").and_then(Value::as_u64).unwrap_or(0));
    }
    Some(column)
}

#[cfg(test)]
#[expect(
    clippy::missing_panics_doc,
    clippy::expect_used,
    reason = "a test fails by panicking and is not rendered API documentation"
)]
mod tests {
    use serde_json::{Value, json};

    use super::{MAX_MEMBERS, NEVER, bridge_members, wireguard_status};
    use crate::interfaces::Interface;

    /// An interface decoded from `value`.
    fn decoded(value: Value) -> Interface {
        serde_json::from_value(value).expect("an interface")
    }

    /// A bridge lists its members with the link flag and the inherited mark, in order.
    #[test]
    fn a_bridge_lists_its_members_in_the_routers_order() {
        let bridge = decoded(json!({"bridge": {"interface": [
            {"interface": "member-b", "link": true},
            {"interface": "member-a", "link": false, "inherited": "other"},
        ]}}));
        let members = bridge_members(&bridge).expect("members");
        let seen: Vec<_> = members
            .listed
            .iter()
            .map(|member| (member.name.as_str(), member.link, member.inherited))
            .collect();
        assert_eq!(
            seen,
            [
                ("member-b", Some(true), false),
                ("member-a", Some(false), true)
            ]
        );
        assert_eq!(members.more, 0);
    }

    /// A large bridge lists a bounded number of members and counts the rest, and a row
    /// without an interface is left out of both.
    #[test]
    fn a_large_bridge_is_cut_and_the_rest_counted() {
        let rows: Vec<Value> = (0..MAX_MEMBERS + 5)
            .map(|index| json!({"interface": format!("member-{index}")}))
            .chain([json!({"link": true}), json!("junk")])
            .collect();
        let members =
            bridge_members(&decoded(json!({"bridge": {"interface": rows}}))).expect("members");
        assert_eq!(members.listed.len(), MAX_MEMBERS);
        assert_eq!(members.more, 5);
    }

    /// An interface that is not a bridge, or a bridge node of another shape, has no members.
    #[test]
    fn an_interface_without_a_member_list_has_no_bridge_column() {
        assert_eq!(bridge_members(&decoded(json!({"type": "Ethernet"}))), None);
        assert_eq!(
            bridge_members(&decoded(json!({"bridge": {"interface": "junk"}}))),
            None
        );
    }

    /// The status sums the counters, counts the online peers and keeps the freshest handshake.
    #[test]
    fn a_connection_sums_its_peers_and_keeps_the_freshest_handshake() {
        let tunnel = decoded(json!({"wireguard": {"status": "up", "peer": [
            {"online": true, "last-handshake": 40_u64, "rxbytes": 10_u64, "txbytes": 1_u64},
            {"online": false, "last-handshake": 7_u64, "rxbytes": 5_u64, "txbytes": 2_u64},
            {"online": false, "last-handshake": NEVER},
            {"public-key": "peer-without-flags"},
            "junk",
        ]}}));
        let status = wireguard_status(&tunnel).expect("status");
        assert_eq!(status.status.as_deref(), Some("up"));
        assert_eq!(
            (status.peers, status.online, status.handshake),
            (4, 1, Some(7))
        );
        assert_eq!((status.received, status.sent), (15, 3));
    }

    /// A connection no peer shook hands with reads never; one with no peer reports no age.
    #[test]
    fn a_connection_without_a_handshake_reads_never_or_nothing() {
        let silent = decoded(json!({"wireguard": {"peer": [{"last-handshake": NEVER}]}}));
        assert_eq!(
            wireguard_status(&silent).and_then(|status| status.handshake),
            Some(NEVER)
        );
        let empty = decoded(json!({"wireguard": {"status": "down"}}));
        let status = wireguard_status(&empty).expect("status");
        assert_eq!((status.peers, status.handshake), (0, None));
        assert_eq!(wireguard_status(&decoded(json!({}))), None);
    }

    /// No key of the connection reaches the column: the private, preshared and public keys
    /// are not fields of it.
    #[test]
    fn a_key_never_reaches_the_column() {
        let marker = ["key", "-", "marker"].concat();
        let tunnel = decoded(json!({"wireguard": {
            "private-key": marker, "public-key": marker,
            "peer": [{"preshared-key": marker, "public-key": marker, "online": true}],
        }}));
        let status = wireguard_status(&tunnel).expect("status");
        assert!(!format!("{status:?}").contains(&marker));
    }
}
