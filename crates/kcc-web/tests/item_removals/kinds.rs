//! The kinds of item the removals of todo 36 are checked on, each with the lines that give the
//! router the item and one other of its kind, its removal and the line the removal sends.

use base64::{Engine as _, engine::general_purpose::STANDARD};

use crate::support::page::form;

/// The confirmation answer typing `name` for the object `object`.
pub(crate) fn typed(object: &str, name: &str) -> String {
    form(&[
        ("object", object),
        ("confirm", "yes"),
        ("confirm_name", name),
    ])
}

/// A WireGuard key made at run time from `byte`.
fn key(byte: u8) -> String {
    STANDARD.encode([byte; 32])
}

/// One kind of item and its removal.
pub(crate) struct Kind {
    /// The item's name in a failure message.
    pub what: &'static str,
    /// The configuration lines that give the router the item and one other of its kind.
    pub lines: Vec<String>,
    /// The removal's address.
    pub address: String,
    /// What the dialog asks to be typed.
    pub typed: String,
    /// The removal's address for an item the router does not list.
    pub unlisted: String,
    /// The one line a removal sends.
    pub line: String,
    /// The audit action of the removal.
    pub audit: &'static str,
    /// What an ignored removal is reported as.
    pub field: &'static str,
}

/// The kinds under test.
pub(crate) fn kinds() -> Vec<Kind> {
    let (first, second) = (key(1), key(2));
    let fingerprint = first.chars().take(8).collect::<String>();
    vec![
        Kind {
            what: "static lease",
            lines: vec![
                "ip dhcp host 02:00:00:00:36:01 192.0.2.50".to_owned(),
                "ip dhcp host 02:00:00:00:36:02 192.0.2.51".to_owned(),
            ],
            address: "/ui/r/home/dhcp/leases/remove?mac=02%3A00%3A00%3A00%3A36%3A01".to_owned(),
            typed: "02:00:00:00:36:01".to_owned(),
            unlisted: "/ui/r/home/dhcp/leases/remove?mac=02%3A00%3A00%3A00%3A36%3A09".to_owned(),
            line: "no ip dhcp host 02:00:00:00:36:01".to_owned(),
            audit: "web.dhcp_static_lease_remove",
            field: "ip dhcp host",
        },
        Kind {
            what: "DHCP pool",
            lines: vec![
                "ip dhcp pool pool-36".to_owned(),
                "ip dhcp pool pool-37".to_owned(),
            ],
            address: "/ui/r/home/dhcp/pools/remove?name=pool-36".to_owned(),
            typed: "pool-36".to_owned(),
            unlisted: "/ui/r/home/dhcp/pools/remove?name=pool-99".to_owned(),
            line: "no ip dhcp pool pool-36".to_owned(),
            audit: "web.dhcp_pool_remove",
            field: "ip dhcp pool",
        },
        Kind {
            what: "schedule",
            lines: vec!["schedule night".to_owned(), "schedule day".to_owned()],
            address: "/ui/r/home/system/schedules/remove?name=night".to_owned(),
            typed: "night".to_owned(),
            unlisted: "/ui/r/home/system/schedules/remove?name=week".to_owned(),
            line: "no schedule night".to_owned(),
            audit: "web.schedule_remove",
            field: "schedule",
        },
        Kind {
            what: "WireGuard peer",
            lines: vec![
                "interface Wireguard7".to_owned(),
                format!("interface Wireguard7 wireguard peer {first}"),
                format!("interface Wireguard7 wireguard peer {second}"),
            ],
            address: format!("/ui/r/home/vpn/peer/remove?tunnel=Wireguard7&peer=0.{fingerprint}"),
            typed: fingerprint.clone(),
            unlisted: format!("/ui/r/home/vpn/peer/remove?tunnel=Wireguard7&peer=5.{fingerprint}"),
            line: format!("no interface Wireguard7 wireguard peer {first}"),
            audit: "web.vpn_peer_remove",
            field: "interface wireguard peer",
        },
    ]
}
