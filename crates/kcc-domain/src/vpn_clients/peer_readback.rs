//! The read-back of a WireGuard peer's change: the peer's row in the router's `interface`
//! configuration, found by its whole public key.
//!
//! The running-configuration text is not a source for it. A router writes a named peer as
//! `wireguard peer <key> !<name>` and an endpoint as the one token `<host>:<port>`, which a
//! command's own words do not match; the `wireguard.peer` rows of `show rc interface` name
//! each setting separately.

use kcc_app::workflow::VerificationSpec;
use serde_json::{Value, json};

use super::VpnClientChange;
use crate::pointer;

/// The resource every peer read-back reads: the router's `interface` configuration node.
pub(crate) fn resource() -> Vec<String> {
    ["show", "rc", "interface"].map(str::to_owned).to_vec()
}

/// The pointer, below that node, of the peer rows of the interface `name`.
pub(crate) fn rows(name: &str) -> String {
    format!("/{}/wireguard/peer", pointer::escape(name))
}

/// The read-backs of one nested peer change; none for any other change.
///
/// A row is selected by the peer's whole key, so a router that lists the setting under another
/// peer, or that lists no row, does not show the change. A removed allowed address must leave
/// the peer's row listed without it; an added one, an endpoint (`host:port` as one value) and a
/// keepalive (a number or its text) must be on the row.
pub(super) fn checks(change: &VpnClientChange) -> Vec<VerificationSpec> {
    if let VpnClientChange::WireGuardPeer { name, public_key } = change {
        return vec![holding(name, json!({"key": public_key}))];
    }
    if let VpnClientChange::WireGuardEndpoint {
        name,
        public_key,
        address,
        port,
    } = change
    {
        let hosts = if address.contains(':') {
            vec![format!("{address}:{port}"), format!("[{address}]:{port}")]
        } else {
            vec![format!("{address}:{port}")]
        };
        return vec![any_of(
            name,
            hosts
                .into_iter()
                .map(|host| json!({"key": public_key, "endpoint": {"address": host}}))
                .collect(),
        )];
    }
    if let VpnClientChange::WireGuardAllowedIp {
        name,
        public_key,
        address,
        mask,
    } = change
    {
        return vec![holding(name, allowed(public_key, address, mask))];
    }
    if let VpnClientChange::WireGuardAllowedIpRemove {
        name,
        public_key,
        address,
        mask,
    } = change
    {
        return vec![
            holding(name, json!({"key": public_key})),
            VerificationSpec::lacking(resource(), rows(name), allowed(public_key, address, mask))
                .keyed(vec!["key".to_owned()]),
        ];
    }
    if let VpnClientChange::WireGuardKeepalive {
        name,
        public_key,
        seconds,
    } = change
    {
        return vec![any_of(
            name,
            [json!(seconds), json!(seconds.to_string())]
                .into_iter()
                .map(|interval| {
                    json!({"key": public_key, "keepalive-interval": {"interval": interval}})
                })
                .collect(),
        )];
    }
    Vec::new()
}

/// The read-backs that the peer `public_key` of the interface `name` keeps its routing: with
/// `has_default` its row still holds the range `address` `mask`, without it the row is still
/// listed and lacks that range.
pub(crate) fn range_kept(
    name: &str,
    public_key: &str,
    (address, mask): (&str, &str),
    has_default: bool,
) -> Vec<VerificationSpec> {
    let range = allowed(public_key, address, mask);
    if has_default {
        return vec![holding(name, range)];
    }
    vec![
        holding(name, json!({"key": public_key})),
        VerificationSpec::lacking(resource(), rows(name), range).keyed(vec!["key".to_owned()]),
    ]
}

/// The read-back of the preshared key of the peer `public_key` of the interface `name`: the
/// peer's row is listed and reports a key as set. The key itself is never read or compared.
pub(super) fn preshared(name: &str, public_key: &str) -> VerificationSpec {
    VerificationSpec::holding_secret(
        resource(),
        rows(name),
        json!({"key": public_key}),
        "preshared-key",
    )
}

/// The row of the peer `public_key` holding the allowed range `address` and `mask`.
fn allowed(public_key: &str, address: &str, mask: &str) -> Value {
    json!({"key": public_key, "allow-ips": [{"address": address, "mask": mask}]})
}

/// A check that a peer row of the interface `name` holds the members of `expected`.
fn holding(name: &str, expected: Value) -> VerificationSpec {
    VerificationSpec::holding(resource(), rows(name), expected)
}

/// A check that a peer row of the interface `name` holds the members of one of
/// `alternatives`.
fn any_of(name: &str, alternatives: Vec<Value>) -> VerificationSpec {
    VerificationSpec::collection_any(resource(), rows(name), alternatives)
}
