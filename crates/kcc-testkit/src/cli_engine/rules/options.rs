//! Simulator grammar of the multicast, PPPoE pass-through, IPv6 subnet, speed-limit and
//! content-filter assignment commands.

use super::{LeafRule, leaf};
use crate::cli_engine::{engine::Shape, tokens::starts_with};

/// Multicast DNS relay context shapes.
pub(super) const MDNS_RULES: &[LeafRule] = &[
    leaf(&["reflector", "disable"], 2, Some(2), 2),
    leaf(&["reflector", "enforce"], 2, Some(2), 2),
];

/// IGMP proxy context shapes.
pub(super) const IGMP_PROXY_RULES: &[LeafRule] = &[
    leaf(&["fast-leave"], 1, Some(1), 1),
    leaf(&["force"], 1, Some(2), 1),
];

/// IPv6 subnet context shapes.
pub(super) const IPV6_SUBNET_RULES: &[LeafRule] = &[
    leaf(&["bind"], 1, Some(2), 1),
    leaf(&["mode"], 1, Some(2), 1),
    leaf(&["number"], 2, Some(2), 1),
    leaf(&["prefix", "length"], 2, Some(3), 2),
    leaf(&["prefix", "delegate"], 2, Some(3), 2),
    leaf(&["dns-server"], 1, Some(3), 1),
];

/// Classifies the top-level commands that keep one row per key: a client's or the unregistered
/// clients' speed limit, the PPPoE pass-through and a content-filter assignment.
pub(super) fn shape(command: &[String]) -> Option<Shape> {
    let identity_words = if starts_with(command, &["ip", "traffic-shape", "host"])
        && command.len() >= 4
    {
        4
    } else if (starts_with(command, &["ip", "traffic-shape", "unknown-host"]) && command.len() >= 4)
        || (starts_with(command, &["pppoe", "pass", "through"]) && matches!(command.len(), 3 | 5))
    {
        3
    } else if starts_with(command, &["dns-proxy", "filter", "assign"]) && command.len() >= 6 {
        6
    } else {
        return None;
    };
    Some(Shape {
        context_words: 0,
        identity_words,
        exact_removal: false,
    })
}
