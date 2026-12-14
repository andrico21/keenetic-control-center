//! The tunnel leaves of the simulator's CLI grammar: the server of a PPP connection and the
//! ends of an IP tunnel, beneath `interface <name>`.

use super::rules::{LeafRule, leaf};

/// Tunnel leaves beneath `interface <name>`.
pub(super) const TUNNEL_RULES: &[LeafRule] = &[
    leaf(&["peer"], 2, Some(2), 1),
    leaf(&["tunnel", "source"], 3, Some(3), 2),
    leaf(&["tunnel", "destination"], 3, Some(3), 2),
    leaf(&["tunnel", "eoip", "id"], 4, Some(4), 3),
    leaf(&["tunnel", "gre", "keepalive"], 4, Some(5), 3),
];
