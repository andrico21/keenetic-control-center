//! The server of a PPP connection and the far end of an IP tunnel are secrets of a JSON answer
//! too, found by where they stand and not by a name every other member shares.

#[cfg(test)]
#[expect(
    clippy::missing_panics_doc,
    reason = "test code fails by panicking and is not rendered API documentation"
)]
mod tests {
    use kcc_config::mask::{mask_json, mask_reply};
    use serde_json::json;

    /// A string `peer` of an interface and the `destination` of its `tunnel` are masked at any
    /// depth; the WireGuard peer rows, `peer-isolation` and every other `destination` are not.
    #[test]
    fn a_ppp_server_and_a_tunnel_far_end_are_masked_and_their_neighbours_are_not() {
        let mut value = json!({"interface": {
            "PPTP0": {"peer": "host-5.example.test", "tunnel": {"destination": "198.51.100.7",
                "source": "192.0.2.5"}},
            "Wireguard0": {"wireguard": {"peer": [{"public-key": "k1", "endpoint": "192.0.2.9"}]}},
            "Bridge0": {"peer-isolation": true},
        }, "ip": {"route": {"destination": "192.0.2.0/24"}}});
        mask_json(&mut value, "<redacted>");
        assert_eq!(
            value,
            json!({"interface": {
                "PPTP0": {"peer": "<redacted>", "tunnel": {"destination": "<redacted>",
                    "source": "192.0.2.5"}},
                "Wireguard0": {"wireguard": {"peer": [{"public-key": "k1", "endpoint": "192.0.2.9"}]}},
                "Bridge0": {"peer-isolation": true},
            }, "ip": {"route": {"destination": "192.0.2.0/24"}}})
        );
    }

    /// A router answer shown to a caller without the right to see secrets hides them too.
    #[test]
    fn a_reply_shown_without_the_right_hides_the_server_and_the_far_end() {
        let mut value = json!({"PPTP0": {"peer": "host-5.example.test"},
            "GRE0": {"tunnel": {"destination": "198.51.100.7"}}});
        mask_reply(&mut value, "<redacted>");
        assert_eq!(
            value,
            json!({"PPTP0": {"peer": "<redacted>"}, "GRE0": {"tunnel": {"destination": "<redacted>"}}})
        );
    }
}
