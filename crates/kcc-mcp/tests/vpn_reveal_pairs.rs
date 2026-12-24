//! Each WireGuard key the MCP read tools return sits under its own connection and peer
//! (todo 40).
//!
//! Two connections with two peers each, whose public keys share 38 characters and whose keys
//! are all different, are read by an administrator through `kcc_vpn_clients_read` and
//! `kcc_interfaces_read`: a key under the wrong peer, or the keys of the first connection
//! returned for the second, would be a disclosure to the wrong target.
extern crate alloc;

#[expect(
    dead_code,
    reason = "the shared MCP session support; this suite needs part of it"
)]
#[path = "support/lab.rs"]
mod lab;
#[path = "../../kcc-domain/tests/vpn_reveal_pairs/placed.rs"]
mod placed;
#[path = "../../kcc-domain/tests/vpn_reveal_pairs/planted.rs"]
mod planted;

#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    reason = "acceptance assertions establish the MCP tool contract"
)]
mod tests {
    use kcc_testkit::{FakeRouter, log_capture, model::Profile};
    use serde_json::{Value, json};

    use super::{
        lab::{Lab, TestResult, admin},
        placed::{assert_clients, assert_interface, assert_interfaces},
        planted::Planted,
    };

    /// The payload of the successful call of `tool` with `call`.
    async fn payload(lab: &Lab, tool: &str, call: Value) -> TestResult<Value> {
        let reply = lab.call(tool, call, false).await?;
        reply
            .value()?
            .get("value")
            .cloned()
            .ok_or_else(|| format!("{tool}: no value in {reply:?}").into())
    }

    /// Todo 40: every key an administrator's MCP reads return is under its own connection and
    /// peer.
    ///
    /// `kcc_vpn_clients_read`, `kcc_interfaces_read` `list` and `get` of each connection, the
    /// second included, place every private and preshared key at the member of its own
    /// connection and peer, return no key of a connection the call was not about, and never
    /// the private key of the status answer; no log line or audit entry holds any planted key.
    #[tokio::test]
    #[expect(
        clippy::significant_drop_tightening,
        reason = "an rmcp session's message queue names a tokio permit in its type; no lock is held"
    )]
    async fn every_returned_key_sits_under_its_own_connection_and_peer() -> TestResult {
        let planted = Planted::new();
        let (shown, configured) = planted.answers()?;
        let (captured, _guard) = log_capture::start_masked(false);
        let fake = FakeRouter::builder(Profile::default())
            .show_fixture("interface", shown)
            .rc_fixture("/interface", configured)
            .build()?;
        let lab = Lab::start(vec![("lab-1", fake)], admin()).await?;
        let clients = payload(
            &lab,
            "kcc_vpn_clients_read",
            json!({"host": "lab-1", "op": "interfaces"}),
        )
        .await?;
        let list = payload(
            &lab,
            "kcc_interfaces_read",
            json!({"host": "lab-1", "op": "list"}),
        )
        .await?;
        let mut singles = Vec::new();
        for connection in &planted.connections {
            singles.push(
                payload(
                    &lab,
                    "kcc_interfaces_read",
                    json!({"host": "lab-1", "op": "get", "name": connection.name}),
                )
                .await?,
            );
        }
        let audit = format!("{:?}", lab.audit()?);
        lab.stop().await?;

        assert_clients(&clients, &planted, &[0, 1]);
        assert_interfaces(&list, &planted, &[0, 1]);
        for (index, single) in singles.iter().enumerate() {
            assert_interface(single, &planted, index);
        }
        for outside in [audit, captured.text()] {
            for connection in &planted.connections {
                let [first, second] = &connection.peers;
                for key in [
                    &connection.private,
                    &connection.status_private,
                    &first.preshared,
                    &second.preshared,
                ] {
                    assert!(!outside.contains(key.as_str()), "a key outside the results");
                }
            }
        }
        Ok(())
    }
}
