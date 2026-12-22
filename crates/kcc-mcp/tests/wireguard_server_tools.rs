//! `kcc_vpn_servers_write` for a WireGuard server's listen port and client routing, and the
//! xDSL read of `kcc_interfaces_read`: the confirmation a port change needs, the refusals before
//! anything is sent and a statistics read the firmware does not have.
extern crate alloc;

#[expect(
    dead_code,
    reason = "the shared MCP session support; this suite needs part of it"
)]
#[path = "support/lab.rs"]
mod lab;

#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    reason = "acceptance assertions establish the MCP tool contract"
)]
mod tests {
    use kcc_testkit::{FakeRouter, model::Profile};
    use serde_json::{Value, json};

    use super::lab::{Lab, TestResult, admin};

    /// The whole public key of the client peer.
    fn peer() -> String {
        format!("{}=", "A".repeat(43))
    }

    /// A lab whose router has the bound WireGuard server `Wireguard0` with one client peer, and
    /// a DSL interface `Dsl0`.
    async fn lab() -> TestResult<Lab> {
        lab_with(false).await
    }

    /// [`lab`], with an interface that owns the address kcc reached the router on when `placed`:
    /// the topology then says that a change on the server does not cut kcc off.
    async fn lab_with(placed: bool) -> TestResult<Lab> {
        let mut rows = json!({
            "Wireguard0": {"type": "Wireguard", "wireguard": {
                "listen-port": 51_820_u16,
                "peer": [{"public-key": peer(), "enabled": true}],
            }},
            "Dsl0": {"id": "Dsl0", "type": "Dsl"},
        });
        if let Some(members) = rows.as_object_mut().filter(|_| placed) {
            drop(members.insert(
                "Bridge0".to_owned(),
                json!({"id": "Bridge0", "type": "Bridge", "link": "up", "state": "up",
                       "address": "127.0.0.1", "mask": "255.255.255.0"}),
            ));
        }
        let fake = FakeRouter::builder(Profile::default())
            .show_fixture("interface", rows)
            .rc_fixture(
                "/wireguard-server",
                json!({"interface": [{"interface": "Wireguard0"}]}),
            )
            .build()?;
        let lab = Lab::start(vec![("lab-1", fake)], admin()).await?;
        for line in [
            "interface Wireguard0".to_owned(),
            "interface Wireguard0 wireguard listen-port 51820".to_owned(),
            format!("interface Wireguard0 wireguard peer {}", peer()),
        ] {
            assert!(lab.router("lab-1")?.configure(&line), "{line}");
        }
        Ok(lab)
    }

    /// One `kcc_vpn_servers_write` of `arguments` on `lab-1`.
    async fn write(lab: &Lab, arguments: Value) -> TestResult<super::lab::Reply> {
        let mut call = arguments;
        if let Some(members) = call.as_object_mut() {
            drop(members.insert("host".to_owned(), json!("lab-1")));
        }
        lab.call("kcc_vpn_servers_write", call, false).await
    }

    /// A listen port change needs the confirmation of a management change and, confirmed, is
    /// applied and read back.
    #[tokio::test]
    async fn a_listen_port_change_needs_the_confirmation() -> TestResult {
        let lab = lab().await?;
        let pairs =
            json!({"op": "wireguard_listen_port", "name": "Wireguard0", "number": 51_900_u16});

        let asked = write(&lab, pairs.clone()).await?;
        assert_eq!(asked.error(), Some("confirm_required"));
        assert!(
            !lab.router("lab-1")?
                .running_config_text()
                .contains("listen-port 51900")
        );

        let mut confirmed = pairs;
        if let Some(members) = confirmed.as_object_mut() {
            drop(members.insert("confirm".to_owned(), json!(true)));
        }
        let done = write(&lab, confirmed).await?;
        assert_eq!(done.error(), None, "{done:?}");
        assert!(
            lab.router("lab-1")?
                .running_config_text()
                .contains("listen-port 51900")
        );
        lab.stop().await
    }

    /// A client's routing is changed, and bad arguments send nothing.
    ///
    /// The change needs the confirmation, since the lab router does not say which interface
    /// carries kcc; a server or peer the router does not list, a missing mode and a port of 0
    /// are refused.
    #[tokio::test]
    async fn the_routing_is_changed_and_bad_arguments_send_nothing() -> TestResult {
        let lab = lab().await?;
        let pairs = json!({"op": "wireguard_peer_routing", "name": "Wireguard0", "value": peer(), "routing": "all_traffic"});
        let asked = write(&lab, pairs.clone()).await?;
        assert_eq!(
            asked.error(),
            Some("confirm_required"),
            "this router does not say which interface carries kcc, so the plan fails closed"
        );
        let mut confirmed = pairs;
        if let Some(members) = confirmed.as_object_mut() {
            drop(members.insert("confirm".to_owned(), json!(true)));
        }
        let done = write(&lab, confirmed).await?;
        assert_eq!(done.error(), None, "{done:?}");
        assert!(
            lab.router("lab-1")?
                .running_config_text()
                .contains("allow-ips 0.0.0.0 0.0.0.0")
        );
        let before = lab.router("lab-1")?.running_config_text();
        for bad in [
            json!({"op": "wireguard_peer_routing", "name": "wireguard0", "value": peer(), "routing": "local_and_custom"}),
            json!({"op": "wireguard_peer_routing", "name": "Wireguard0", "value": peer()}),
            json!({"op": "wireguard_listen_port", "name": "Wireguard0", "number": 0_u16, "confirm": true}),
            json!({"op": "wireguard_listen_port", "name": "Wireguard9", "number": 51_900_u16, "confirm": true}),
        ] {
            let refused = write(&lab, bad.clone()).await?;
            assert!(refused.error().is_some(), "{bad}: {refused:?}");
        }
        assert_eq!(lab.router("lab-1")?.running_config_text(), before);
        lab.stop().await
    }

    /// The xDSL read of a firmware whose catalog lacks it is "not available"; a name the router
    /// does not list is refused.
    #[tokio::test]
    async fn the_dsl_read_says_not_available_where_the_firmware_lacks_it() -> TestResult {
        let lab = lab().await?;
        let reply = lab
            .call(
                "kcc_interfaces_read",
                json!({"host": "lab-1", "op": "dsl_stats", "name": "Dsl0"}),
                false,
            )
            .await?;
        let value = reply.value()?.get("value").cloned().ok_or("a value")?;
        assert_eq!(value, json!({"state": "not_available"}), "{reply:?}");
        let unlisted = lab
            .call(
                "kcc_interfaces_read",
                json!({"host": "lab-1", "op": "dsl_stats", "name": "Dsl9"}),
                false,
            )
            .await?;
        assert!(unlisted.error().is_some());
        lab.stop().await
    }

    /// The VPN client tool changes the same listen port, so it asks for the same confirmation
    /// where the topology places kcc away from the server, and nothing is sent without it.
    #[tokio::test]
    async fn the_client_tool_asks_before_changing_a_bound_servers_port() -> TestResult {
        let lab = lab_with(true).await?;
        let pairs = json!({"op": "wireguard_listen_port", "name": "Wireguard0", "number": 51_900_u16, "host": "lab-1"});
        let asked = lab
            .call("kcc_vpn_clients_write", pairs.clone(), false)
            .await?;
        assert_eq!(asked.error(), Some("confirm_required"), "{asked:?}");
        assert!(
            !lab.router("lab-1")?
                .running_config_text()
                .contains("listen-port 51900")
        );
        let mut confirmed = pairs;
        if let Some(members) = confirmed.as_object_mut() {
            drop(members.insert("confirm".to_owned(), json!(true)));
        }
        let done = lab.call("kcc_vpn_clients_write", confirmed, false).await?;
        assert_eq!(done.error(), None, "{done:?}");
        assert!(
            lab.router("lab-1")?
                .running_config_text()
                .contains("listen-port 51900")
        );
        lab.stop().await
    }
}
