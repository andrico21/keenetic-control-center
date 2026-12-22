//! `kcc_vpn_clients_write` `tunnel_add` of an OpenVPN or WireGuard connection on a router that
//! reports KeeneticOS 5.2: the router fetches the profile at the address in `peer`, which is in
//! no reply; an address the planner refuses sends nothing, and an import over a connection that
//! exists needs the confirmation of a destructive change.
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
    use std::process;

    use kcc_testkit::{FakeRouter, Handle, RequestRecord, model::Profile};
    use serde_json::{Value, json};

    use super::lab::{Lab, TestResult, admin};

    /// The address a profile is planted at, with a token in its query.
    fn address() -> String {
        format!(
            "https://profiles.example.test/p/planted-path-{pid}?token=planted-token-{pid}",
            pid = process::id()
        )
    }

    /// The parser lines the router received.
    fn lines_sent(router: &Handle) -> usize {
        router
            .request_log()
            .iter()
            .flat_map(RequestRecord::commands)
            .count()
    }

    /// A router that reports 5.2.2.
    fn router() -> TestResult<FakeRouter> {
        Ok(FakeRouter::builder(Profile::default())
            .firmware("5.2.2", "5.02.C.2.0-1")
            .build()?)
    }

    /// What `kcc_vpn_clients_read` answers for `op`, as text.
    async fn shown(lab: &Lab, op: &str) -> TestResult<String> {
        let read = lab
            .call(
                "kcc_vpn_clients_read",
                json!({"host": "lab-1", "op": op}),
                false,
            )
            .await?;
        Ok(format!("{read:?}"))
    }

    /// The arguments of an import of `kind` as `name`.
    fn import(kind: &str, name: &str, peer: &str) -> Value {
        json!({
            "host": "lab-1", "op": "tunnel_add", "kind": kind, "name": name,
            "peer": peer, "enabled": true
        })
    }

    /// Both kinds are imported and brought up, and the address is in no reply.
    #[tokio::test]
    async fn a_profile_is_imported_and_its_address_is_in_no_reply() -> TestResult {
        let url = address();
        let lab = Lab::start(vec![("lab-1", router()?)], admin()).await?;
        for (kind, name) in [("openvpn", "OpenVPN0"), ("wireguard", "Wireguard1")] {
            let added = lab
                .call("kcc_vpn_clients_write", import(kind, name, &url), false)
                .await?;
            assert_eq!(added.error(), None, "{kind}: {added:?}");
            let text = format!("{added:?}");
            assert!(
                !text.contains(&url) && !text.contains("planted-token"),
                "{text}"
            );
        }
        let tunnels = shown(&lab, "tunnels").await?;
        let clients = shown(&lab, "interfaces").await?;
        assert!(
            tunnels.contains("OpenVPN0") && !tunnels.contains("Wireguard1"),
            "{tunnels}"
        );
        assert!(clients.contains("Wireguard1"), "{clients}");
        lab.stop().await
    }

    /// An address the planner refuses is refused as invalid, with no line sent.
    #[tokio::test]
    async fn an_address_the_planner_refuses_is_refused_before_any_line_is_sent() -> TestResult {
        let lab = Lab::start(vec![("lab-1", router()?)], admin()).await?;
        for peer in [
            "ftp://profiles.example.test/p",
            "https://user:word@profiles.example.test/p",
            "https://profiles.example.test/p;reboot",
            "https://localhost/p",
            "profiles.example.test",
        ] {
            let reply = lab
                .call(
                    "kcc_vpn_clients_write",
                    import("openvpn", "OpenVPN0", peer),
                    false,
                )
                .await?;
            assert_eq!(
                reply.error(),
                Some("validation_failed"),
                "{peer}: {reply:?}"
            );
        }
        assert_eq!(lines_sent(lab.router("lab-1")?), 0);
        lab.stop().await
    }

    /// An import over a connection that exists is refused without `confirm` and runs with it.
    #[tokio::test]
    async fn an_import_over_an_existing_connection_needs_the_confirmation() -> TestResult {
        let url = address();
        let lab = Lab::start(vec![("lab-1", router()?)], admin()).await?;
        assert!(lab.router("lab-1")?.configure("interface OpenVPN0"));
        let before = lines_sent(lab.router("lab-1")?);

        let asked = lab
            .call(
                "kcc_vpn_clients_write",
                import("openvpn", "OpenVPN0", &url),
                false,
            )
            .await?;
        assert!(asked.error().is_some(), "{asked:?}");
        assert_eq!(lines_sent(lab.router("lab-1")?), before);

        let confirmed = json!({
            "host": "lab-1", "op": "tunnel_add", "kind": "openvpn", "name": "OpenVPN0",
            "peer": url, "enabled": true, "confirm": true
        });
        let done = lab.call("kcc_vpn_clients_write", confirmed, false).await?;
        assert_eq!(done.error(), None, "{done:?}");
        assert!(lines_sent(lab.router("lab-1")?) > before);
        lab.stop().await
    }
}
