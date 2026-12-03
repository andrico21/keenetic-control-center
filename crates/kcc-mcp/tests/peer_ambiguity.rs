//! A WireGuard peer key that the router lists twice is not removed through MCP.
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
    use kcc_testkit::{FakeRouter, FaultInjection, model::Profile};
    use serde_json::json;

    use super::lab::{Lab, TestResult, admin};

    /// A WireGuard-shaped key made at run time: 43 characters of base64 and the padding, the
    /// last character of the body chosen by `byte`.
    fn key(byte: u8) -> String {
        format!(
            "{}{}=",
            "A".repeat(42),
            char::from(b'A'.saturating_add(byte))
        )
    }

    /// Todo 36: a router whose `interface` node lists the peer key twice makes the removal
    /// `validation_failed`, and the router is sent no removal.
    #[tokio::test]
    async fn a_peer_key_the_router_lists_twice_is_validation_failed_and_nothing_is_sent()
    -> TestResult {
        let peer = key(1);
        let faults = FaultInjection::default().rc_override(
            "/interface/Wireguard7/wireguard/peer",
            json!([{"key": peer}, {"key": peer}]),
        );
        let fake = FakeRouter::builder(Profile::default())
            .faults(faults)
            .build()?;
        let lab = Lab::start(vec![("lab-1", fake)], admin()).await?;
        for line in [
            "interface Wireguard7".to_owned(),
            format!("interface Wireguard7 wireguard peer {peer}"),
        ] {
            assert!(lab.router("lab-1")?.configure(&line), "{line}");
        }

        let reply = lab
            .call(
                "kcc_vpn_clients_write",
                json!({"host":"lab-1","op":"wireguard_peer","name":"Wireguard7","public_key":peer,"remove":true,"confirm":true}),
                false,
            )
            .await?;

        assert_eq!(reply.error(), Some("validation_failed"), "{reply:?}");
        let removals: Vec<String> = lab
            .router("lab-1")?
            .request_log()
            .iter()
            .flat_map(|record| {
                record
                    .commands()
                    .flatten()
                    .map(str::to_owned)
                    .collect::<Vec<_>>()
            })
            .filter(|line| line.starts_with("no "))
            .collect();
        assert!(removals.is_empty(), "nothing sent: {removals:?}");
        lab.stop().await
    }
}
