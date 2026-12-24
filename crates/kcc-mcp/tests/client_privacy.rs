//! `redact_clients_in_mcp` over a real session: what a client sees in results and in the
//! progress notifications of a running tool.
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
    reason = "acceptance assertions establish the privacy contract"
)]
mod tests {
    use kcc_app::settings::PrivacyConfig;
    use kcc_testkit::{FakeRouter, model::Profile};
    use serde_json::{Value, json};

    use super::lab::{Lab, TestResult, admin};

    /// E-05: with `redact_clients_in_mcp` on, the progress messages of a running diagnostic
    /// pass through the pseudonymizer: no address of the router's reply reaches the client.
    #[tokio::test]
    async fn progress_messages_are_pseudonymized() -> TestResult {
        let mut privacy = PrivacyConfig::default();
        privacy.redact_clients_in_mcp = true;
        let mut lab = Lab::start_with_privacy(
            vec![("lab-1", FakeRouter::builder(Profile::default()).build()?)],
            admin(),
            true,
            privacy,
        )
        .await?;
        let started = lab
            .call(
                "kcc_diagnostics_write",
                json!({"host": "lab-1", "op": "traceroute", "arguments": {"host": "192.0.2.1"}}),
                true,
            )
            .await?;
        assert_eq!(started.value()?.get("status"), Some(&json!("completed")));
        let messages: Vec<String> = lab
            .progress_received()
            .await
            .into_iter()
            .filter_map(|progress| progress.message)
            .collect();
        assert!(!messages.is_empty(), "no progress notification arrived");
        assert!(
            messages
                .iter()
                .all(|message| !message.contains("192.0.2.") && !message.contains("198.51.100.")),
            "{messages:?}"
        );
        lab.stop().await
    }

    /// Todo 35: the clients read of a real-shaped hotspot carries the `ssdp` object a device
    /// announces, and with `redact_clients_in_mcp` on its name is a pseudonym.
    ///
    /// With the setting off the read returns the announced name; with it on the name is a
    /// client pseudonym, nothing of it is left in the result and the device's maker stays.
    #[tokio::test]
    #[expect(
        clippy::significant_drop_tightening,
        reason = "an rmcp session's message queue names a tokio permit in its type; no lock is held"
    )]
    async fn an_announced_device_name_is_pseudonymized() -> TestResult {
        for redact in [false, true] {
            let hotspot: Value = serde_json::from_str(include_str!(
                "../../kcc-testkit/fixtures/KN-1811/real-5.1.10/show-ip-hotspot.json"
            ))?;
            let mut privacy = PrivacyConfig::default();
            privacy.redact_clients_in_mcp = redact;
            let fake = FakeRouter::builder(Profile::default())
                .show_fixture("ip/hotspot", hotspot)
                .build()?;
            let lab =
                Lab::start_with_privacy(vec![("lab-1", fake)], admin(), false, privacy).await?;
            let reply = lab
                .call(
                    "kcc_clients_read",
                    json!({"host": "lab-1", "op": "list"}),
                    false,
                )
                .await?;
            let value = reply.value()?;
            let ssdp = value
                .get("value")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .find_map(|client| client.get("ssdp"))
                .ok_or("a client with an ssdp object")?;
            let name = ssdp
                .get("name")
                .and_then(Value::as_str)
                .ok_or("ssdp name")?;
            assert_eq!(name == "device-1", !redact, "{name}");
            assert_eq!(name.starts_with("client-"), redact, "{name}");
            assert_eq!(ssdp.get("manufacturer"), Some(&json!("maker-1")));
            assert_eq!(value.to_string().contains("device-1"), !redact);
            lab.stop().await?;
        }
        Ok(())
    }
}
