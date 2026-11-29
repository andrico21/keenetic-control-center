//! MCP client writes on a router answering the real KN-1811 5.1.10 hotspot shape.

#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    reason = "acceptance tests assert wire contracts"
)]
mod tests {
    use kcc_testkit::{FakeRouter, model::Profile};
    use serde_json::{Value, json};

    use crate::lab::{Lab, TestResult, admin};

    /// The real-shape fixture's unregistered client.
    const CLIENT: &str = "02:00:00:00:13:02";

    /// Todo 29: `kcc_clients_write` changes access and policy on a real-shaped hotspot.
    ///
    /// Both changes on a client of a `{"host":[...]}` answer are read back and leave the
    /// configuration unsaved. The fixture lists the client as `deny`, so the `permit`
    /// read-back can fail.
    #[tokio::test]
    async fn access_and_policy_apply_on_a_real_shaped_hotspot() -> TestResult {
        let hotspot: Value = serde_json::from_str(include_str!(
            "../../../kcc-testkit/fixtures/KN-1811/real-5.1.10/show-ip-hotspot.json"
        ))?;
        let fake = FakeRouter::builder(Profile::default())
            .show_fixture("ip/hotspot", hotspot)
            .build()?;
        let lab = Lab::start(vec![("lab-1", fake)], admin()).await?;

        for (input, line) in [
            (
                json!({"host":"lab-1","op":"access","mac":CLIENT,"permit":true,"value":"host-2"}),
                format!("ip hotspot host {CLIENT} permit"),
            ),
            (
                json!({"host":"lab-1","op":"policy","mac":CLIENT,"interface":"Policy0"}),
                format!("ip hotspot host {CLIENT} policy Policy0"),
            ),
        ] {
            let reply = lab.call("kcc_clients_write", input, false).await?;
            assert_eq!(reply.value()?.get("unsaved"), Some(&json!(true)), "{line}");
            let running = lab.router("lab-1")?.running_config_text();
            assert!(running.contains(&line), "{line}: {running}");
        }
        lab.stop().await
    }
}
