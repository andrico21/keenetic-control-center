//! `kcc_wifi_write` `channel`: a channel number, `auto`, and nothing that is no channel.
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
    use serde_json::json;

    use super::lab::{Lab, TestResult, admin};

    /// Todo 34: a channel number is applied and read back; a value that is no channel is
    /// refused before the router is asked.
    #[tokio::test]
    async fn a_channel_number_is_applied_and_a_wrong_one_is_refused() -> TestResult {
        let fake = FakeRouter::builder(Profile::default()).build()?;
        let lab = Lab::start(vec![("lab-1", fake)], admin()).await?;

        let applied = lab
            .call(
                "kcc_wifi_write",
                json!({"host":"lab-1","op":"channel","name":"WifiMaster1","value":"36"}),
                false,
            )
            .await?;

        assert_eq!(applied.error(), None, "{applied:?}");
        assert_eq!(applied.value()?.get("applied"), Some(&json!(true)));
        let running = lab.router("lab-1")?.running_config_text();
        assert!(running.contains("channel 36"), "{running}");
        let refused = lab
            .call(
                "kcc_wifi_write",
                json!({"host":"lab-1","op":"channel","name":"WifiMaster1","value":"0"}),
                false,
            )
            .await?;
        assert_eq!(refused.error(), Some("validation_failed"), "{refused:?}");
        assert_eq!(lab.router("lab-1")?.running_config_text(), running);
        lab.stop().await
    }
}
