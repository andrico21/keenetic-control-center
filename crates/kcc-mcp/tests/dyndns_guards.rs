//! `kcc_dyndns_write` changes one option per call, so a service kcc cannot set is cleared
//! only by the call that says so; and `kcc_wifi_write` asks for `confirm` before it sets a
//! whitelist over an empty list, even on an access point kcc does not use.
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

    #[tokio::test]
    async fn a_service_kcc_cannot_set_stays_when_another_option_is_changed() -> TestResult {
        let fake = FakeRouter::builder(Profile::default())
            .reached_directly()
            .build()?;
        let lab = Lab::start(vec![("lab-1", fake)], admin()).await?;
        for line in [
            "dyndns profile gamma type dynu",
            "dyndns profile gamma domain gamma.example.invalid",
        ] {
            assert!(lab.router("lab-1")?.configure(line), "{line}");
        }

        for call in [
            json!({"host":"lab-1","op":"domain","name":"gamma","domain":"next.example.invalid"}),
            json!({"host":"lab-1","op":"username","name":"gamma","username":"user-1"}),
            json!({"host":"lab-1","op":"url","name":"gamma","url":"https://example.invalid/Path"}),
            json!({"host":"lab-1","op":"send_address","name":"gamma","send_address":true}),
            json!({"host":"lab-1","op":"update_interval","name":"gamma","minutes":15_u32}),
        ] {
            let done = lab.call("kcc_dyndns_write", call.clone(), false).await?;
            assert_eq!(done.error(), None, "{call}: {done:?}");
        }
        let running = lab.router("lab-1")?.running_config_text();
        assert!(running.contains(" type dynu"), "{running}");

        for call in [
            json!({"host":"lab-1","op":"service","name":"gamma","service":"regru"}),
            json!({"host":"lab-1","op":"service","name":"gamma"}),
        ] {
            let refused = lab.call("kcc_dyndns_write", call.clone(), false).await?;
            assert!(refused.error().is_some(), "{call}: {refused:?}");
        }
        assert_eq!(lab.router("lab-1")?.running_config_text(), running);

        let cleared = lab
            .call(
                "kcc_dyndns_write",
                json!({"host":"lab-1","op":"service","name":"gamma","clear":true}),
                false,
            )
            .await?;
        assert_eq!(cleared.error(), None, "{cleared:?}");
        assert!(
            !lab.router("lab-1")?
                .running_config_text()
                .contains(" type ")
        );
        lab.stop().await
    }

    #[tokio::test]
    async fn a_whitelist_over_an_empty_list_needs_confirm_even_off_the_management_path()
    -> TestResult {
        let fake = FakeRouter::builder(Profile::default())
            .reached_directly()
            .build()?;
        let lab = Lab::start(vec![("lab-1", fake)], admin()).await?;
        let other = "WifiMaster1/AccessPoint0";
        let before = lab.router("lab-1")?.running_config_text();

        let unconfirmed = lab
            .call(
                "kcc_wifi_write",
                json!({"host":"lab-1","op":"acl_type","name":other,"value":"permit"}),
                false,
            )
            .await?;
        assert_eq!(
            unconfirmed.error(),
            Some("confirm_required"),
            "{unconfirmed:?}"
        );
        assert_eq!(lab.router("lab-1")?.running_config_text(), before);

        let confirmed = lab
            .call(
                "kcc_wifi_write",
                json!({"host":"lab-1","op":"acl_type","name":other,"value":"permit","confirm":true}),
                false,
            )
            .await?;
        assert_eq!(confirmed.error(), None, "{confirmed:?}");
        assert!(
            lab.router("lab-1")?
                .running_config_text()
                .contains("mac access-list type permit")
        );

        // A list that names a client is set without asking.
        for call in [
            json!({"host":"lab-1","op":"acl_type","name":other,"value":"none"}),
            json!({"host":"lab-1","op":"acl_address","name":other,"value":"02:00:00:00:00:01"}),
            json!({"host":"lab-1","op":"acl_type","name":other,"value":"permit"}),
        ] {
            let done = lab.call("kcc_wifi_write", call.clone(), false).await?;
            assert_eq!(done.error(), None, "{call}: {done:?}");
        }
        lab.stop().await
    }
}
