//! `kcc_keendns_write` adding a published web application in two changes, changing its
//! destination and options by name: management changes ask first, a listed name, a variant of
//! one or a value the tool does not take sends nothing.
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

    /// A lab of one fake `lab-1` that publishes nothing yet.
    async fn lab() -> TestResult<Lab> {
        let fake = FakeRouter::builder(Profile::default())
            .faults(FaultInjection::default())
            .build()?;
        Lab::start(vec![("lab-1", fake)], admin()).await
    }

    /// The configuration lines the router of `lab` was sent, reads and the recovery timer
    /// excluded.
    fn written(lab: &Lab) -> TestResult<Vec<String>> {
        Ok(lab
            .router("lab-1")?
            .request_log()
            .iter()
            .flat_map(|record| record.commands().flatten().map(str::to_owned))
            .filter(|line| !line.starts_with("show ") && !line.contains("fail-safe timer"))
            .collect())
    }

    #[tokio::test]
    async fn an_entry_is_added_in_two_changes_and_changed_by_name() -> TestResult {
        let lab = lab().await?;
        let add = |confirm: bool| {
            json!({"host":"lab-1","op":"proxy_add","name":"blog","value":"HTTPS",
                "target":"192.0.2.40","port":8443_u16,"ssl_redirect":true,"access":"password",
                "confirm":confirm})
        };
        let unconfirmed = lab.call("kcc_keendns_write", add(false), false).await?;
        assert_eq!(
            unconfirmed.error(),
            Some("confirm_required"),
            "{unconfirmed:?}"
        );
        assert!(written(&lab)?.is_empty(), "nothing was sent");

        let added = lab.call("kcc_keendns_write", add(true), false).await?;

        assert_eq!(
            added.value()?.get("applied"),
            Some(&json!(true)),
            "{added:?}"
        );
        assert_eq!(
            written(&lab)?,
            [
                "ip http proxy blog",
                "ip http proxy blog upstream https 192.0.2.40 8443",
                "ip http proxy blog ssl redirect",
                "ip http proxy blog security-level private",
                "ip http proxy blog auth",
                "ip http proxy blog security-level public",
            ]
        );
        let before = written(&lab)?;
        let again = lab.call("kcc_keendns_write", add(true), false).await?;
        assert!(
            again.error().is_some(),
            "a listed name is refused: {again:?}"
        );
        for refused in [
            json!({"host":"lab-1","op":"proxy_add","name":"x","value":"ftp","target":"192.0.2.40","port":80_u16,"confirm":true}),
            json!({"host":"lab-1","op":"proxy_add","name":"x","value":"http","target":"192.0.2.40","confirm":true}),
            json!({"host":"lab-1","op":"proxy_add","name":"x","value":"http","target":"192.0.2.40","port":80_u16,"access":"all","confirm":true}),
            json!({"host":"lab-1","op":"proxy_add","name":"x y","value":"http","target":"192.0.2.40","port":80_u16,"confirm":true}),
            json!({"host":"lab-1","op":"proxy_options","name":"BLOG","ndns_domain":true,"confirm":true}),
            json!({"host":"lab-1","op":"proxy_options","name":"ghost","ndns_domain":true,"confirm":true}),
            json!({"host":"lab-1","op":"proxy_options","name":"blog","value":"http","confirm":true}),
        ] {
            let reply = lab
                .call("kcc_keendns_write", refused.clone(), false)
                .await?;
            assert!(reply.error().is_some(), "{refused}: {reply:?}");
        }
        for foreign in [
            json!({"host":"lab-1","op":"proxy_options","name":"blog","ndns_domain":true,"access":"unrestricted","confirm":true}),
            json!({"host":"lab-1","op":"proxy_options","name":"blog","ndns_domain":true,"enabled":true,"confirm":true}),
            json!({"host":"lab-1","op":"proxy_remove","name":"blog","access":"none","confirm":true}),
            json!({"host":"lab-1","op":"proxy_remove","name":"blog","ssl_redirect":true,"confirm":true}),
            json!({"host":"lab-1","op":"proxy_remove","name":"blog","target":"192.0.2.41","confirm":true}),
            json!({"host":"lab-1","op":"proxy_add","name":"x","value":"http","target":"192.0.2.40","port":80_u16,"enabled":false,"confirm":true}),
            json!({"host":"lab-1","op":"proxy_access","name":"blog","value":"none","ndns_domain":true,"confirm":true}),
        ] {
            let reply = lab
                .call("kcc_keendns_write", foreign.clone(), false)
                .await?;
            assert_eq!(
                reply.error(),
                Some("invalid_arguments"),
                "{foreign}: {reply:?}"
            );
        }
        assert_eq!(written(&lab)?, before, "refused calls send nothing");

        let changed = lab
            .call(
                "kcc_keendns_write",
                json!({"host":"lab-1","op":"proxy_options","name":"blog","ndns_domain":true,"confirm":true}),
                false,
            )
            .await?;
        assert_eq!(
            changed.value()?.get("applied"),
            Some(&json!(true)),
            "{changed:?}"
        );
        let running = lab.router("lab-1")?.running_config_text();
        assert!(
            running.contains("ip http proxy blog domain ndns"),
            "{running}"
        );
        lab.stop().await
    }
}
