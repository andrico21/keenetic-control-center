//! `kcc_keendns_write` access modes and entry removal, a booking that names a transfer code,
//! and `kcc_dns_write` removing a client's filter: management changes ask first, an unlisted
//! target sends nothing, and a transfer code never reaches a reply, the audit log or a
//! recorded request line.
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

    /// A lab of one fake `lab-1` that publishes `app-1` and `app-2`, and serves two clients a
    /// preset each.
    async fn lab() -> TestResult<Lab> {
        let fake = FakeRouter::builder(Profile::default())
            .faults(FaultInjection::default())
            .build()?;
        let lab = Lab::start(vec![("lab-1", fake)], admin()).await?;
        for line in [
            "ip http proxy app-1",
            "ip http proxy app-2",
            "dns-proxy filter assign host preset 02:00:00:00:25:01 preset-1",
            "dns-proxy filter assign host preset 02:00:00:00:25:02 preset-1",
        ] {
            assert!(lab.router("lab-1")?.configure(line), "{line}");
        }
        Ok(lab)
    }

    /// The configuration lines the router of `lab` was sent, reads excluded.
    fn written(lab: &Lab) -> TestResult<Vec<String>> {
        Ok(lab
            .router("lab-1")?
            .request_log()
            .iter()
            .flat_map(|record| record.commands().flatten().map(str::to_owned))
            .filter(|line| !line.starts_with("show "))
            .collect())
    }

    /// A transfer code made at run time: hexadecimal, like the router's.
    fn marker() -> String {
        format!("{:032x}", u128::from(u64::MAX) * 104_729)
    }

    #[tokio::test]
    async fn an_access_mode_is_a_management_change_on_a_listed_entry() -> TestResult {
        let lab = lab().await?;
        let asked = json!({"host":"lab-1","op":"proxy_access","name":"app-1","value":"password"});

        let unconfirmed = lab.call("kcc_keendns_write", asked, false).await?;
        assert_eq!(
            unconfirmed.error(),
            Some("confirm_required"),
            "{unconfirmed:?}"
        );
        assert!(written(&lab)?.is_empty(), "nothing was sent");

        let confirmed = lab
            .call(
                "kcc_keendns_write",
                json!({"host":"lab-1","op":"proxy_access","name":"app-1","value":"password","confirm":true}),
                false,
            )
            .await?;
        assert_eq!(
            confirmed.value()?.get("applied"),
            Some(&json!(true)),
            "{confirmed:?}"
        );
        let running = lab.router("lab-1")?.running_config_text();
        assert!(
            running.contains("ip http proxy app-1 security-level public"),
            "{running}"
        );
        assert!(running.contains("ip http proxy app-1 auth"), "{running}");
        assert!(!running.contains("app-2 security-level"), "{running}");

        let access = lab
            .call(
                "kcc_keendns_read",
                json!({"host":"lab-1","op":"access"}),
                false,
            )
            .await?;
        let rows = access
            .value()?
            .pointer("/value")
            .cloned()
            .unwrap_or_default();
        assert_eq!(rows.pointer("/0/mode"), Some(&json!("password")), "{rows}");
        assert_eq!(rows.pointer("/1/mode"), Some(&json!("none")), "{rows}");

        let before = written(&lab)?;
        for call in [
            json!({"host":"lab-1","op":"proxy_access","name":"ghost","value":"none","confirm":true}),
            json!({"host":"lab-1","op":"proxy_access","name":"app-1","value":"everyone","confirm":true}),
            json!({"host":"lab-1","op":"proxy_access","name":"app 1\nip http proxy x","value":"none","confirm":true}),
        ] {
            let refused = lab.call("kcc_keendns_write", call.clone(), false).await?;
            assert!(refused.error().is_some(), "{call}: {refused:?}");
        }
        assert_eq!(written(&lab)?, before, "refused calls send nothing");
        lab.stop().await
    }

    #[tokio::test]
    async fn an_entry_is_removed_after_asking_and_an_unlisted_one_is_refused() -> TestResult {
        let lab = lab().await?;
        let removal = json!({"host":"lab-1","op":"proxy","name":"app-1","enabled":false});
        let unconfirmed = lab.call("kcc_keendns_write", removal, false).await?;
        assert_eq!(
            unconfirmed.error(),
            Some("confirm_required"),
            "{unconfirmed:?}"
        );

        let removed = lab
            .call(
                "kcc_keendns_write",
                json!({"host":"lab-1","op":"proxy","name":"app-1","enabled":false,"confirm":true}),
                false,
            )
            .await?;
        assert_eq!(
            removed.value()?.get("applied"),
            Some(&json!(true)),
            "{removed:?}"
        );
        let running = lab.router("lab-1")?.running_config_text();
        assert!(!running.contains("app-1"), "{running}");
        assert!(running.contains("ip http proxy app-2"), "{running}");

        let before = written(&lab)?;
        let again = lab
            .call(
                "kcc_keendns_write",
                json!({"host":"lab-1","op":"proxy","name":"app-1","enabled":false,"confirm":true}),
                false,
            )
            .await?;
        assert!(again.error().is_some(), "{again:?}");
        assert_eq!(written(&lab)?, before);
        lab.stop().await
    }

    #[tokio::test]
    async fn a_booking_with_a_transfer_code_keeps_the_code_out_of_every_record() -> TestResult {
        let lab = lab().await?;
        let code = marker();

        let booked = lab
            .call(
                "kcc_keendns_write",
                json!({"host":"lab-1","op":"book_name","name":"label-1","value":"example.invalid",
                    "secret":code,"confirm":true}),
                false,
            )
            .await?;

        assert_eq!(
            booked.value()?.get("applied"),
            Some(&json!(true)),
            "{booked:?}"
        );
        assert!(
            !booked.value()?.to_string().contains(&code),
            "the reply holds the code"
        );
        let audit = format!("{:?}", lab.audit()?);
        assert!(!audit.contains(&code), "the audit log holds the code");
        let running = lab.router("lab-1")?.running_config_text();
        assert!(!running.contains(&code), "{running}");
        assert!(
            running.contains("ndns book-name label-1 example.invalid"),
            "{running}"
        );
        assert!(
            written(&lab)?.iter().all(|line| !line.contains(&code)),
            "a recorded request line holds the code"
        );

        let both = lab
            .call(
                "kcc_keendns_write",
                json!({"host":"lab-1","op":"book_name","name":"label-2","value":"example.invalid",
                    "target":"cloud","secret":code,"confirm":true}),
                false,
            )
            .await?;
        assert_eq!(both.error(), Some("invalid_arguments"), "{both:?}");
        let words = lab
            .call(
                "kcc_keendns_write",
                json!({"host":"lab-1","op":"book_name","name":"label-3","value":"example.invalid",
                    "secret":"not hex at all","confirm":true}),
                false,
            )
            .await?;
        assert!(words.error().is_some(), "{words:?}");
        assert!(
            !format!("{words:?}").contains("not hex at all"),
            "{words:?}"
        );
        lab.stop().await
    }

    #[tokio::test]
    async fn no_tool_issues_a_transfer_code() -> TestResult {
        let lab = lab().await?;
        let issued = lab
            .call(
                "kcc_keendns_write",
                json!({"host":"lab-1","op":"transfer_code","confirm":true}),
                false,
            )
            .await?;
        assert_eq!(issued.error(), Some("invalid_arguments"), "{issued:?}");
        assert!(written(&lab)?.is_empty(), "nothing was sent");
        lab.stop().await
    }

    #[tokio::test]
    async fn a_clients_filter_is_removed_by_the_row_the_router_lists() -> TestResult {
        let lab = lab().await?;
        let before = written(&lab)?;
        for call in [
            json!({"host":"lab-1","op":"filter_profile","client":"02:00:00:00:25:09","preset":"preset-1","remove":true}),
            json!({"host":"lab-1","op":"filter_profile","client":"02:00:00:00:25:01","preset":"preset-2","remove":true}),
            json!({"host":"lab-1","op":"filter_profile","client":"02:00:00:00:25:01","profile":"preset-1","remove":true}),
            json!({"host":"lab-1","op":"filter_profile","remove":true}),
        ] {
            let refused = lab.call("kcc_dns_write", call.clone(), false).await?;
            assert!(refused.error().is_some(), "{call}: {refused:?}");
        }
        assert_eq!(written(&lab)?, before, "refused calls send nothing");

        let removed = lab
            .call(
                "kcc_dns_write",
                json!({"host":"lab-1","op":"filter_profile","client":"02:00:00:00:25:01","preset":"preset-1","remove":true}),
                false,
            )
            .await?;

        assert_eq!(
            removed.value()?.get("applied"),
            Some(&json!(true)),
            "{removed:?}"
        );
        let running = lab.router("lab-1")?.running_config_text();
        assert!(!running.contains("02:00:00:00:25:01 preset-1"), "{running}");
        assert!(running.contains("02:00:00:00:25:02 preset-1"), "{running}");
        lab.stop().await
    }
}
