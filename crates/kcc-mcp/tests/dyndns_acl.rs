//! `kcc_dyndns_read`, `kcc_dyndns_write` and the access list operations of `kcc_wifi_read` and
//! `kcc_wifi_write`: the profile password is never returned or logged, a failed addition
//! says what is left, and a change that can shut a client out needs `confirm`.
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

    use kcc_app::permissions::{Permission, Role};
    use kcc_testkit::{FakeRouter, FaultInjection, leak::contains_secret, model::Profile};
    use serde_json::json;

    use super::lab::{Lab, TestResult, admin};

    /// The write a profile `alpha` needs, with the password `secret`.
    fn create(secret: &str) -> serde_json::Value {
        json!({
            "host": "lab-1", "op": "create", "name": "alpha", "service": "noip",
            "domain": "alpha.example.invalid", "username": "user-1", "password": secret,
            "send_address": true, "minutes": 20
        })
    }

    #[tokio::test]
    async fn a_profile_is_created_read_and_removed_and_its_password_is_never_returned() -> TestResult
    {
        let fake = FakeRouter::builder(Profile::default()).build()?;
        let lab = Lab::start(vec![("lab-1", fake)], admin()).await?;
        let secret = format!("mcp-secret-{}", process::id());

        let created = lab.call("kcc_dyndns_write", create(&secret), false).await?;

        assert_eq!(created.error(), None, "{created:?}");
        assert!(!format!("{created:?}").contains(&secret));
        let running = lab.router("lab-1")?.running_config_text();
        for expected in [
            " type noip",
            " domain alpha.example.invalid",
            " username user-1",
            " password ns3 ",
        ] {
            assert!(running.contains(expected), "{expected}: {running}");
        }
        assert!(!contains_secret(&running, &secret));
        let read = lab
            .call(
                "kcc_dyndns_read",
                json!({"host":"lab-1","op":"profiles"}),
                false,
            )
            .await?;
        assert_eq!(read.error(), None, "{read:?}");
        let shown = read.value()?.to_string();
        assert!(
            shown.contains("alpha") && shown.contains("password-set"),
            "{shown}"
        );
        assert!(!contains_secret(&shown, &secret));
        let state = lab
            .call(
                "kcc_dyndns_read",
                json!({"host":"lab-1","op":"state"}),
                false,
            )
            .await?;
        assert_eq!(state.error(), None, "{state:?}");
        let updaters = lab
            .call(
                "kcc_dyndns_read",
                json!({"host":"lab-1","op":"updaters"}),
                false,
            )
            .await?;
        assert!(updaters.value()?.to_string().contains("duckdns"));
        let audit = format!("{:?}", lab.audit()?);
        assert!(!contains_secret(&audit, &secret));

        let removed = lab
            .call(
                "kcc_dyndns_write",
                json!({"host":"lab-1","op":"remove","name":"alpha"}),
                false,
            )
            .await?;
        assert_eq!(removed.error(), None, "{removed:?}");
        assert!(
            !lab.router("lab-1")?
                .running_config_text()
                .contains("dyndns profile")
        );
        let again = lab
            .call(
                "kcc_dyndns_write",
                json!({"host":"lab-1","op":"remove","name":"alpha"}),
                false,
            )
            .await?;
        assert!(
            again.error().is_some(),
            "a removal of nothing is refused: {again:?}"
        );
        lab.stop().await
    }

    #[tokio::test]
    async fn a_failed_addition_names_what_is_left_and_values_are_checked_first() -> TestResult {
        let fake = FakeRouter::builder(Profile::default())
            .faults(FaultInjection::default().fail_parse_matching("domain", 1))
            .build()?;
        let lab = Lab::start(vec![("lab-1", fake)], admin()).await?;

        let failed = lab
            .call("kcc_dyndns_write", create("pw-1-pw-1"), false)
            .await?;

        assert!(failed.error().is_some(), "{failed:?}");
        let said = failed
            .failure()
            .map_or_else(String::new, ToString::to_string);
        assert!(said.contains("alpha") && said.contains("removed"), "{said}");
        assert!(
            !lab.router("lab-1")?
                .running_config_text()
                .contains("dyndns profile")
        );
        let before = lab.router("lab-1")?.running_config_text();
        for bad in [
            json!({"host":"lab-1","op":"create","name":"bad name","service":"noip","domain":"a.example.invalid"}),
            json!({"host":"lab-1","op":"create","name":"alpha","service":"noip","domain":"a..b"}),
            json!({"host":"lab-1","op":"create","name":"alpha","service":"dynu","domain":"a.example.invalid"}),
            json!({"host":"lab-1","op":"create","name":"alpha","service":"noip","domain":"a.example.invalid","password":"x"}),
            json!({"host":"lab-1","op":"create","name":"alpha","service":"noip","domain":"a.example.invalid","seconds":5_u32}),
            json!({"host":"lab-1","op":"domain","name":"ghost","domain":"a.example.invalid"}),
        ] {
            let refused = lab.call("kcc_dyndns_write", bad.clone(), false).await?;
            assert!(refused.error().is_some(), "{bad}: {refused:?}");
        }
        assert_eq!(
            lab.router("lab-1")?.running_config_text(),
            before,
            "nothing sent"
        );
        lab.stop().await
    }

    #[tokio::test]
    async fn an_access_list_is_read_and_changed_and_a_lockout_needs_confirm() -> TestResult {
        let fake = FakeRouter::builder(Profile::default()).build()?;
        let lab = Lab::start(vec![("lab-1", fake)], admin()).await?;
        let other = "WifiMaster1/AccessPoint0";
        let managed = "WifiMaster0/AccessPoint0";

        // A list with no reported type may shut a client out, so its first change is the one
        // that needs no confirmation: a type of none.
        let open = lab
            .call(
                "kcc_wifi_write",
                json!({"host":"lab-1","op":"acl_type","name":other,"value":"none"}),
                false,
            )
            .await?;
        assert_eq!(open.error(), None, "{open:?}");
        let added = lab
            .call(
                "kcc_wifi_write",
                json!({"host":"lab-1","op":"acl_address","name":other,"value":"02:00:00:00:00:AB"}),
                false,
            )
            .await?;
        assert_eq!(added.error(), None, "{added:?}");
        let listed = lab
            .call("kcc_wifi_read", json!({"host":"lab-1","op":"acl"}), false)
            .await?;
        assert!(
            listed.value()?.to_string().contains("02:00:00:00:00:ab"),
            "{listed:?}"
        );

        let unconfirmed = lab
            .call(
                "kcc_wifi_write",
                json!({"host":"lab-1","op":"acl_type","name":managed,"value":"permit"}),
                false,
            )
            .await?;
        assert_eq!(
            unconfirmed.error(),
            Some("confirm_required"),
            "{unconfirmed:?}"
        );
        let confirmed = lab
            .call(
                "kcc_wifi_write",
                json!({"host":"lab-1","op":"acl_type","name":managed,"value":"permit","confirm":true}),
                false,
            )
            .await?;
        assert_eq!(confirmed.error(), None, "{confirmed:?}");

        let removed = lab
            .call(
                "kcc_wifi_write",
                json!({"host":"lab-1","op":"acl_address","name":other,"value":"02:00:00:00:00:ab","remove":true}),
                false,
            )
            .await?;
        assert_eq!(removed.error(), None, "{removed:?}");
        let multicast = format!("{}:00:5e:00:00:01", "01");
        for bad in [
            json!({"host":"lab-1","op":"acl_address","name":other,"value":multicast}),
            json!({"host":"lab-1","op":"acl_address","name":other,"value":"02:00:00:00:00:ab","remove":true}),
            json!({"host":"lab-1","op":"acl_type","name":other,"value":"maybe"}),
            json!({"host":"lab-1","op":"acl_clear","name":"Bridge9"}),
            json!({"host":"lab-1","op":"ssid","name":other,"value":"x","remove":true}),
        ] {
            let refused = lab.call("kcc_wifi_write", bad.clone(), false).await?;
            assert!(refused.error().is_some(), "{bad}: {refused:?}");
        }
        lab.stop().await
    }

    /// A viewer is refused every dynamic DNS and access list write before any request.
    #[tokio::test]
    async fn a_viewer_is_refused_every_write_before_any_request() -> TestResult {
        let viewer = Role::new(
            "viewer".to_owned(),
            [Permission::Read],
            vec!["*".to_owned()],
        );
        let fake = FakeRouter::builder(Profile::default()).build()?;
        let lab = Lab::start(vec![("lab-1", fake)], viewer).await?;
        let other = "WifiMaster1/AccessPoint0";
        let before = lab.requests("lab-1")?;
        for (tool, call) in [
            ("kcc_dyndns_write", create("pw-1-pw-1")),
            (
                "kcc_dyndns_write",
                json!({"host":"lab-1","op":"remove","name":"alpha"}),
            ),
            (
                "kcc_wifi_write",
                json!({"host":"lab-1","op":"acl_type","name":other,"value":"none"}),
            ),
            (
                "kcc_wifi_write",
                json!({"host":"lab-1","op":"acl_address","name":other,"value":"02:00:00:00:00:01"}),
            ),
            (
                "kcc_wifi_write",
                json!({"host":"lab-1","op":"acl_address","name":other,"value":"02:00:00:00:00:01","remove":true}),
            ),
            (
                "kcc_wifi_write",
                json!({"host":"lab-1","op":"acl_clear","name":other}),
            ),
        ] {
            let refused = lab.call(tool, call.clone(), false).await?;
            assert_eq!(refused.error(), Some("forbidden"), "{call}: {refused:?}");
        }
        assert_eq!(lab.requests("lab-1")?, before, "nothing was sent");
        lab.stop().await
    }
}
