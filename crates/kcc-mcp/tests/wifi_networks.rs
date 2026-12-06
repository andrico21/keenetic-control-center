//! `kcc_wifi_read` `networks` and the `kcc_wifi_write` network and radio option operations:
//! read, switched, given an 802.11r key, added and removed, with the permission, the
//! confirmation and the secret rules of the other write tools.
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
    use kcc_testkit::{FakeRouter, model::Profile};
    use serde_json::{Value, json};

    use super::lab::{Lab, TestResult, admin};

    /// The fake router of every test.
    fn router() -> TestResult<FakeRouter> {
        Ok(FakeRouter::builder(Profile::default()).build()?)
    }

    /// Gives the router two networks, the first holding an 802.11r key and a password built
    /// from `key` and `password`.
    fn seed(lab: &Lab, key: &str, password: &str) -> TestResult {
        for line in [
            "mws wlan network-1",
            "mws wlan network-1 ssid name ssid-1",
            "mws wlan network-1 bind Bridge0",
            "mws wlan network-1 enable",
            &format!("mws wlan network-1 wpa psk {password}"),
            &format!("mws wlan network-1 ft iapp key {key}"),
            "mws wlan network-2",
            "mws wlan network-2 ssid name ssid-2",
            "mws wlan network-2 bind Bridge1",
        ] {
            assert!(lab.router("lab-1")?.configure(line), "{line}");
        }
        Ok(())
    }

    /// The marker of a planted secret.
    fn marker(kind: &str) -> String {
        format!("planted-{kind}-{}", process::id())
    }

    #[tokio::test]
    async fn networks_are_read_without_a_secret_and_a_switch_is_applied() -> TestResult {
        let (key, password) = (marker("key"), marker("password"));
        let lab = Lab::start(vec![("lab-1", router()?)], admin()).await?;
        seed(&lab, &key, &password)?;

        let read = lab
            .call(
                "kcc_wifi_read",
                json!({"host":"lab-1","op":"networks"}),
                false,
            )
            .await?;
        let shown = read.value()?.to_string();
        assert!(
            !shown.contains(&key) && !shown.contains(&password),
            "{shown}"
        );
        let networks = read
            .value()?
            .get("value")
            .and_then(Value::as_array)
            .ok_or("a list")?;
        assert_eq!(networks.len(), 2);
        assert_eq!(
            networks.first().and_then(|n| n.get("ft-key-set")),
            Some(&json!(true))
        );

        let applied = lab
            .call(
                "kcc_wifi_write",
                json!({"host":"lab-1","op":"network_isolation","name":"network-1","enabled":true}),
                false,
            )
            .await?;
        assert_eq!(applied.error(), None, "{applied:?}");
        let running = lab.router("lab-1")?.running_config_text();
        assert!(running.contains("peer-isolation"), "{running}");
        let unknown = lab
            .call(
                "kcc_wifi_write",
                json!({"host":"lab-1","op":"network_isolation","name":"network-9","enabled":true}),
                false,
            )
            .await?;
        assert_eq!(unknown.error(), Some("validation_failed"), "{unknown:?}");
        assert!(
            !lab.router("lab-1")?
                .running_config_text()
                .contains("network-9")
        );
        let missing = lab
            .call(
                "kcc_wifi_write",
                json!({"host":"lab-1","op":"network_isolation","name":"network-1"}),
                false,
            )
            .await?;
        assert_eq!(missing.error(), Some("invalid_arguments"), "{missing:?}");
        lab.stop().await
    }

    #[tokio::test]
    async fn the_ft_key_and_a_new_password_reach_the_router_and_no_result_or_audit() -> TestResult {
        let (old, new, password) = (marker("old-key"), marker("new-key"), marker("new-password"));
        let lab = Lab::start(vec![("lab-1", router()?)], admin()).await?;
        seed(&lab, &old, &marker("password"))?;

        let key = lab
            .call(
                "kcc_wifi_write",
                json!({"host":"lab-1","op":"network_ft_key","name":"network-1","secret":new}),
                false,
            )
            .await?;
        let added = lab
            .call(
                "kcc_wifi_write",
                json!({"host":"lab-1","op":"network_add","name":"network-3","value":"ssid-3","secret":password,"segment":"Bridge0","mode":"wpa3"}),
                false,
            )
            .await?;

        for reply in [&key, &added] {
            assert_eq!(reply.error(), None, "{reply:?}");
            let shown = reply.value()?.to_string();
            assert!(
                !shown.contains(&new) && !shown.contains(&password),
                "{shown}"
            );
        }
        let running = lab.router("lab-1")?.running_config_text();
        assert!(running.contains(&format!("ft iapp key {new}")), "{running}");
        assert!(
            !running.contains(&password),
            "the router stores the password encoded"
        );
        assert!(running.contains("mws wlan network-3"), "{running}");
        let audit = serde_json::to_string(&lab.audit()?)?;
        assert!(
            !audit.contains(&new) && !audit.contains(&old) && !audit.contains(&password),
            "{audit}"
        );
        let clear = lab
            .call(
                "kcc_wifi_write",
                json!({"host":"lab-1","op":"network_ft_key","name":"network-1","enabled":false}),
                false,
            )
            .await?;
        assert_eq!(clear.error(), None, "{clear:?}");
        assert!(!lab.router("lab-1")?.running_config_text().contains(&new));
        lab.stop().await
    }

    #[tokio::test]
    async fn removing_a_network_needs_the_management_confirmation_and_takes_only_its_group()
    -> TestResult {
        let lab = Lab::start(vec![("lab-1", router()?)], admin()).await?;
        seed(&lab, &marker("key"), &marker("password"))?;
        let args = json!({"host":"lab-1","op":"network_remove","name":"network-1"});

        let unconfirmed = lab.call("kcc_wifi_write", args.clone(), false).await?;
        assert_eq!(
            unconfirmed.error(),
            Some("confirm_required"),
            "{unconfirmed:?}"
        );
        assert!(
            lab.router("lab-1")?
                .running_config_text()
                .contains("mws wlan network-1")
        );
        let confirmed = lab
            .call(
                "kcc_wifi_write",
                json!({"host":"lab-1","op":"network_remove","name":"network-1","confirm":true}),
                true,
            )
            .await?;
        assert_eq!(confirmed.error(), None, "{confirmed:?}");
        let running = lab.router("lab-1")?.running_config_text();
        assert!(
            !running.contains("network-1") && running.contains("network-2"),
            "{running}"
        );
        lab.stop().await
    }

    #[tokio::test]
    async fn radio_options_are_applied_for_a_radio_and_refused_for_anything_else() -> TestResult {
        let lab = Lab::start(vec![("lab-1", router()?)], admin()).await?;
        seed(&lab, &marker("key"), &marker("password"))?;

        let applied = lab
            .call(
                "kcc_wifi_write",
                json!({"host":"lab-1","op":"target_waketime","name":"WifiMaster1","enabled":true}),
                false,
            )
            .await?;
        assert_eq!(applied.error(), None, "{applied:?}");
        let standard = lab
            .call(
                "kcc_wifi_write",
                json!({"host":"lab-1","op":"standard","name":"WifiMaster1","value":"N"}),
                false,
            )
            .await?;
        assert_eq!(standard.error(), None, "{standard:?}");
        let running = lab.router("lab-1")?.running_config_text();
        assert!(
            running.contains("target-waketime") && running.contains("compatibility N"),
            "{running}"
        );
        let refused = lab
            .call(
                "kcc_wifi_write",
                json!({"host":"lab-1","op":"tx_burst","name":"WifiMaster0/AccessPoint0","enabled":true}),
                false,
            )
            .await?;
        assert_eq!(refused.error(), Some("validation_failed"), "{refused:?}");
        let radios = lab
            .call(
                "kcc_wifi_read",
                json!({"host":"lab-1","op":"radios"}),
                false,
            )
            .await?;
        let second = radios
            .value()?
            .pointer("/value/WifiMaster1/options/switches/target-wake-time");
        assert_eq!(second, Some(&Value::Bool(true)), "{radios:?}");
        lab.stop().await
    }

    #[tokio::test]
    async fn a_role_without_write_cannot_change_a_network() -> TestResult {
        let reader = Role::new(
            "reader".to_owned(),
            vec![Permission::Read],
            vec!["*".to_owned()],
        );
        let lab = Lab::start(vec![("lab-1", router()?)], reader).await?;
        seed(&lab, &marker("key"), &marker("password"))?;

        let refused = lab
            .call(
                "kcc_wifi_write",
                json!({"host":"lab-1","op":"network_wps","name":"network-1","enabled":true}),
                false,
            )
            .await?;

        assert!(refused.error().is_some(), "{refused:?}");
        assert!(
            !lab.router("lab-1")?
                .running_config_text()
                .contains("wps enable")
        );
        lab.stop().await
    }
}
