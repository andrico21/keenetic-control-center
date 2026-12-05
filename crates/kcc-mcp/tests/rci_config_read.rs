//! `kcc_rci_read` of `show rc <path>` and `show sc <path>`: a configuration subtree read as a
//! read, masked, and cut at the result cap.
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
    reason = "acceptance assertions establish the configuration read boundary"
)]
mod tests {
    use alloc::collections::BTreeSet;

    use kcc_app::{
        permissions::{Permission, Role},
        settings::{McpConfig, PrivacyConfig},
    };
    use kcc_testkit::{FakeRouter, FaultInjection, model::Profile};
    use serde_json::{Value, json};

    use super::lab::{Lab, TestResult, admin};

    /// The result cap of the session that cuts an answer.
    const CAP: u32 = 16 * 1024;

    /// The dummy secrets planted in the configuration answer, built at run time.
    fn plants() -> [String; 3] {
        [("Kk", 1_u8), ("Pp", 2), ("Nn", 3)]
            .map(|(pair, index)| format!("{}{index}", pair.repeat(16)))
    }

    /// A router whose configuration answer holds the `plants`.
    fn router(plants: &[String; 3]) -> TestResult<FakeRouter> {
        let [private, preshared, ns3] = plants;
        let faults = FaultInjection::default()
            .rc_override(
                "/interface/Wireguard0",
                json!({"wireguard": {
                    "private-key": private,
                    "peer": {"host-1": {"preshared-key": preshared}}}}),
            )
            .rc_override(
                "/interface/PPPoE0",
                json!({"authentication": {"password": {"ns3": ns3}}}),
            );
        Ok(FakeRouter::builder(Profile::default())
            .faults(faults)
            .build()?)
    }

    /// A session that only reads.
    fn viewer() -> Role {
        Role::new(
            "viewer".to_owned(),
            [Permission::Read],
            vec!["*".to_owned()],
        )
    }

    /// One `kcc_rci_read` of the catalog path `command` with the selector `value`.
    async fn read(lab: &Lab, command: &str, value: Value) -> TestResult<super::lab::Reply> {
        let words = command.split(' ').collect::<Vec<_>>();
        lab.call(
            "kcc_rci_read",
            json!({"host": "lab-1", "catalog_path": command, "path": words, "value": value}),
            false,
        )
        .await
    }

    /// The method and path of every request the router saw.
    fn seen(lab: &Lab) -> TestResult<BTreeSet<String>> {
        Ok(lab
            .router("lab-1")?
            .request_log()
            .iter()
            .map(|request| format!("{} {}", request.method(), request.path()))
            .collect())
    }

    /// A read-only role reads a configuration subtree, and only the root read is sent.
    // NOT cancel-safe: the fixture owns router and MCP tasks until explicit shutdown.
    #[tokio::test]
    async fn a_read_only_role_reads_a_configuration_subtree() -> TestResult {
        let lab = Lab::start(vec![("lab-1", router(&plants())?)], viewer()).await?;
        let baseline = read(&lab, "show version", json!({})).await?;
        assert_eq!(baseline.error(), None, "{baseline:?}");
        let allowed = seen(&lab)?;
        for command in ["show rc interface", "show rc ip http", "show sc system"] {
            let reply = read(&lab, command, json!({})).await?;
            let answer = reply.value()?;
            let verb = command.split(' ').nth(1).unwrap_or_default();
            let top = command.split(' ').nth(2).unwrap_or_default();
            assert!(
                answer
                    .pointer(&format!("/value/show/{verb}"))
                    .is_some_and(|tree| tree.get(top).is_some()),
                "{command}: {answer}"
            );
        }
        let sent = seen(&lab)?;
        let extra = sent.difference(&allowed).collect::<Vec<_>>();
        assert!(
            extra.iter().all(|entry| ***entry == *"POST /rci/"),
            "requests beyond the root read: {extra:?}"
        );
        lab.stop().await
    }

    /// An action, a show, a `no` form, an unknown word and an instance that fails its type are
    /// refused and nothing is sent.
    // NOT cancel-safe: the fixture owns router and MCP tasks until explicit shutdown.
    #[tokio::test]
    async fn an_action_or_a_malformed_path_is_refused_unsent() -> TestResult {
        let lab = Lab::start(vec![("lab-1", router(&plants())?)], admin()).await?;
        let baseline = read(&lab, "show version", json!({})).await?;
        assert_eq!(baseline.error(), None, "{baseline:?}");
        let allowed = seen(&lab)?;
        for (command, value) in [
            ("show rc tools ping", json!({})),
            ("show rc erase", json!({})),
            ("show rc system reboot", json!({})),
            ("show rc no ip http", json!({})),
            ("show rc ip nonesuch", json!({})),
            ("show rc", json!({})),
            ("show rc interface", json!({"name": "bad name!"})),
            ("show rc ip http port", json!({"port": 8080_u16})),
        ] {
            let reply = read(&lab, command, value.clone()).await?;
            assert_eq!(
                reply.error(),
                Some("validation_failed"),
                "{command} {value}"
            );
        }
        assert_eq!(seen(&lab)?, allowed, "something was sent");
        lab.stop().await
    }

    /// A body over the bounds, a key that is not one command word and a router-only name that
    /// reads as an action are refused and nothing is sent.
    // NOT cancel-safe: the fixture owns router and MCP tasks until explicit shutdown.
    #[tokio::test]
    async fn a_hostile_body_or_a_router_only_action_is_refused_unsent() -> TestResult {
        let lab = Lab::start(vec![("lab-1", router(&plants())?)], viewer()).await?;
        let baseline = read(&lab, "show version", json!({})).await?;
        assert_eq!(baseline.error(), None, "{baseline:?}");
        let allowed = seen(&lab)?;
        let many = Value::Object(
            (0..5_000_usize)
                .map(|index| (format!("k{index}"), json!({})))
                .collect(),
        );
        for (command, value) in [
            ("show rc easyconfig pppoe start", json!({})),
            ("show rc mws update check", json!({})),
            ("show rc ussd", json!({})),
            ("show rc ip", json!({"http port": {}})),
            ("show rc ip http", many),
        ] {
            let reply = read(&lab, command, value).await?;
            assert_eq!(reply.error(), Some("validation_failed"), "{command}");
        }
        assert_eq!(seen(&lab)?, allowed, "something was sent");
        let reply = read(&lab, "show rc dns-proxy route", json!({})).await?;
        assert_eq!(reply.error(), None, "{reply:?}");
        lab.stop().await
    }

    /// The planted secrets are masked for a role without `RevealSecrets`.
    // NOT cancel-safe: the fixture owns router and MCP tasks until explicit shutdown.
    #[tokio::test]
    async fn the_answer_is_masked_for_a_role_without_reveal() -> TestResult {
        let plants = plants();
        let lab = Lab::start(vec![("lab-1", router(&plants)?)], viewer()).await?;
        let reply = read(&lab, "show rc interface", json!({})).await?;
        let text = reply.value()?.to_string();
        assert!(text.contains("<redacted>"), "{text}");
        for plant in &plants {
            assert!(!text.contains(plant.as_str()), "leaks {plant}");
        }
        lab.stop().await
    }

    /// MCP never carries a keyed secret of a JSON answer, whatever the role holds: the same
    /// rule as every raw read of the session.
    // NOT cancel-safe: the fixture owns router and MCP tasks until explicit shutdown.
    #[tokio::test]
    async fn an_administrator_read_never_carries_the_keyed_secrets() -> TestResult {
        let plants = plants();
        let lab = Lab::start(vec![("lab-1", router(&plants)?)], admin()).await?;
        let reply = read(&lab, "show rc interface", json!({})).await?;
        let text = reply.value()?.to_string();
        for plant in &plants {
            assert!(!text.contains(plant.as_str()), "leaks {plant}");
        }
        lab.stop().await
    }

    /// An answer over the result cap is cut and says so; a narrower path reads whole.
    // NOT cancel-safe: the fixture owns router and MCP tasks until explicit shutdown.
    #[tokio::test]
    async fn an_answer_over_the_cap_is_cut_and_a_narrower_path_fits() -> TestResult {
        let hosts = (0_u16..3000)
            .map(|index| json!({"id": format!("host-{index}")}))
            .collect::<Vec<_>>();
        let router = FakeRouter::builder(Profile::default())
            .faults(FaultInjection::default().rc_override("/ip/http/hosts", Value::Array(hosts)))
            .build()?;
        let mut config = McpConfig::default();
        config.max_result_bytes = CAP;
        let lab = Lab::start_with_settings(
            vec![("lab-1", router)],
            admin(),
            (config, PrivacyConfig::default()),
        )
        .await?;
        let reply = read(&lab, "show rc ip http", json!({})).await?;
        let cut = reply.value()?;
        assert_eq!(cut.get("truncated"), Some(&Value::Bool(true)), "{cut}");
        assert!(
            cut.get("bytes")
                .and_then(Value::as_u64)
                .is_some_and(|bytes| bytes > u64::from(CAP)),
            "{cut}"
        );
        assert_eq!(cut.get("value"), None, "the cut result carries no rows");
        let narrow = read(&lab, "show sc system", json!({})).await?;
        assert_eq!(narrow.value()?.get("truncated"), None, "{narrow:?}");
        lab.stop().await
    }
}
