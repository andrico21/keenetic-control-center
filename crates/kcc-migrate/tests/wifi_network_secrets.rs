//! A Wi-Fi network (`mws wlan` group) in a migration is never applied enabled without its
//! password: the password line a real router prints (`wpa psk ns3 <payload>`) is copied as a
//! secret, the group waits for the Wi-Fi system component when the target lacks it, and the
//! `enable` line is held when the password line is not sent. No secret reaches a plan text.

extern crate alloc;

#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    reason = "integration-test assertions define the task contract"
)]
mod tests {
    use alloc::collections::BTreeSet;
    use core::{error::Error, net::SocketAddr, str::FromStr as _};
    use std::process;

    use kcc_config::{config_text::parse, ns3};
    use kcc_migrate::{
        inventory::{InventoryClient, RadioBand, TargetInventory, source_version},
        planner::{Choices, MigrationMaps, PlanError, Planner},
        rules::{
            ClassifiedItem, Disposition,
            reason::{NeededInput, Reason},
        },
        source::SourceConfig,
    };
    use kcc_rci::{RouterUrl, auth::Credentials};
    use kcc_testkit::{
        DEFAULT_LOGIN, DEFAULT_PASSWORD, FakeRouter, model::Profile, outbound::loopback_client,
    };
    use secrecy::{ExposeSecret as _, SecretString};

    /// The Wi-Fi system component of the target.
    const COMPONENT: &str = "mws";

    /// The password of the source's network, built at run time. It holds spaces, which a
    /// Wi-Fi password may.
    fn password() -> String {
        format!("planted wifi {}", process::id())
    }

    /// The 802.11r key of the source's network, built at run time, with spaces too.
    fn key() -> String {
        format!("planted key {}", process::id())
    }

    /// The payload a router prints for `password`.
    fn payload(password: &str) -> Result<String, Box<dyn Error>> {
        Ok(ns3::encode(&SecretString::from(password.to_owned()))?)
    }

    /// A source with one network whose password and 802.11r key lines are the ones a real
    /// router prints.
    fn body(payload: &str, key_payload: &str) -> String {
        [
            "! $$$ Model: Keenetic Giga".to_owned(),
            "! $$$ Version: 5.1.3".to_owned(),
            "mws wlan network-1".to_owned(),
            " ssid name ssid-1".to_owned(),
            format!(" wpa psk ns3 {payload}"),
            format!(" ft iapp key ns3 {key_payload}"),
            " encryption wpa2".to_owned(),
            " bind Bridge0".to_owned(),
            " enable".to_owned(),
            "!".to_owned(),
            String::new(),
        ]
        .join("\n")
    }

    /// A real read-only inventory of the default fake KN-1811 with the Wi-Fi system
    /// component installed or not.
    async fn inventory(with_component: bool) -> Result<TargetInventory, Box<dyn Error>> {
        let router = FakeRouter::builder(Profile::default()).build()?;
        let (address, handle) = router.serve(SocketAddr::from(([127, 0, 0, 1], 0))).await?;
        let url = RouterUrl::from_str(&format!("http://{address}"))?;
        let credentials = Credentials::new(
            DEFAULT_LOGIN.to_owned(),
            SecretString::from(DEFAULT_PASSWORD.to_owned()),
        );
        let client = InventoryClient::from_client(&loopback_client(url, credentials).await?);
        let mut collected =
            TargetInventory::collect(&client, Some(source_version("5.1.3")?)).await?;
        handle.shutdown().await?;
        for radio in &mut collected.radios {
            radio.bands = BTreeSet::from([RadioBand::Ghz5]);
        }
        if with_component {
            let _new: bool = collected.installed_components.insert(COMPONENT.to_owned());
        } else {
            let _had: bool = collected.installed_components.remove(COMPONENT);
        }
        Ok(collected)
    }

    /// The classified line of the network that holds `word`.
    fn line<'items>(
        items: &'items [ClassifiedItem],
        word: &str,
    ) -> Result<&'items ClassifiedItem, Box<dyn Error>> {
        items
            .iter()
            .find(|item| item.before.trim().contains(word))
            .ok_or_else(|| format!("no item with {word}").into())
    }

    /// The lines of the network the plan classifies.
    fn network(items: &[ClassifiedItem]) -> Vec<&ClassifiedItem> {
        items
            .iter()
            .filter(|item| item.before.trim().starts_with("mws wlan network-1"))
            .collect()
    }

    /// The password and key lines a real router prints are copied as secrets.
    ///
    /// Each item sends the stored payload, and neither a payload nor a password or key reaches
    /// a redacted line, a reason or any debug text.
    #[tokio::test]
    async fn the_password_and_key_lines_a_router_prints_are_copied_and_stay_out_of_the_plan_text()
    -> Result<(), Box<dyn Error>> {
        let target = inventory(true).await?;
        let (secret, stored) = (password(), payload(&password())?);
        let stored_key = payload(&key())?;
        let source = SourceConfig::from_bytes(body(&stored, &stored_key).as_bytes())?;

        let items = Planner::classify(
            &source,
            &target,
            &MigrationMaps::default(),
            &Choices::default(),
        )?;

        for (word, payload, plain) in [
            ("wpa psk", &stored, &secret),
            ("ft iapp key", &stored_key, &key()),
        ] {
            let item = line(&items, word)?;
            assert_eq!(item.disposition, Disposition::Copy, "{item:?}");
            assert_eq!(item.reason.key(), "migration-reason-copy-secret", "{word}");
            let sent = item.output.as_ref().ok_or("an output")?.expose_secret();
            assert!(
                sent.contains(payload),
                "{word}: the payload is sent as stored"
            );
            for text in [format!("{items:?}"), item.before.clone()] {
                assert!(
                    !text.contains(payload) && !text.contains(plain),
                    "{word}: {text}"
                );
            }
        }
        for item in network(&items) {
            assert_eq!(item.disposition, Disposition::Copy, "{item:?}");
        }
        Ok(())
    }

    /// A target without the Wi-Fi system component holds every line of the network.
    ///
    /// Each line waits for the component to be installed, with its reason, and the plan is
    /// blocked.
    #[tokio::test]
    async fn a_network_waits_for_the_wifi_system_component_the_target_lacks()
    -> Result<(), Box<dyn Error>> {
        let stored = payload(&password())?;
        let source = SourceConfig::from_bytes(body(&stored, &payload(&key())?).as_bytes())?;

        let lacking = inventory(false).await?;
        let items = Planner::classify(
            &source,
            &lacking,
            &MigrationMaps::default(),
            &Choices::default(),
        )?;

        let group = network(&items);
        assert_eq!(group.len(), 6, "{group:?}");
        for item in group {
            assert_eq!(item.disposition, Disposition::NeedsInput, "{item:?}");
            assert_eq!(item.reason, Reason::InstallComponent, "{item:?}");
            assert_eq!(
                item.input,
                Some(NeededInput::Install {
                    component: COMPONENT.to_owned()
                }),
                "{item:?}"
            );
            assert!(item.output.is_none(), "nothing is sent for {item:?}");
        }
        let planned = Planner::plan(
            &source,
            &lacking,
            &MigrationMaps::default(),
            &Choices::default(),
        );
        assert!(matches!(planned, Err(PlanError::PlanBlocked { items: _ })));
        Ok(())
    }

    /// An `enable` line is held while the password line of its network is not sent.
    ///
    /// The target's own password for the network differs, so the password line waits for the
    /// operator's choice and the network is not enabled meanwhile; once the operator
    /// overwrites the target's password, both are copied.
    #[tokio::test]
    async fn an_enable_line_is_held_while_the_password_line_of_its_network_is_not_sent()
    -> Result<(), Box<dyn Error>> {
        let mut target = inventory(true).await?;
        let stored = payload(&password())?;
        let other = payload(&format!("{}-other", password()))?;
        target.running_config = parse(&format!("mws wlan network-1\n wpa psk ns3 {other}\n!\n"))?;
        let source = SourceConfig::from_bytes(body(&stored, &payload(&key())?).as_bytes())?;

        let items = Planner::classify(
            &source,
            &target,
            &MigrationMaps::default(),
            &Choices::default(),
        )?;

        let psk = line(&items, "wpa psk")?;
        assert_eq!(psk.disposition, Disposition::Conflict, "{psk:?}");
        let enable = line(&items, "enable")?;
        assert!(
            !matches!(enable.disposition, Disposition::Copy | Disposition::Remap),
            "{enable:?}"
        );
        assert_eq!(enable.reason.key(), "migration-reason-wifi-password-held");
        assert!(enable.output.is_none());

        let mut choices = Choices::default();
        let _new: bool = choices
            .overwrite_scalars
            .insert("mws wlan network-1 wpa psk ns3".to_owned());
        let resolved = Planner::classify(&source, &target, &MigrationMaps::default(), &choices)?;
        for word in ["wpa psk", "enable"] {
            let item = line(&resolved, word)?;
            assert_eq!(item.disposition, Disposition::Copy, "{word}: {item:?}");
        }
        Ok(())
    }
}
