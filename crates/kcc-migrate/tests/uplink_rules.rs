//! A Wi-Fi uplink station in a migration is sent whole or not at all: the lines a real router
//! prints (the network name in clear, the password as `ns3`) are copied, and when the password
//! line is not sent the rest of the station is held with its reason. No secret reaches a plan
//! text.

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
        planner::{Choices, MigrationMaps, Planner},
        rules::{ClassifiedItem, Disposition},
        source::SourceConfig,
    };
    use kcc_rci::{RouterUrl, auth::Credentials};
    use kcc_testkit::{
        DEFAULT_LOGIN, DEFAULT_PASSWORD, FakeRouter, model::Profile, outbound::loopback_client,
    };
    use secrecy::{ExposeSecret as _, SecretString};

    /// The station of the source and of the target.
    const STATION: &str = "WifiMaster1/WifiStation0";

    /// The payload a router prints for the planted password, built at run time.
    fn payload() -> Result<String, Box<dyn Error>> {
        Ok(ns3::encode(&SecretString::from(format!(
            "planted password {}",
            process::id()
        )))?)
    }

    /// A source with a configured station, as a real router prints it.
    fn body(payload: &str) -> String {
        [
            "! $$$ Model: Keenetic Giga".to_owned(),
            "! $$$ Version: 5.1.3".to_owned(),
            format!("interface {STATION}"),
            " description host-5".to_owned(),
            " ssid ssid-5".to_owned(),
            format!(" authentication wpa-psk ns3 {payload}"),
            " encryption wpa2".to_owned(),
            " up".to_owned(),
            "!".to_owned(),
            String::new(),
        ]
        .join("\n")
    }

    /// A real read-only inventory of the default fake KN-1811.
    async fn inventory() -> Result<TargetInventory, Box<dyn Error>> {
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
        Ok(collected)
    }

    /// The classified lines of the station `id`.
    fn station<'items>(items: &'items [ClassifiedItem], id: &str) -> Vec<&'items ClassifiedItem> {
        let head = format!("interface {id}");
        items
            .iter()
            .filter(|item| item.before.trim().starts_with(&head))
            .collect()
    }

    /// Every line a real router prints is copied, the password as stored, and the password
    /// never reaches a redacted line, a reason or any debug text.
    #[tokio::test]
    async fn the_lines_a_router_prints_are_copied_and_the_password_stays_out_of_the_plan_text()
    -> Result<(), Box<dyn Error>> {
        let target = inventory().await?;
        let stored = payload()?;
        let source = SourceConfig::from_bytes(body(&stored).as_bytes())?;

        let items = Planner::classify(
            &source,
            &target,
            &MigrationMaps::default(),
            &Choices::default(),
        )?;

        let group = station(&items, STATION);
        assert!(!group.is_empty());
        for item in &group {
            assert_eq!(item.disposition, Disposition::Copy, "{item:?}");
        }
        let password = items
            .iter()
            .find(|item| item.before.contains("authentication wpa-psk"))
            .ok_or("a password line")?;
        let sent = password.output.as_ref().ok_or("an output")?.expose_secret();
        assert!(sent.contains(&stored), "the payload is sent as stored");
        for text in [format!("{items:?}"), password.before.clone()] {
            assert!(!text.contains(&stored), "{text}");
        }
        Ok(())
    }

    /// A station whose password line is not sent is held whole.
    ///
    /// The target's own password for the station differs, so the password line waits for the
    /// operator's choice and no other line of the station is sent meanwhile. Once the operator
    /// overwrites the target's password, the station is copied whole.
    #[tokio::test]
    async fn a_station_is_held_whole_while_its_password_line_is_not_sent()
    -> Result<(), Box<dyn Error>> {
        let mut target = inventory().await?;
        let stored = payload()?;
        let other = ns3::encode(&SecretString::from("another planted password".to_owned()))?;
        target.running_config = parse(&format!(
            "interface {STATION}\n authentication wpa-psk ns3 {other}\n!\n"
        ))?;
        let source = SourceConfig::from_bytes(body(&stored).as_bytes())?;

        let items = Planner::classify(
            &source,
            &target,
            &MigrationMaps::default(),
            &Choices::default(),
        )?;

        let password = items
            .iter()
            .find(|item| item.before.contains("authentication wpa-psk"))
            .ok_or("a password line")?;
        assert_eq!(password.disposition, Disposition::Conflict, "{password:?}");
        for item in station(&items, STATION)
            .into_iter()
            .filter(|item| !item.before.contains("authentication wpa-psk"))
        {
            assert_eq!(item.disposition, Disposition::SkipHardware, "{item:?}");
            assert_eq!(item.rule_id, "uplink-connection-held", "{item:?}");
            assert_eq!(item.reason.key(), "migration-reason-uplink-held");
            assert!(item.output.is_none(), "nothing is sent for {item:?}");
        }

        let mut choices = Choices::default();
        let _new: bool = choices
            .overwrite_scalars
            .insert(format!("interface {STATION} authentication wpa-psk ns3"));
        let resolved = Planner::classify(&source, &target, &MigrationMaps::default(), &choices)?;
        for item in station(&resolved, STATION) {
            assert_eq!(item.disposition, Disposition::Copy, "{item:?}");
        }
        Ok(())
    }

    /// A station the target does not have is held with the hardware reason, not sent.
    #[tokio::test]
    async fn a_station_the_target_lacks_is_held_as_hardware() -> Result<(), Box<dyn Error>> {
        let target = inventory().await?;
        let stored = payload()?;
        let text = body(&stored).replace(STATION, "WifiMaster9/WifiStation0");
        let source = SourceConfig::from_bytes(text.as_bytes())?;

        let items = Planner::classify(
            &source,
            &target,
            &MigrationMaps::default(),
            &Choices::default(),
        )?;

        let group = station(&items, "WifiMaster9/WifiStation0");
        assert!(!group.is_empty());
        for item in group {
            assert_eq!(item.disposition, Disposition::SkipHardware, "{item:?}");
            assert!(item.output.is_none(), "{item:?}");
        }
        Ok(())
    }
}
