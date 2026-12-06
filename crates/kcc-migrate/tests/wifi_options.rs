//! Radio options and Wi-Fi networks in a migration: a radio option travels with the radio's
//! other lines when the target confirms the radio and is left out, for the operator to include,
//! when it does not; a network (`mws wlan` group) is copied, its 802.11r key included, and a
//! planted key reaches no reason, report text or debug output.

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

    use kcc_migrate::{
        inventory::{InventoryClient, RadioBand, TargetInventory, source_version},
        maps::MapEntry,
        planner::{Choices, MigrationMaps, Planner},
        rules::{ClassifiedItem, Disposition, evidence::Evidence},
        source::SourceConfig,
    };
    use kcc_rci::{RouterUrl, auth::Credentials};
    use kcc_testkit::{
        DEFAULT_LOGIN, DEFAULT_PASSWORD, FakeRouter, model::Profile, outbound::loopback_client,
    };
    use secrecy::SecretString;

    /// The reason of a copied line no rule claims.
    const DEFAULT_COPY: &str = "migration-reason-default-copy";
    /// The reason of a line bound to hardware the target does not have.
    const MISSING: &str = "migration-reason-hardware-missing-on-target";

    /// The source's 802.11r key, built at run time.
    fn key() -> String {
        format!("planted-ft-key-{}", process::id())
    }

    /// A source with a radio the target has, a radio it lacks and a network with a key.
    fn body(key: &str) -> String {
        [
            "! $$$ Model: Keenetic Giga".to_owned(),
            "! $$$ Version: 5.1.3".to_owned(),
            "interface WifiMaster0".to_owned(),
            " tx-burst".to_owned(),
            " target-waketime".to_owned(),
            " beamforming explicit".to_owned(),
            " compatibility N".to_owned(),
            "!".to_owned(),
            "interface WifiMaster7".to_owned(),
            " tx-burst".to_owned(),
            " downlink-ofdma".to_owned(),
            "!".to_owned(),
            "mws wlan network-1".to_owned(),
            " ssid name ssid-1".to_owned(),
            " ft enable".to_owned(),
            format!(" ft iapp key {key}"),
            " bind Bridge0".to_owned(),
            " peer-isolation".to_owned(),
            "!".to_owned(),
            String::new(),
        ]
        .join("\n")
    }

    /// A real read-only inventory of the default fake KN-1811, whose radios have explicit
    /// bands: `WifiMaster0` 2.4 GHz and `WifiMaster1` 5 GHz.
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
            radio.bands = BTreeSet::from([if radio.id == "WifiMaster0" {
                RadioBand::Ghz2_4
            } else {
                RadioBand::Ghz5
            }]);
        }
        Ok(collected)
    }

    /// The classified line whose redacted source text is exactly `text`.
    fn line<'items>(
        items: &'items [ClassifiedItem],
        text: &str,
    ) -> Result<&'items ClassifiedItem, Box<dyn Error>> {
        items
            .iter()
            .find(|item| item.before.trim() == text)
            .ok_or_else(|| {
                let seen: Vec<&str> = items.iter().map(|item| item.before.trim()).collect();
                format!("no item for {text} among {seen:?}").into()
            })
    }

    /// Todo 44: every option line of a radio the target has is copied with it, and every option
    /// line of a radio it lacks is left out as hardware, with the target's answer as evidence.
    #[tokio::test]
    async fn radio_options_follow_their_radio_on_the_target() -> Result<(), Box<dyn Error>> {
        let target = inventory().await?;
        let source = SourceConfig::from_bytes(body(&key()).as_bytes())?;

        let items = Planner::classify(
            &source,
            &target,
            &MigrationMaps::default(),
            &Choices::default(),
        )?;

        for option in [
            "interface WifiMaster0 tx-burst",
            "interface WifiMaster0 target-waketime",
            "interface WifiMaster0 beamforming explicit",
            "interface WifiMaster0 compatibility N",
        ] {
            let item = line(&items, option)?;
            assert_eq!(item.disposition, Disposition::Copy, "{option}");
            assert_eq!(item.evidence, Some(Evidence::Matches), "{option}");
        }
        for option in [
            "interface WifiMaster7 tx-burst",
            "interface WifiMaster7 downlink-ofdma",
        ] {
            let item = line(&items, option)?;
            assert_eq!(item.disposition, Disposition::SkipHardware, "{option}");
            assert_eq!(item.evidence, Some(Evidence::TargetLacks), "{option}");
            assert_eq!(item.reason.key(), MISSING, "{option}");
        }
        Ok(())
    }

    /// Todo 44: an option of a radio the maps send onto a radio of other frequency bands is left
    /// out, with the target's answer as evidence, while the option of a radio on the same bands
    /// is copied.
    #[tokio::test]
    async fn an_option_of_a_radio_mapped_onto_other_bands_is_left_out() -> Result<(), Box<dyn Error>>
    {
        let target = inventory().await?;
        let mut source = SourceConfig::from_bytes(
            "! $$$ Model: Keenetic Giga\n! $$$ Version: 5.1.3\ninterface WifiMaster0\n tx-burst\n!\ninterface WifiMaster1\n target-waketime\n!\n"
                .as_bytes(),
        )?;
        let mut info = target.info.clone();
        for radio in info
            .interfaces
            .iter_mut()
            .flat_map(|found| found.radios.iter_mut())
        {
            radio.bands = Some(vec![
                if radio.id == "WifiMaster0" {
                    "2.4"
                } else {
                    "5"
                }
                .to_owned(),
            ]);
        }
        source.info = Some(info);
        let mut maps = MigrationMaps::default();
        maps.radios = [
            MapEntry::new("WifiMaster0".to_owned(), Some("WifiMaster0".to_owned())),
            MapEntry::new("WifiMaster1".to_owned(), Some("WifiMaster0".to_owned())),
        ]
        .into_iter()
        .collect();

        let items = Planner::classify(&source, &target, &maps, &Choices::default())?;

        let same = line(&items, "interface WifiMaster0 tx-burst")?;
        assert_eq!(
            (same.disposition, same.evidence),
            (Disposition::Copy, Some(Evidence::Matches))
        );
        let other = line(&items, "interface WifiMaster1 target-waketime")?;
        assert_eq!(
            (other.disposition, other.evidence, other.reason.key()),
            (Disposition::SkipHardware, Some(Evidence::Differs), MISSING)
        );
        Ok(())
    }

    /// Todo 44: the operator may include an option of a radio the target lacks, by its number.
    #[tokio::test]
    async fn an_option_of_a_missing_radio_can_be_included() -> Result<(), Box<dyn Error>> {
        let target = inventory().await?;
        let source = SourceConfig::from_bytes(body(&key()).as_bytes())?;
        let first = Planner::classify(
            &source,
            &target,
            &MigrationMaps::default(),
            &Choices::default(),
        )?;
        let index = line(&first, "interface WifiMaster7 tx-burst")?.source_index;
        let mut choices = Choices::default();
        let _new: bool = choices.include.insert(index);

        let included = Planner::classify(&source, &target, &MigrationMaps::default(), &choices)?;

        let item = line(&included, "interface WifiMaster7 tx-burst")?;
        assert_eq!(item.disposition, Disposition::Copy);
        assert_eq!(item.reason.key(), "migration-reason-operator-included");
        let other = line(&included, "interface WifiMaster7 downlink-ofdma")?;
        assert_eq!(
            other.disposition,
            Disposition::SkipHardware,
            "only the chosen line"
        );
        Ok(())
    }

    /// Todo 44: the lines of a Wi-Fi network are copied as they are, the 802.11r key included,
    /// and the key reaches no redacted line, reason or debug text.
    #[tokio::test]
    async fn a_wifi_network_is_copied_and_its_key_stays_out_of_the_plan_text()
    -> Result<(), Box<dyn Error>> {
        let mut target = inventory().await?;
        let _new: bool = target.installed_components.insert("mws".to_owned());
        let planted = key();
        let source = SourceConfig::from_bytes(body(&planted).as_bytes())?;

        let items = Planner::classify(
            &source,
            &target,
            &MigrationMaps::default(),
            &Choices::default(),
        )?;

        for network in [
            "mws wlan network-1 ft enable",
            "mws wlan network-1 peer-isolation",
            "mws wlan network-1 ssid name ssid-1",
        ] {
            let item = line(&items, network)?;
            assert_eq!(item.disposition, Disposition::Copy, "{network}");
            assert_eq!(item.reason.key(), DEFAULT_COPY, "{network}");
        }
        let secret = items
            .iter()
            .find(|item| item.before.contains("ft iapp key"))
            .ok_or("the key line")?;
        assert_eq!(secret.disposition, Disposition::Copy);
        let shown = items
            .iter()
            .map(|item| {
                format!(
                    "{} {:?} {} {item:?}",
                    item.before,
                    item.after,
                    item.reason.key(),
                )
            })
            .collect::<Vec<_>>()
            .join("\n");
        assert!(!shown.contains(&planted), "the key reached a plan text");
        Ok(())
    }
}
