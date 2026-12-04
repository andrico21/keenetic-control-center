//! A radio line says how its hardware was found: "the same hardware" only where the
//! frequency bands of both radios were compared, "by name" where either side's were not.
//!
//! A file or a backup carries no bands, so a radio of that source can only be found on the
//! target by its name; the line is still copied (the evidence reads `matches`) but its
//! reason must not claim the radios are the same.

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

    use kcc_migrate::{
        inventory::{InventoryClient, RadioBand, TargetInventory, source_version},
        planner::{Choices, MigrationMaps, Planner},
        rules::{ClassifiedItem, Disposition, evidence::Evidence},
        source::SourceConfig,
    };
    use kcc_rci::{RouterUrl, auth::Credentials};
    use kcc_testkit::{
        DEFAULT_LOGIN, DEFAULT_PASSWORD, FakeRouter, model::Profile, outbound::loopback_client,
    };
    use secrecy::SecretString;

    /// The reason keys the review and the reports tell apart.
    const SAME: &str = "migration-reason-hardware-on-target";
    /// The reason of a radio found by its name only.
    const BY_NAME: &str = "migration-reason-hardware-on-target-by-name";

    /// A source with the radio `WifiMaster0` and the port `GigabitEthernet0/4`.
    const BODY: &str = "! $$$ Model: Keenetic Giga\n! $$$ Version: 4.3.0\ninterface WifiMaster0\n description low\n!\ninterface GigabitEthernet0/4\n description uplink\n!\n";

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
            TargetInventory::collect(&client, Some(source_version("4.3.0")?)).await?;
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

    /// The classified line whose source text contains `needle`.
    fn line<'items>(
        items: &'items [ClassifiedItem],
        needle: &str,
    ) -> Result<&'items ClassifiedItem, Box<dyn Error>> {
        items
            .iter()
            .find(|item| item.before.contains(needle))
            .ok_or_else(|| format!("no item for {needle}").into())
    }

    /// The disposition, evidence and reason key of the line containing `needle`.
    fn decided(
        items: &[ClassifiedItem],
        needle: &str,
    ) -> Result<(Disposition, Option<Evidence>, &'static str), Box<dyn Error>> {
        let item = line(items, needle)?;
        Ok((item.disposition, item.evidence, item.reason.key()))
    }

    /// Todo 47: a radio of a file source is copied by name, and says so.
    ///
    /// The source's bands are unknown, so "the same hardware" would be a claim nobody
    /// checked. A port is not a radio: its line keeps the same-hardware reason.
    #[tokio::test]
    async fn a_radio_of_a_file_source_is_found_by_its_name_only() -> Result<(), Box<dyn Error>> {
        let target = inventory().await?;
        let source = SourceConfig::from_bytes(BODY.as_bytes())?;
        let items = Planner::classify(
            &source,
            &target,
            &MigrationMaps::default(),
            &Choices::default(),
        )?;
        assert_eq!(
            decided(&items, "low")?,
            (Disposition::Copy, Some(Evidence::Matches), BY_NAME)
        );
        assert_eq!(
            decided(&items, "uplink")?,
            (Disposition::Copy, Some(Evidence::Matches), SAME)
        );
        Ok(())
    }

    /// Todo 47: a radio of a source router whose bands were read and equal the target's is
    /// the same hardware; one whose bands the source did not report is found by name.
    #[tokio::test]
    async fn a_radio_whose_bands_were_compared_is_the_same_hardware() -> Result<(), Box<dyn Error>>
    {
        let target = inventory().await?;
        let mut source = SourceConfig::from_bytes(BODY.as_bytes())?;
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
        source.info = Some(info.clone());
        let compared = Planner::classify(
            &source,
            &target,
            &MigrationMaps::default(),
            &Choices::default(),
        )?;
        assert_eq!(
            decided(&compared, "low")?,
            (Disposition::Copy, Some(Evidence::Matches), SAME)
        );

        info.features.clear();
        for radio in info
            .interfaces
            .iter_mut()
            .flat_map(|found| found.radios.iter_mut())
        {
            radio.bands = None;
        }
        source.info = Some(info);
        let unknown = Planner::classify(
            &source,
            &target,
            &MigrationMaps::default(),
            &Choices::default(),
        )?;
        assert_eq!(
            decided(&unknown, "low")?,
            (Disposition::Copy, Some(Evidence::Matches), BY_NAME),
            "the source router reported no bands"
        );
        Ok(())
    }

    /// Todo 47: a radio whose target radio has no known bands is found by name too.
    #[tokio::test]
    async fn a_target_radio_without_known_bands_is_found_by_name() -> Result<(), Box<dyn Error>> {
        let mut target = inventory().await?;
        for radio in &mut target.radios {
            radio.bands.clear();
        }
        let source = SourceConfig::from_bytes(BODY.as_bytes())?;
        let items = Planner::classify(
            &source,
            &target,
            &MigrationMaps::default(),
            &Choices::default(),
        )?;
        assert_eq!(
            decided(&items, "low")?,
            (Disposition::Copy, Some(Evidence::Matches), BY_NAME)
        );
        Ok(())
    }
}
