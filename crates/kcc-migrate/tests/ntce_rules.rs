//! How the migration treats `IntelliQoS` and the application filter: the lines are copied, the
//! analyser's statistics switch is not, a client's assignment waits for an operator unless the
//! client exists, an interface the target lacks holds its assignment and limit, and a profile is
//! sent whole or not at all.

#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    clippy::indexing_slicing,
    reason = "integration-test assertions define the task contract"
)]
mod tests {
    use alloc::collections::{BTreeMap, BTreeSet};
    use core::{error::Error, net::SocketAddr, str::FromStr as _};

    use kcc_catalog::Catalog;
    use kcc_config::config_text::parse;
    use kcc_migrate::{
        inventory::{InventoryClient, TargetInventory, source_version},
        maps::{InterfaceMap, PortMap, RadioMap},
        planner::{Choices, MigrationMaps, Planner},
        rules::{
            self, ClassificationChoices, ClassificationTarget, ClassifiedItem, Disposition,
            InterfaceInventory,
        },
        source::SourceConfig,
    };
    use kcc_rci::{RouterUrl, auth::Credentials, version::FirmwareVersion};
    use kcc_testkit::{
        DEFAULT_LOGIN, DEFAULT_PASSWORD, FakeRouter, migration,
        model::{Firmware, Model, Profile},
        outbound::loopback_client,
    };
    use secrecy::SecretString;

    extern crate alloc;

    /// Classifies `source` onto a target running `firmware` whose configuration is `target`.
    fn classify(
        source: &str,
        target: &str,
        firmware: &str,
    ) -> Result<Vec<ClassifiedItem>, Box<dyn Error>> {
        let catalog =
            Catalog::for_firmware_and_model(FirmwareVersion::from_str(firmware)?, Some("KN-1811"))?;
        let (source_ast, target_ast) = (parse(source)?, parse(target)?);
        let installed = BTreeSet::new();
        let known = BTreeSet::from(["Bridge0".to_owned(), "ISP".to_owned()]);
        let view = ClassificationTarget::new(
            Some(&catalog),
            &target_ast,
            &installed,
            None,
            InterfaceInventory::Available(&known),
        );
        let (ports, radios, interfaces) = (
            PortMap::default(),
            RadioMap::default(),
            InterfaceMap::default(),
        );
        let (passwords, overwrites) = (BTreeMap::new(), BTreeSet::new());
        let choices =
            ClassificationChoices::new(&ports, &radios, &interfaces, &passwords, &overwrites);
        Ok(rules::classify(&source_ast, view, &choices)?)
    }

    /// The disposition and rule of each line of `source` on a 5.1 target.
    fn kinds(source: &str, target: &str) -> Result<Vec<(Disposition, String)>, Box<dyn Error>> {
        Ok(classify(source, target, "5.1.0")?
            .into_iter()
            .map(|item| (item.disposition, item.rule_id))
            .collect())
    }

    /// The configuration lines of `IntelliQoS` and the analyser are copied; the statistics switch
    /// is the analyser's own state and is skipped.
    #[test]
    fn ntce_configuration_is_copied_and_the_statistics_switch_is_not() -> Result<(), Box<dyn Error>>
    {
        let found = kinds(
            "ntce\n qos enable\n qos category surfing priority 1\n memory-watcher\n stats disable\n",
            "",
        )?;

        assert_eq!(
            found,
            [
                (Disposition::Copy, "default-copy".to_owned()),
                (Disposition::Copy, "default-copy".to_owned()),
                (Disposition::Copy, "default-copy".to_owned()),
                (Disposition::SkipIdentity, "skip-ntce-stats".to_owned())
            ]
        );
        Ok(())
    }

    /// A client's assignment of a profile waits for an operator when the client will not exist,
    /// and is copied when the source registers the client or the target already has it.
    #[test]
    fn an_assignment_of_a_client_that_will_not_exist_waits_for_an_operator()
    -> Result<(), Box<dyn Error>> {
        let orphan = "ntce\n filter assign host 02:00:00:00:54:01 profile-1\n";
        let registered = "known host host-1 02:00:00:00:54:01\nntce\n filter assign host 02:00:00:00:54:01 profile-1\n";

        let orphaned = classify(orphan, "", "5.1.0")?;

        assert_eq!(orphaned[0].disposition, Disposition::NeedsInput);
        assert_eq!(orphaned[0].rule_id, "review-ntce-assign-host");
        assert!(orphaned[0].output.is_none());
        let dispositions =
            |source: &str, target: &str| -> Result<Vec<Disposition>, Box<dyn Error>> {
                Ok(kinds(source, target)?
                    .into_iter()
                    .map(|(found, _rule)| found)
                    .collect())
            };
        assert_eq!(
            dispositions(registered, "")?,
            [Disposition::Copy, Disposition::Copy]
        );
        assert_eq!(
            dispositions(orphan, "known host host-9 02:00:00:00:54:01\n")?,
            [Disposition::Copy],
            "the target already has the client"
        );
        assert_eq!(
            dispositions(orphan, "known host host-9 02:00:00:00:54:09\n")?,
            [Disposition::NeedsInput],
            "another client of the target is not this one"
        );
        Ok(())
    }

    /// An assignment to a segment, and an upstream limit, that name an interface the target
    /// lacks are held, and copied when the target has it.
    #[test]
    fn an_interface_the_target_lacks_holds_its_assignment_and_its_limit()
    -> Result<(), Box<dyn Error>> {
        let source = "ntce\n filter assign interface Bridge0 profile-1\n filter assign interface Bridge9 profile-1\n upstream rate-limit ISP input 100\n upstream rate-limit GigabitEthernet0/9 output 50\n";

        let found = classify(source, "", "5.1.0")?;

        let dispositions: Vec<_> = found.iter().map(|item| item.disposition).collect();
        assert_eq!(
            dispositions,
            [
                Disposition::Copy,
                Disposition::SkipHardware,
                Disposition::Copy,
                Disposition::SkipHardware
            ]
        );
        Ok(())
    }

    /// The inventory of a fake KN-1811 on 4.3, whose catalog has no line to switch a profile on.
    async fn older_target() -> Result<TargetInventory, Box<dyn Error>> {
        let mut scenario = migration::Fixture::default();
        scenario.interfaces = Some(serde_json::json!({
            "Bridge0": {"type": "Bridge", "link": "up", "address": "127.0.0.1"}
        }));
        let router = FakeRouter::builder(Profile::new(Model::Kn1811, Firmware::V4_3)?)
            .build()?
            .with_migration(scenario);
        let (address, handle) = router.serve(SocketAddr::from(([127, 0, 0, 1], 0))).await?;
        let credentials = Credentials::new(
            DEFAULT_LOGIN.to_owned(),
            SecretString::from(DEFAULT_PASSWORD.to_owned()),
        );
        let client = InventoryClient::from_client(
            &loopback_client(
                RouterUrl::from_str(&format!("http://{address}"))?,
                credentials,
            )
            .await?,
        );
        let inventory = TargetInventory::collect(&client, Some(source_version("4.3.0")?)).await?;
        handle.shutdown().await?;
        Ok(inventory)
    }

    /// A profile is sent whole or not at all: on a target whose catalog has no line to switch it
    /// on, every other line of the profile and its assignments are held, and another profile is
    /// copied.
    #[tokio::test]
    async fn a_profile_with_a_line_the_target_cannot_take_is_held_as_a_whole()
    -> Result<(), Box<dyn Error>> {
        let text = "known host host-1 02:00:00:00:54:01\nntce\n filter profile profile-1\n  type deny\n  application app-1\n  enable\n filter profile profile-2\n  type deny\n filter assign host 02:00:00:00:54:01 profile-1\n filter assign interface Bridge0 profile-2\n";
        let source = SourceConfig::from_bytes(text.as_bytes())?;
        let target = older_target().await?;

        let older = Planner::classify(
            &source,
            &target,
            &MigrationMaps::default(),
            &Choices::default(),
        )?;

        // Lines: 0 the client, 1 type, 2 application, 3 enable, 4 the second profile, 5 the
        // assignment of the first to the client, 6 the assignment of the second to a segment.
        let held: Vec<_> = older
            .iter()
            .enumerate()
            .filter(|(_, item)| item.rule_id == "ntce-profile-held")
            .map(|(index, _item)| index)
            .collect();
        assert_eq!(held, [1, 2, 5]);
        assert_eq!(older[3].disposition, Disposition::Unsupported);
        let others: Vec<_> = [0, 4, 6].map(|index| older[index].disposition).to_vec();
        assert_eq!(others, [Disposition::Copy; 3]);
        let current = classify(text, "", "5.1.0")?;
        assert!(
            current
                .iter()
                .all(|item| item.disposition == Disposition::Copy)
        );
        Ok(())
    }
}
