//! Wireless access lists and dynamic DNS profiles in a migration plan: each line follows its
//! interface or its profile.

extern crate alloc;

#[cfg(test)]
mod tests {
    #![expect(
        clippy::missing_errors_doc,
        clippy::missing_panics_doc,
        clippy::panic_in_result_fn,
        reason = "integration-test assertions define the migration contract"
    )]

    use alloc::collections::{BTreeMap, BTreeSet};
    use core::error::Error;

    use kcc_config::config_text::parse;
    use kcc_migrate::{
        maps::{InterfaceMap, MapEntry, PortMap, RadioMap},
        rules::{
            self, ClassificationChoices, ClassificationTarget, ClassifiedItem, Disposition,
            InterfaceInventory,
        },
    };
    use secrecy::ExposeSecret as _;

    /// A run-time dummy `ns3` payload, never a committed literal.
    fn blob() -> String {
        "Zq".repeat(15)
    }

    /// Classifies `source` against a target that lists the interfaces `listed`, with the
    /// logical-interface mappings `interfaces`.
    fn classify(
        source: &str,
        listed: &[&str],
        interfaces: &[(&str, &str)],
    ) -> Result<Vec<ClassifiedItem>, Box<dyn Error>> {
        let source_ast = parse(source)?;
        let target_ast = parse("")?;
        let installed = BTreeSet::new();
        let radio_map = RadioMap::default();
        let mut interface_map = InterfaceMap::default();
        interface_map.entries = interfaces
            .iter()
            .map(|(from, to)| MapEntry::new((*from).to_owned(), Some((*to).to_owned())))
            .collect();
        let port_map = PortMap::default();
        let passwords = BTreeMap::new();
        let overwrites = BTreeSet::new();
        let choices = ClassificationChoices::new(
            &port_map,
            &radio_map,
            &interface_map,
            &passwords,
            &overwrites,
        );
        let names: BTreeSet<String> = listed
            .iter()
            .chain(interfaces.iter().map(|(_from, to)| to))
            .map(|name| (*name).to_owned())
            .collect();
        let view = ClassificationTarget::new(
            None,
            &target_ast,
            &installed,
            None,
            InterfaceInventory::Available(&names),
        );
        Ok(rules::classify(&source_ast, view, &choices)?)
    }

    /// The commands each item sends, in source order.
    fn outputs(items: &[ClassifiedItem]) -> Vec<Option<String>> {
        items
            .iter()
            .map(|item| {
                item.output
                    .as_ref()
                    .map(|output| output.expose_secret().to_owned())
            })
            .collect()
    }

    /// The lists of a segment and an access point the target lists are copied as they are.
    #[test]
    fn lists_of_interfaces_the_target_has_are_copied() -> Result<(), Box<dyn Error>> {
        let source = "interface Bridge0\n mac access-list type permit\n mac access-list address 02:00:00:00:00:01\n!\ninterface WifiMaster0/AccessPoint0\n mac access-list type deny\n mac access-list address 02:00:00:00:00:02\n!\n";

        let items = classify(source, &["Bridge0", "WifiMaster0/AccessPoint0"], &[])?;

        assert!(
            items
                .iter()
                .all(|item| item.disposition == Disposition::Copy)
        );
        assert_eq!(
            outputs(&items),
            [
                "interface Bridge0 mac access-list type permit",
                "interface Bridge0 mac access-list address 02:00:00:00:00:01",
                "interface WifiMaster0/AccessPoint0 mac access-list type deny",
                "interface WifiMaster0/AccessPoint0 mac access-list address 02:00:00:00:00:02",
            ]
            .map(|line| Some(line.to_owned()))
        );
        Ok(())
    }

    /// The list of an access point the map sends to another one lands on the mapped one, type
    /// and addresses alike.
    #[test]
    fn a_mapped_access_points_list_follows_the_map() -> Result<(), Box<dyn Error>> {
        let source = "interface WifiMaster0/AccessPoint0\n mac access-list type permit\n mac access-list address 02:00:00:00:00:01\n!\n";

        let items = classify(
            source,
            &[],
            &[("WifiMaster0/AccessPoint0", "WifiMaster1/AccessPoint2")],
        )?;

        assert!(
            items
                .iter()
                .all(|item| item.disposition == Disposition::Remap)
        );
        assert_eq!(
            outputs(&items),
            [
                "interface WifiMaster1/AccessPoint2 mac access-list type permit",
                "interface WifiMaster1/AccessPoint2 mac access-list address 02:00:00:00:00:01",
            ]
            .map(|line| Some(line.to_owned()))
        );
        Ok(())
    }

    /// An access point is not hardware of its own.
    ///
    /// The lines of its list are classified as its other lines are, whether or not the target
    /// lists it, so a list never travels on a different footing than the network it belongs to.
    #[test]
    fn the_list_of_an_access_point_is_classified_as_its_network_is() -> Result<(), Box<dyn Error>> {
        let source = "interface WifiMaster0/AccessPoint7\n ssid Office\n mac access-list type permit\n mac access-list address 02:00:00:00:00:01\n!\n";

        for listed in [&["Bridge0"][..], &["WifiMaster0/AccessPoint7"][..]] {
            let items = classify(source, listed, &[])?;

            assert_eq!(items.len(), 3, "{listed:?}");
            let network = items.first().map(|item| item.disposition);
            assert!(
                items.iter().all(|item| Some(item.disposition) == network),
                "{listed:?}: {:?}",
                items
                    .iter()
                    .map(|item| item.disposition)
                    .collect::<Vec<_>>()
            );
        }
        Ok(())
    }

    /// A dynamic DNS profile's lines, its encoded password included, share one disposition,
    /// and the password line reaches the target with its secret and none in its redacted twin.
    #[test]
    fn a_profile_and_its_password_are_copied_together() -> Result<(), Box<dyn Error>> {
        let secret = blob();
        let source = format!(
            "dyndns profile office\n type noip\n domain office.example.invalid\n username user-1\n password ns3 {secret}\n send-address\n!\n"
        );

        let items = classify(&source, &[], &[])?;

        assert_eq!(items.len(), 5);
        assert!(
            items
                .iter()
                .all(|item| item.disposition == Disposition::Copy),
            "{:?}",
            items
                .iter()
                .map(|item| item.disposition)
                .collect::<Vec<_>>()
        );
        let password = items
            .iter()
            .find(|item| item.before.contains("password"))
            .ok_or("the password line")?;
        assert_eq!(
            password
                .output
                .as_ref()
                .map(|line| line.expose_secret().to_owned()),
            Some(format!("dyndns profile office password ns3 {secret}"))
        );
        assert_eq!(
            password.after.as_deref(),
            Some("dyndns profile office password ns3 <redacted>")
        );
        assert!(!format!("{password:?}").contains(&secret));
        Ok(())
    }
}
