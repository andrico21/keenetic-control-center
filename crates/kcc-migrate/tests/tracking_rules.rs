//! How the migration treats VRRP tracking objects, a VRRP group's tracking line and a policy's
//! routes by domain list: copied as they are, and remapped to the interface the operator
//! mapped.

#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    reason = "integration-test assertions define the task contract"
)]
mod tests {
    use alloc::collections::{BTreeMap, BTreeSet};
    use core::{error::Error, str::FromStr as _};

    use kcc_catalog::Catalog;
    use kcc_config::config_text::parse;
    use kcc_migrate::{
        maps::{InterfaceMap, PortMap, RadioMap},
        rules::{
            self, ClassificationChoices, ClassificationTarget, ClassifiedItem, Disposition,
            InterfaceInventory,
        },
    };
    use kcc_rci::version::FirmwareVersion;

    extern crate alloc;

    /// The interface map `source -> target`.
    fn renamed(source: &str, target: &str) -> Result<InterfaceMap, Box<dyn Error>> {
        Ok(serde_json::from_value(
            serde_json::json!({"entries": [{"source": source, "target": target}]}),
        )?)
    }

    /// Classifies `source` onto a target whose running configuration is `target`, with the
    /// 5.2 catalog of a KN-1811 and the interface map `interfaces`.
    fn classify(
        source: &str,
        target: &str,
        interfaces: &InterfaceMap,
    ) -> Result<Vec<ClassifiedItem>, Box<dyn Error>> {
        let catalog =
            Catalog::for_firmware_and_model(FirmwareVersion::from_str("5.2.0")?, Some("KN-1811"))?;
        let source_ast = parse(source)?;
        let target_ast = parse(target)?;
        let installed = BTreeSet::new();
        let known = BTreeSet::from(["Bridge0".to_owned(), "Bridge1".to_owned(), "ISP".to_owned()]);
        let view = ClassificationTarget::new(
            Some(&catalog),
            &target_ast,
            &installed,
            None,
            InterfaceInventory::Available(&known),
        );
        let (ports, radios) = (PortMap::default(), RadioMap::default());
        let (passwords, overwrites) = (BTreeMap::new(), BTreeSet::new());
        let choices =
            ClassificationChoices::new(&ports, &radios, interfaces, &passwords, &overwrites);
        Ok(rules::classify(&source_ast, view, &choices)?)
    }

    /// The tracking objects, a policy's routes by domain list and a VRRP group's tracking line
    /// are copied to a target that lists the interfaces they name.
    #[test]
    fn tracking_and_domain_list_routes_are_copied() -> Result<(), Box<dyn Error>> {
        let source = "track ip-routing 1 interface ISP\ntrack list-boolean 2 and\nip policy Policy0\n dns-proxy route object-group list-1 ISP auto\ninterface Bridge0\n vrrp group 1 track 1 decrement 10\n";

        let found = classify(source, "", &InterfaceMap::default())?;

        let dispositions: Vec<_> = found.iter().map(|item| item.disposition).collect();
        assert_eq!(dispositions, [Disposition::Copy; 4]);
        Ok(())
    }

    /// An interface the operator mapped to another is sent renamed in a tracking object and in
    /// a policy's route by domain list.
    #[test]
    fn a_renamed_interface_is_remapped_in_tracking_and_domain_list_routes()
    -> Result<(), Box<dyn Error>> {
        let source = "track ip-routing 1 interface ISP\nip policy Policy0\n dns-proxy route object-group list-1 ISP\n";

        let found = classify(source, "", &renamed("ISP", "Bridge1")?)?;

        let [track, route] = found.as_slice() else {
            return Err("two lines".into());
        };
        assert_eq!(track.disposition, Disposition::Remap);
        assert_eq!(
            track.after.as_deref(),
            Some("track ip-routing 1 interface Bridge1")
        );
        assert_eq!(route.disposition, Disposition::Remap);
        assert_eq!(
            route.after.as_deref(),
            Some("ip policy Policy0 dns-proxy route object-group list-1 Bridge1")
        );
        Ok(())
    }

    /// A tracking object that watches an interface the target does not list is held, and so is
    /// the VRRP attachment naming it: the two stand or fall together.
    #[test]
    fn an_object_on_a_missing_interface_is_held_with_its_attachment() -> Result<(), Box<dyn Error>>
    {
        let source = "track ip-routing 1 interface Wan9\ntrack ip-routing 2 interface ISP\ninterface Bridge0\n vrrp group 1 track 1 decrement 10\n vrrp group 1 track 2 decrement 5\n";

        let found = classify(source, "", &InterfaceMap::default())?;

        let dispositions: Vec<_> = found.iter().map(|item| item.disposition).collect();
        assert_eq!(
            dispositions,
            [
                Disposition::SkipHardware,
                Disposition::Copy,
                Disposition::SkipHardware,
                Disposition::Copy
            ]
        );
        Ok(())
    }

    /// The same id with another kind on the target is a conflict, not a copy; the same kind
    /// and the same watched interface is not.
    #[test]
    fn an_object_id_the_target_keeps_with_another_kind_is_a_conflict() -> Result<(), Box<dyn Error>>
    {
        let source = "track list-boolean 1 and\n";

        let other_kind = classify(
            source,
            "track ip-routing 1 interface ISP\n",
            &InterfaceMap::default(),
        )?;
        let free = classify(
            source,
            "track ip-routing 2 interface ISP\n",
            &InterfaceMap::default(),
        )?;

        assert_eq!(
            other_kind
                .iter()
                .map(|item| item.disposition)
                .collect::<Vec<_>>(),
            [Disposition::Conflict]
        );
        assert_eq!(
            free.iter().map(|item| item.disposition).collect::<Vec<_>>(),
            [Disposition::Copy]
        );
        Ok(())
    }
}
