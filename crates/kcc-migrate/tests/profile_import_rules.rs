//! How the migration treats the 5.2 profile import and the PPPoE Host-Uniq tag: the import is an
//! action of the source and is never sent, and the tag is copied with its interface.

#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    reason = "integration-test assertions define the task contract"
)]
mod tests {
    use alloc::collections::{BTreeMap, BTreeSet};
    use core::error::Error;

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

    /// Classifies `source` onto a target that lists the interfaces `known`, with the 5.2 catalog
    /// of a KN-1811.
    fn classify(source: &str, known: &[&str]) -> Result<Vec<ClassifiedItem>, Box<dyn Error>> {
        let catalog = Catalog::for_firmware_and_model(
            FirmwareVersion::from_release("5.02.C.2.0-1")?,
            Some("KN-1811"),
        )?;
        let source_ast = parse(source)?;
        let target_ast = parse("")?;
        let installed = BTreeSet::new();
        let listed: BTreeSet<String> = known.iter().map(|name| (*name).to_owned()).collect();
        let view = ClassificationTarget::new(
            Some(&catalog),
            &target_ast,
            &installed,
            None,
            InterfaceInventory::Available(&listed),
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

    /// The disposition and rule of each line of `found`.
    fn decided(found: &[ClassifiedItem]) -> Vec<(Disposition, &str)> {
        found
            .iter()
            .map(|item| (item.disposition, item.rule_id.as_str()))
            .collect()
    }

    /// A profile import is an action of the source: the interface it made migrates as an
    /// ordinary interface, and the command is left out with that reason.
    #[test]
    fn a_profile_import_is_an_action_of_the_source_and_is_not_sent() -> Result<(), Box<dyn Error>> {
        let found = classify(
            "interface OpenVPN0 openvpn import https://profiles.example.test/p\n\
             interface Wireguard1 wireguard import https://profiles.example.test/q\n",
            &["OpenVPN0", "Wireguard1"],
        )?;

        assert_eq!(
            decided(&found),
            [
                (Disposition::SkipIdentity, "action-profile-import"),
                (Disposition::SkipIdentity, "action-profile-import")
            ]
        );
        Ok(())
    }

    /// The Host-Uniq tag is an ordinary line of its interface: it is copied with the interface
    /// whether or not the target lists it, since the interface is made by the migration's own lines.
    #[test]
    fn the_host_uniq_tag_is_copied_with_its_interface() -> Result<(), Box<dyn Error>> {
        let source = "interface PPPoE0 pppoe host-uniq 0a1b\n";

        let listed = classify(source, &["PPPoE0"])?;
        let missing = classify(source, &["ISP"])?;

        assert_eq!(decided(&listed), [(Disposition::Copy, "default-copy")]);
        assert_eq!(decided(&missing), [(Disposition::Copy, "default-copy")]);
        Ok(())
    }
}
