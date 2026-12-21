//! How the migration treats the keyword filter (`ip hotspot filter`): a target without the
//! component holds every line until it is installed, a client's assignment waits for an operator
//! unless the client exists, and an interface the target lacks holds its assignment.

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

    /// The source: a profile, an assignment to a client and one to a segment.
    const SOURCE: &str = "ip hotspot filter profile profile-1\n\
        ip hotspot filter profile profile-1 object-group words-1\n\
        ip hotspot filter assign host 02:00:00:00:54:01 profile-1\n\
        ip hotspot filter assign interface Bridge0 profile-1\n\
        ip hotspot filter assign interface Bridge9 profile-1\n";

    /// Classifies `source` onto a 5.2 target holding `target` and the components `installed`.
    fn classify(
        source: &str,
        target: &str,
        installed: &[&str],
    ) -> Result<Vec<ClassifiedItem>, Box<dyn Error>> {
        let catalog =
            Catalog::for_firmware_and_model(FirmwareVersion::from_str("5.2.0")?, Some("KN-1811"))?;
        let (source_ast, target_ast) = (parse(source)?, parse(target)?);
        let components: BTreeSet<String> =
            installed.iter().map(|name| (*name).to_owned()).collect();
        let known = BTreeSet::from(["Bridge0".to_owned()]);
        let view = ClassificationTarget::new(
            Some(&catalog),
            &target_ast,
            &components,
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

    /// A target without the component holds every line of the group, asking for the component.
    /// An assignment to a segment the target lacks is held for the segment as well.
    #[test]
    fn a_target_without_the_component_holds_every_line() -> Result<(), Box<dyn Error>> {
        let items = classify(SOURCE, "", &[])?;
        assert_eq!(items.len(), 5);
        for item in &items[..4] {
            assert_eq!(item.disposition, Disposition::NeedsInput);
            assert_eq!(item.rule_id, "keyword-filter-needs-component");
        }
        assert_ne!(
            items[4].disposition,
            Disposition::Copy,
            "Bridge9 does not exist on the target"
        );
        Ok(())
    }

    /// With the component the lines are copied; a client the target does not know waits for an
    /// operator, and a segment the target lacks holds its assignment.
    #[test]
    fn with_the_component_the_lines_are_copied_except_an_unknown_client_and_a_missing_segment()
    -> Result<(), Box<dyn Error>> {
        let unknown = classify(SOURCE, "", &["keyword-filter"])?;
        let kinds: Vec<Disposition> = unknown.iter().map(|item| item.disposition).collect();
        assert_eq!(kinds[0], Disposition::Copy);
        assert_eq!(kinds[1], Disposition::Copy);
        assert_eq!(kinds[2], Disposition::NeedsInput);
        assert_eq!(unknown[2].rule_id, "review-keyword-assign-host");
        assert_eq!(kinds[3], Disposition::Copy);
        assert_ne!(
            kinds[4],
            Disposition::Copy,
            "Bridge9 does not exist on the target"
        );

        let known = classify(
            SOURCE,
            "known host host-9 02:00:00:00:54:01\n",
            &["keyword-filter"],
        )?;
        assert_eq!(known[2].disposition, Disposition::Copy);
        Ok(())
    }
}
