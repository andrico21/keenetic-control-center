//! A migrated IPv6 subnet bind and PPPoE pass-through name interfaces: a line whose interface is
//! neither on the target, created by the migration nor mapped onto one that is, is held with the
//! reason and can be included by its number, as a bridge member is.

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

    /// Classifies `source` onto a target that lists `Bridge1` and `ISP`, with the interface map
    /// `interfaces` and the lines numbered in `include` included by the operator.
    fn classify(
        source: &str,
        interfaces: &InterfaceMap,
        include: &BTreeSet<usize>,
    ) -> Result<Vec<ClassifiedItem>, Box<dyn Error>> {
        let catalog =
            Catalog::for_firmware_and_model(FirmwareVersion::from_str("5.1.0")?, Some("KN-1811"))?;
        let source_ast = parse(source)?;
        let target_ast = parse("")?;
        let installed = BTreeSet::new();
        let known = BTreeSet::from(["Bridge1".to_owned(), "ISP".to_owned()]);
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
            ClassificationChoices::new(&ports, &radios, interfaces, &passwords, &overwrites)
                .with_include(include);
        Ok(rules::classify(&source_ast, view, &choices)?)
    }

    /// The disposition of the one line `line` of the source, left alone by the operator.
    fn held(line: &str, interfaces: &InterfaceMap) -> Result<Disposition, Box<dyn Error>> {
        let found = classify(line, interfaces, &BTreeSet::new())?;
        let item = found.last().ok_or("the source holds a line")?;
        Ok(item.disposition)
    }

    /// An IPv6 subnet is held when its segment is neither on the target nor mapped onto one.
    ///
    /// One bound to a segment the target lists is copied, and one bound to a segment the
    /// interface map sends to a listed one follows the map.
    #[test]
    fn an_ipv6_subnet_bound_to_a_segment_the_target_lacks_is_held() -> Result<(), Box<dyn Error>> {
        let none = InterfaceMap::default();
        assert_eq!(
            held("ipv6 subnet Home\n bind Bridge1\n", &none)?,
            Disposition::Copy,
            "listed on the target"
        );
        assert_eq!(
            held("ipv6 subnet Home\n bind Bridge5\n", &none)?,
            Disposition::SkipHardware,
            "neither listed nor mapped"
        );
        assert_eq!(
            held(
                "ipv6 subnet Home\n bind Bridge5\n",
                &renamed("Bridge5", "Bridge1")?
            )?,
            Disposition::Remap,
            "mapped onto a listed segment"
        );
        assert_eq!(
            held(
                "ipv6 subnet Home\n bind Bridge5\n",
                &renamed("Bridge5", "Bridge9")?
            )?,
            Disposition::SkipHardware,
            "mapped onto a segment the target lacks too"
        );
        Ok(())
    }

    /// A PPPoE pass-through is copied only when both of its interfaces are on the target or
    /// mapped onto ones that are.
    #[test]
    fn a_pppoe_pass_through_naming_an_interface_the_target_lacks_is_held()
    -> Result<(), Box<dyn Error>> {
        let none = InterfaceMap::default();
        assert_eq!(
            held("pppoe pass through ISP Bridge1\n", &none)?,
            Disposition::Copy,
            "both listed"
        );
        assert_eq!(
            held("pppoe pass through ISP Bridge5\n", &none)?,
            Disposition::SkipHardware,
            "the segment is neither listed nor mapped"
        );
        assert_eq!(
            held("pppoe pass through GigabitEthernet9 Bridge1\n", &none)?,
            Disposition::SkipHardware,
            "the provider interface is neither listed nor mapped"
        );
        assert_eq!(
            held(
                "pppoe pass through ISP Bridge5\n",
                &renamed("Bridge5", "Bridge1")?
            )?,
            Disposition::Remap,
            "the segment is mapped onto a listed one"
        );
        Ok(())
    }

    /// A held line carries its reason and no output, and the operator can include it by its
    /// number: it is then copied and says so.
    #[test]
    fn a_held_reference_is_included_by_its_number() -> Result<(), Box<dyn Error>> {
        for source in [
            "ipv6 subnet Home\n bind Bridge5\n",
            "pppoe pass through ISP Bridge5\n",
        ] {
            let held = classify(source, &InterfaceMap::default(), &BTreeSet::new())?;
            let item = held.last().ok_or("a line")?;
            assert_eq!(item.disposition, Disposition::SkipHardware, "{source}");
            assert!(item.output.is_none(), "{source}");
            assert!(item.evidence.is_some(), "{source}");

            let included = classify(
                source,
                &InterfaceMap::default(),
                &BTreeSet::from([item.source_index]),
            )?;
            let sent = included.last().ok_or("a line")?;
            assert_eq!(sent.disposition, Disposition::Copy, "{source}");
            assert!(sent.output.is_some(), "{source}");
        }
        Ok(())
    }

    /// An IPv6 pinhole that names an interface is held when the target neither lists it nor has
    /// it mapped onto one it lists, follows the interface map when it has, and is copied when it
    /// names none.
    #[test]
    fn an_ipv6_pinhole_naming_an_interface_the_target_lacks_is_held() -> Result<(), Box<dyn Error>>
    {
        let none = InterfaceMap::default();
        assert_eq!(
            held("ipv6 static tcp ISP 02:00:00:00:00:01 443\n", &none)?,
            Disposition::Copy,
            "listed on the target"
        );
        assert_eq!(
            held("ipv6 static tcp Bridge5 02:00:00:00:00:01 443\n", &none)?,
            Disposition::SkipHardware,
            "neither listed nor mapped"
        );
        assert_eq!(
            held(
                "ipv6 static tcp Bridge5 02:00:00:00:00:01 443\n",
                &renamed("Bridge5", "Bridge1")?
            )?,
            Disposition::Remap,
            "mapped onto a listed interface"
        );
        assert_eq!(
            held("ipv6 static 02:00:00:00:00:01\n", &none)?,
            Disposition::Copy,
            "names no interface"
        );
        assert_eq!(
            held(
                "ipv6 static udp Bridge5 02:00:00:00:00:01 5000 through 5010\n",
                &none
            )?,
            Disposition::SkipHardware,
            "a range names the interface too"
        );
        Ok(())
    }

    /// A line that sets a property of "the n-th pinhole row" of the source is held for the
    /// operator and sends nothing: the numbering differs on the target.
    #[test]
    fn a_position_bound_pinhole_line_is_held() -> Result<(), Box<dyn Error>> {
        let none = InterfaceMap::default();
        for line in [
            "ipv6 static rule 1 disable\n",
            "ipv6 static rule 0 schedule night\n",
        ] {
            let found = classify(line, &none, &BTreeSet::new())?;
            let item = found.last().ok_or("a line")?;
            assert_eq!(item.disposition, Disposition::NeedsInput, "{line}");
            assert!(item.output.is_none(), "{line}");
        }
        Ok(())
    }
}
