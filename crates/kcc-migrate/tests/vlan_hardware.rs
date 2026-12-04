//! A switch VLAN interface is created by a configuration (todo 47).
//!
//! A VLAN is not discovered hardware: a target of the same model lists only the VLANs its
//! own configuration has, and a migration exists to create the others. The only hardware
//! fact behind a VLAN is the switch it hangs on, so a VLAN line is confirmed by the target's
//! own interface list naming that switch (the base port), under the name the maps give it,
//! or naming the VLAN itself. Ports, base ports and radios are asked as before.

extern crate alloc;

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

    use kcc_config::config_text::parse;
    use kcc_migrate::{
        maps::{InterfaceMap, MapEntry, PortMap, RadioMap},
        rules::{
            ClassificationChoices, ClassificationTarget, ClassifiedItem, Disposition,
            InterfaceInventory, classify, evidence::Evidence, reason::Reason,
        },
    };

    /// The switch families whose VLANs the engine knows.
    const SWITCHES: [&str; 3] = ["GigabitEthernet", "FastEthernet", "Ethernet"];

    /// Classifies `source_text` against the interface list `present` (`None`: unreadable),
    /// the port renames `ports` and the numbers of the included lines, without a catalog.
    fn run(
        source_text: &str,
        present: Option<&[&str]>,
        ports: &[(&str, &str)],
        included: &BTreeSet<usize>,
    ) -> Result<Vec<ClassifiedItem>, Box<dyn Error>> {
        let source = parse(source_text)?;
        let target = parse("")?;
        let installed = BTreeSet::new();
        let names = present.map(|listed| {
            listed
                .iter()
                .map(|name| (*name).to_owned())
                .collect::<BTreeSet<_>>()
        });
        let port_map = ports
            .iter()
            .map(|(from, to)| MapEntry::new((*from).to_owned(), Some((*to).to_owned())))
            .collect::<PortMap>();
        let (radio_map, interface_map) = (RadioMap::default(), InterfaceMap::default());
        let (passwords, overwrites) = (BTreeMap::new(), BTreeSet::new());
        let choices = ClassificationChoices::new(
            &port_map,
            &radio_map,
            &interface_map,
            &passwords,
            &overwrites,
        )
        .with_include(included);
        let view = ClassificationTarget::new(
            None,
            &target,
            &installed,
            None,
            InterfaceInventory::from(names.as_ref()),
        );
        Ok(classify(&source, view, &choices)?)
    }

    /// The first item whose redacted source line contains `needle`.
    fn line<'items>(
        items: &'items [ClassifiedItem],
        needle: &str,
    ) -> Result<&'items ClassifiedItem, Box<dyn Error>> {
        items
            .iter()
            .find(|item| item.before.contains(needle))
            .ok_or_else(|| format!("no item for {needle}").into())
    }

    /// The bridge membership item that lists `member`.
    fn member<'items>(
        items: &'items [ClassifiedItem],
        name: &str,
    ) -> Result<&'items ClassifiedItem, Box<dyn Error>> {
        items
            .iter()
            .find(|item| item.before.ends_with(&format!("include {name}")))
            .ok_or_else(|| format!("no membership for {name}").into())
    }

    /// What a hardware-bound line was decided as.
    fn decided(item: &ClassifiedItem) -> (Disposition, Option<Evidence>, Reason, bool) {
        (
            item.disposition,
            item.evidence,
            item.reason,
            item.output.is_some(),
        )
    }

    /// The decision of a line the target confirms: copied, and sent.
    const CONFIRMED: (Disposition, Option<Evidence>, Reason, bool) = (
        Disposition::Copy,
        Some(Evidence::Matches),
        Reason::HardwareOnTarget,
        true,
    );

    /// The decision of a line the target does not confirm: left out, and not sent.
    const LACKING: (Disposition, Option<Evidence>, Reason, bool) = (
        Disposition::SkipHardware,
        Some(Evidence::TargetLacks),
        Reason::HardwareMissingOnTarget,
        false,
    );

    /// Todo 47: a VLAN line is copied when the target has the switch, listed VLAN or not.
    ///
    /// A target of the same model lists only the VLANs it already has, so a VLAN the source
    /// creates is never in its list. The switch it hangs on is: its base port. A target that
    /// has another switch, or a port of this one, has no such switch.
    #[test]
    fn a_vlan_is_confirmed_by_its_switch_whether_or_not_the_target_lists_it()
    -> Result<(), Box<dyn Error>> {
        for family in SWITCHES {
            let vlan = format!("{family}0/Vlan10");
            let source = format!("interface {vlan}\n description lab\n!\n");
            let other = format!("{family}1");
            let port = format!("{family}0/1");
            let switch = format!("{family}0");
            for (case, listed, expected) in [
                ("switch listed", vec![switch.as_str()], CONFIRMED),
                (
                    "switch and VLAN listed",
                    vec![switch.as_str(), vlan.as_str()],
                    CONFIRMED,
                ),
                ("VLAN listed", vec![vlan.as_str()], CONFIRMED),
                ("another switch", vec![other.as_str()], LACKING),
                ("only a port of the switch", vec![port.as_str()], LACKING),
                ("nothing", vec![], LACKING),
            ] {
                let items = run(&source, Some(&listed), &[], &BTreeSet::new())?;
                assert_eq!(
                    decided(line(&items, "description")?),
                    expected,
                    "{vlan}: {case}"
                );
            }
        }
        Ok(())
    }

    /// Todo 47: with no readable interface list a VLAN line is asked about, not copied.
    #[test]
    fn an_unreadable_interface_list_asks_about_a_vlan() -> Result<(), Box<dyn Error>> {
        let source = "interface GigabitEthernet0/Vlan10\n description lab\n!\n";
        let items = run(source, None, &[], &BTreeSet::new())?;
        let asked = line(&items, "description")?;
        assert_eq!(
            (asked.disposition, asked.evidence, asked.output.is_some()),
            (Disposition::SkipHardware, Some(Evidence::NotAsked), false)
        );
        Ok(())
    }

    /// Todo 47: the switch is looked up under the name the port maps give it.
    #[test]
    fn the_switch_is_looked_up_under_the_name_the_port_maps_give_it() -> Result<(), Box<dyn Error>>
    {
        let source = "interface GigabitEthernet0/Vlan10\n description lab\n!\n";
        let ports = [("GigabitEthernet0", "GigabitEthernet1")];
        for (case, listed, expected) in [
            ("the mapped switch", ["GigabitEthernet1"], CONFIRMED),
            ("only the source's switch", ["GigabitEthernet0"], LACKING),
        ] {
            let items = run(source, Some(&listed), &ports, &BTreeSet::new())?;
            assert_eq!(decided(line(&items, "description")?), expected, "{case}");
        }
        Ok(())
    }

    /// Todo 47: a bridge that lists a VLAN keeps the membership exactly when the VLAN's lines
    /// are copied, and loses it with them.
    #[test]
    fn a_bridge_membership_follows_the_disposition_of_its_vlan() -> Result<(), Box<dyn Error>> {
        for family in SWITCHES {
            let vlan = format!("{family}0/Vlan10");
            let source = format!(
                "interface {vlan}\n description lab\n!\ninterface Bridge1\n include {vlan}\n!\n"
            );
            let switch = format!("{family}0");

            let kept = run(&source, Some(&[switch.as_str()]), &[], &BTreeSet::new())?;
            assert_eq!(
                decided(line(&kept, "description")?),
                CONFIRMED,
                "{vlan}: its lines"
            );
            let listed = member(&kept, &vlan)?;
            assert_eq!(
                (listed.disposition, listed.evidence),
                (Disposition::Copy, None),
                "{vlan}: the membership of a VLAN the plan creates"
            );

            let lost = run(&source, Some(&[]), &[], &BTreeSet::new())?;
            assert_eq!(
                decided(line(&lost, "description")?),
                LACKING,
                "{vlan}: its lines without the switch"
            );
            let gone = member(&lost, &vlan)?;
            assert_eq!(
                (gone.disposition, gone.evidence),
                (Disposition::SkipHardware, Some(Evidence::TargetLacks)),
                "{vlan}: the membership of a VLAN the plan leaves out"
            );
        }
        Ok(())
    }

    /// Todo 47: a VLAN line left out because the target lacks the switch can be included.
    #[test]
    fn a_vlan_line_the_target_lacks_the_switch_for_can_be_included() -> Result<(), Box<dyn Error>> {
        let source = "interface GigabitEthernet0/Vlan10\n description lab\n!\n";
        let items = run(source, Some(&[]), &[], &BTreeSet::from([0]))?;
        let copied = line(&items, "description")?;
        assert_eq!(
            (
                copied.disposition,
                copied.evidence,
                copied.reason,
                copied.output.is_some()
            ),
            (
                Disposition::Copy,
                Some(Evidence::TargetLacks),
                Reason::OperatorIncluded,
                true
            )
        );
        Ok(())
    }

    /// Todo 47: a switch is not confirmed by its VLAN, a port or another port's switch, and a
    /// radio is asked about as before.
    ///
    /// Only a VLAN is created by a configuration; the other hardware exists or does not.
    #[test]
    fn ports_base_ports_and_radios_are_not_confirmed_by_a_vlan_or_a_switch()
    -> Result<(), Box<dyn Error>> {
        let listed = ["GigabitEthernet0", "GigabitEthernet0/Vlan10"];
        for name in ["GigabitEthernet0/3", "GigabitEthernet1", "WifiMaster1"] {
            let source = format!("interface {name}\n description x\n!\n");
            let items = run(&source, Some(&listed), &[], &BTreeSet::new())?;
            assert_eq!(decided(line(&items, "description")?), LACKING, "{name}");
        }
        for name in ["GigabitEthernet0", "GigabitEthernet0/3", "WifiMaster1"] {
            let source = format!("interface {name}\n description x\n!\n");
            let items = run(&source, Some(&[name]), &[], &BTreeSet::new())?;
            let (disposition, evidence, _reason, sent) = CONFIRMED;
            let reason = if name.starts_with("WifiMaster") {
                Reason::HardwareOnTargetByName
            } else {
                Reason::HardwareOnTarget
            };
            assert_eq!(
                decided(line(&items, "description")?),
                (disposition, evidence, reason, sent),
                "{name}: a radio's bands are not compared without a source router"
            );
        }
        Ok(())
    }
}
