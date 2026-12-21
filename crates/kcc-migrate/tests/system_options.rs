//! The system options in a migration.
//!
//! The ones that are not hardware are copied; the ones that belong to the router's hardware (a
//! port's link settings, a USB setting) are held with their reason, matched against the
//! target's own interface list where the engine can, and left for the operator to include.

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

    use kcc_config::config_text::{flatten, parse};
    use kcc_migrate::{
        maps::{InterfaceMap, PortMap, RadioMap},
        rules::{
            ClassificationChoices, ClassificationTarget, ClassifiedItem, Disposition,
            InterfaceInventory, classify, evidence::Evidence, reason::Reason,
        },
    };

    /// Classifies `source_text` against the interface list `present` (`None`: unreadable) and
    /// the numbers of the included lines, without a catalog.
    fn run(
        source_text: &str,
        present: Option<&[&str]>,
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
        let (ports, radios, interfaces) = (
            PortMap::default(),
            RadioMap::default(),
            InterfaceMap::default(),
        );
        let (passwords, overwrites) = (BTreeMap::new(), BTreeSet::new());
        let choices =
            ClassificationChoices::new(&ports, &radios, &interfaces, &passwords, &overwrites)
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

    /// The number of the source line that contains `needle`.
    fn number_of(source_text: &str, needle: &str) -> Result<usize, Box<dyn Error>> {
        flatten(&parse(source_text)?)
            .iter()
            .position(|candidate| candidate.to_string().contains(needle))
            .ok_or_else(|| format!("no line for {needle}").into())
    }

    /// The system options that are not hardware are copied, and the CDN mode is not caught
    /// by the identity rule of the `cloud` family.
    #[test]
    fn copies_the_system_option_settings() -> Result<(), Box<dyn Error>> {
        for (text, rule) in [
            ("ppe hardware", "default-copy"),
            ("system zram", "default-copy"),
            ("system zram 50", "default-copy"),
            ("system caption hostname", "default-copy"),
            ("ip conntrack max-entries 4096", "default-copy"),
            ("ip conntrack lockout duration 90", "default-copy"),
            ("ip http lockout-policy 5 600 300", "default-copy"),
            ("ip ssh lockout-policy 5 600 300", "default-copy"),
            ("ip telnet lockout-policy 5 600 300", "default-copy"),
            ("ip ftp lockout-policy 5 600 300", "default-copy"),
            ("vpn-server lockout-policy 5 600 300", "default-copy"),
            ("cloud webui cdn non-local", "copy-cloud-webui-cdn"),
        ] {
            let items = run(&format!("{text}\n"), Some(&[]), &BTreeSet::new())?;
            let item = items.first().ok_or("no item")?;
            assert_eq!(
                (item.disposition, item.rule_id.as_str()),
                (Disposition::Copy, rule),
                "{text}"
            );
        }
        let identity = run(
            "cloud control2 security-level private\n",
            Some(&[]),
            &BTreeSet::new(),
        )?;
        let item = identity.first().ok_or("no item")?;
        assert_eq!(
            (item.disposition, item.rule_id.as_str()),
            (Disposition::SkipIdentity, "identity-cloud")
        );
        Ok(())
    }

    /// The backup password and the restore state belong to the source's device: no migration
    /// carries them, the password's encoded form included.
    #[test]
    fn leaves_the_backup_password_and_state_on_the_source() -> Result<(), Box<dyn Error>> {
        let secret = format!("ns3 {}", "q".repeat(12));
        for text in [
            format!("system backup password set {secret}"),
            "system backup password set plain".to_owned(),
        ] {
            let items = run(&format!("{text}\n"), Some(&[]), &BTreeSet::new())?;
            let item = items.first().ok_or("no item")?;
            assert_eq!(
                (item.disposition, item.rule_id.as_str()),
                (Disposition::SkipIdentity, "action-system-backup"),
                "{}",
                item.before
            );
            assert!(!item.before.contains(&"q".repeat(12)), "{}", item.before);
        }
        Ok(())
    }

    /// A port's link settings follow their port by name.
    ///
    /// Speed, duplex, flow control and link aggregation go to a target that has the port and
    /// not to one that lacks it, and the line says why it was left out.
    #[test]
    fn a_ports_link_settings_follow_the_port_the_target_has() -> Result<(), Box<dyn Error>> {
        let source = "interface GigabitEthernet0/4\n speed 100\n duplex full\n flowcontrol on\n switchport link-group\n!\ninterface GigabitEthernet0/3\n speed 10\n!\n";
        let items = run(source, Some(&["GigabitEthernet0/4"]), &BTreeSet::new())?;

        for setting in [
            "speed 100",
            "duplex full",
            "flowcontrol on",
            "switchport link-group",
        ] {
            let has = line(&items, &format!("GigabitEthernet0/4 {setting}"))?;
            assert_eq!(has.disposition, Disposition::Copy, "{setting}");
            assert_eq!(has.reason, Reason::HardwareOnTarget, "{setting}");
        }
        let lacks = line(&items, "GigabitEthernet0/3 speed")?;
        assert_eq!(lacks.disposition, Disposition::SkipHardware);
        assert_eq!(lacks.evidence, Some(Evidence::TargetLacks));
        assert_eq!(lacks.reason, Reason::HardwareMissingOnTarget);
        assert!(lacks.output.is_none());
        Ok(())
    }

    /// A USB setting follows the rule of the LED and button maps.
    ///
    /// Whatever the target (one that lists the same ports, another model, or a list that could
    /// not be read) the line is held with the USB reason and says it was not asked, and the
    /// operator includes it by its number. A named setting that is not about USB stays a kernel
    /// tunable the migration skips.
    #[test]
    fn a_usb_setting_is_held_with_its_reason_and_can_be_included() -> Result<(), Box<dyn Error>> {
        let source = "system set board.usb_power 1\nsystem set vm.swappiness 60\n";
        let targets: [(&str, Option<&[&str]>); 3] = [
            ("the same model", Some(&["GigabitEthernet0/0", "UsbLte0"])),
            ("another model", Some(&["GigabitEthernet0/9"])),
            ("an unreadable list", None),
        ];
        for (what, present) in targets {
            let held = run(source, present, &BTreeSet::new())?;
            let usb = line(&held, "board.usb_power")?;
            assert_eq!(
                (
                    usb.disposition,
                    usb.evidence,
                    usb.reason,
                    usb.rule_id.as_str()
                ),
                (
                    Disposition::SkipHardware,
                    Some(Evidence::NotAsked),
                    Reason::HardwareUsb,
                    "hardware-usb-setting"
                ),
                "{what}"
            );
            assert!(usb.output.is_none(), "{what}");
            let tunable = line(&held, "vm.swappiness")?;
            assert_eq!(
                (tunable.disposition, tunable.rule_id.as_str()),
                (Disposition::SkipIdentity, "identity-kernel-tunables"),
                "{what}"
            );

            let included = BTreeSet::from([number_of(source, "board.usb_power")?]);
            let taken = run(source, present, &included)?;
            let copied = line(&taken, "board.usb_power")?;
            assert_eq!(
                (copied.disposition, copied.reason),
                (Disposition::Copy, Reason::OperatorIncluded),
                "{what}"
            );
            assert_eq!(
                line(&taken, "vm.swappiness")?.disposition,
                Disposition::SkipIdentity,
                "{what}: only the included line is copied"
            );
        }
        Ok(())
    }
}
