//! Hardware-bound lines are decided by what the target reports (todo 47).
//!
//! A line bound to a switch port, a VLAN, a base port or a radio is looked up in the
//! target's own interface list and the maps; the answer is the line's evidence, and the
//! evidence picks the disposition. A line no read can answer (the DECT base, a LED) is
//! left out and says it was not asked. Either way the operator can include the line.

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
    use core::{error::Error, net::SocketAddr, str::FromStr as _};

    use kcc_config::config_text::{flatten, parse};
    use kcc_i18n::{bundle::tr, keys, locale::Locale};
    use kcc_migrate::{
        inventory::{InventoryClient, RadioBand, TargetInventory, source_version},
        maps::{InterfaceMap, MapEntry, PortMap, RadioMap},
        planner::{Choices, MigrationMaps, Planner},
        report::MigrationReport,
        rules::{
            ClassificationChoices, ClassificationTarget, ClassifiedItem, Disposition,
            InterfaceInventory, classify, evidence::Evidence, reason::Reason,
        },
        source::SourceConfig,
    };
    use kcc_rci::{RouterUrl, auth::Credentials};
    use kcc_testkit::{
        DEFAULT_LOGIN, DEFAULT_PASSWORD, FakeRouter, log_capture, model::Profile,
        outbound::loopback_client,
    };
    use secrecy::SecretString;

    /// The header of a source file the planner reads.
    const HEADER: &str = "! $$$ Model: Keenetic Giga\n! $$$ Version: 4.3.0\n";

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

    /// The number of the source line that contains `needle`.
    fn number_of(source_text: &str, needle: &str) -> Result<usize, Box<dyn Error>> {
        flatten(&parse(source_text)?)
            .iter()
            .position(|candidate| candidate.to_string().contains(needle))
            .ok_or_else(|| format!("no line for {needle}").into())
    }

    /// A real read-only inventory of the default fake KN-1811, whose interface list names
    /// `GigabitEthernet0/4` and the radios `WifiMaster0` and `WifiMaster1`.
    async fn inventory() -> Result<TargetInventory, Box<dyn Error>> {
        let router = FakeRouter::builder(Profile::default()).build()?;
        let (address, handle) = router.serve(SocketAddr::from(([127, 0, 0, 1], 0))).await?;
        let url = RouterUrl::from_str(&format!("http://{address}"))?;
        let credentials = Credentials::new(
            DEFAULT_LOGIN.to_owned(),
            SecretString::from(DEFAULT_PASSWORD.to_owned()),
        );
        let client = InventoryClient::from_client(&loopback_client(url, credentials).await?);
        let collected = TargetInventory::collect(&client, Some(source_version("4.3.0")?)).await?;
        handle.shutdown().await?;
        Ok(collected)
    }

    /// A port's link settings follow their port by name.
    ///
    /// Speed, duplex, flow control and link aggregation go to a target that has the port and
    /// not to one that lacks it, and the line says why it was left out.
    #[test]
    fn a_ports_link_settings_follow_the_port_the_target_has() -> Result<(), Box<dyn Error>> {
        let source = "interface GigabitEthernet0/4\n speed 100\n duplex full\n flowcontrol on\n switchport link-group\n!\ninterface GigabitEthernet0/3\n speed 10\n!\n";
        let items = run(source, Some(&["GigabitEthernet0/4"]), &[], &BTreeSet::new())?;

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

    /// Todo 47: a target that lacks a port is never sent its lines.
    ///
    /// The old classification copied every port line by name, so the line of a port the
    /// target does not have was a default copy.
    #[test]
    fn a_port_the_target_lacks_is_never_copied_and_one_it_has_keeps_its_line()
    -> Result<(), Box<dyn Error>> {
        let source = "interface GigabitEthernet0/3\n description spare\n!\ninterface GigabitEthernet0/4\n description uplink\n!\n";
        let items = run(source, Some(&["GigabitEthernet0/4"]), &[], &BTreeSet::new())?;

        let has = line(&items, "GigabitEthernet0/4")?;
        assert_eq!(has.disposition, Disposition::Copy);
        assert_eq!(has.evidence, Some(Evidence::Matches));
        assert_eq!(has.reason, Reason::HardwareOnTarget);
        assert!(has.output.is_some());

        let lacks = line(&items, "GigabitEthernet0/3")?;
        assert_eq!(lacks.disposition, Disposition::SkipHardware);
        assert_eq!(lacks.evidence, Some(Evidence::TargetLacks));
        assert_eq!(lacks.reason, Reason::HardwareMissingOnTarget);
        assert!(lacks.output.is_none());
        Ok(())
    }

    /// Todo 47: a mapped port is looked up under its target name.
    #[test]
    fn a_mapped_port_is_remapped_when_the_target_has_it_and_skipped_when_it_does_not()
    -> Result<(), Box<dyn Error>> {
        let source = "interface GigabitEthernet0/3\n description spare\n!\n";
        let ports = [("GigabitEthernet0/3", "GigabitEthernet0/1")];

        let there = run(
            source,
            Some(&["GigabitEthernet0/1"]),
            &ports,
            &BTreeSet::new(),
        )?;
        let moved = line(&there, "description")?;
        assert_eq!(moved.disposition, Disposition::Remap);
        assert_eq!(moved.evidence, Some(Evidence::Matches));
        assert_eq!(
            moved.after.as_deref(),
            Some("interface GigabitEthernet0/1 description spare")
        );

        let nowhere = run(source, Some(&[]), &ports, &BTreeSet::new())?;
        let lost = line(&nowhere, "description")?;
        assert_eq!(lost.disposition, Disposition::SkipHardware);
        assert_eq!(lost.evidence, Some(Evidence::TargetLacks));
        Ok(())
    }

    /// Todo 47: base ports, switch VLANs and radios are looked up like ports, and a name
    /// that is not router hardware is not looked up at all.
    #[test]
    fn base_ports_vlans_and_radios_are_looked_up_and_other_names_are_not()
    -> Result<(), Box<dyn Error>> {
        for name in ["GigabitEthernet1", "GigabitEthernet0/Vlan2", "WifiMaster1"] {
            let source = format!("interface {name}\n description x\n!\n");
            let absent = run(&source, Some(&["Bridge0"]), &[], &BTreeSet::new())?;
            let lacks = line(&absent, "description")?;
            assert_eq!(
                (lacks.disposition, lacks.evidence),
                (Disposition::SkipHardware, Some(Evidence::TargetLacks)),
                "{name} absent"
            );
            let listed = run(&source, Some(&[name]), &[], &BTreeSet::new())?;
            let has = line(&listed, "description")?;
            assert_eq!(
                (has.disposition, has.evidence),
                (Disposition::Copy, Some(Evidence::Matches)),
                "{name} present"
            );
        }
        for name in ["WifiMaster0/AccessPoint1", "Bridge0", "Wireguard0", "ISP"] {
            let source = format!("interface {name}\n description x\n!\n");
            let items = run(&source, Some(&["Bridge1"]), &[], &BTreeSet::new())?;
            let item = line(&items, "description")?;
            assert_eq!(
                (item.disposition, item.evidence),
                (Disposition::Copy, None),
                "{name}"
            );
        }
        Ok(())
    }

    /// Todo 47: with no readable interface list the line is not copied blindly either.
    #[test]
    fn an_unreadable_interface_list_asks_instead_of_copying() -> Result<(), Box<dyn Error>> {
        let source = "interface GigabitEthernet0/4\n description uplink\n!\n";
        let items = run(source, None, &[], &BTreeSet::new())?;
        let item = line(&items, "description")?;
        assert_eq!(item.disposition, Disposition::SkipHardware);
        assert_eq!(item.evidence, Some(Evidence::NotAsked));
        assert!(item.output.is_none());
        Ok(())
    }

    /// Todo 47: including a skipped line copies it, and only that line.
    #[test]
    fn including_a_skipped_line_copies_it() -> Result<(), Box<dyn Error>> {
        let whole = "interface GigabitEthernet0/3\n description spare\n up\n!\n";
        let included = BTreeSet::from([number_of(whole, "description")?]);
        let items = run(whole, Some(&[]), &[], &included)?;
        let copied = line(&items, "description")?;
        assert_eq!(copied.disposition, Disposition::Copy);
        assert_eq!(copied.reason, Reason::OperatorIncluded);
        assert_eq!(copied.evidence, Some(Evidence::TargetLacks));
        assert!(copied.output.is_some());
        assert_eq!(
            line(&items, " up")?.disposition,
            Disposition::SkipHardware,
            "a line that was not included stays out"
        );
        Ok(())
    }

    /// Todo 47: lines no read can answer for are not asked, left out and includable.
    ///
    /// They are the lines of a LED, a button, the Entware disk, a printer, a radio's
    /// calibration and the DECT base and phone ports. The source's packet capture is not
    /// hardware and has no override.
    #[test]
    fn lines_no_read_can_answer_are_not_asked_and_can_be_included() -> Result<(), Box<dyn Error>> {
        let lines = [
            ("system led mode 3", "hardware-led"),
            ("system button reset restore", "hardware-button"),
            ("opkg disk usb-drive:/", "entware-disk"),
            ("printer printer-1 bind", "hardware-printer-binding"),
            (
                "interface WifiMaster0 rf e2p calibration",
                "hardware-radio-eeprom",
            ),
            ("nvox dect base serial S000001", "hardware-nvox-dect"),
            ("nvox fxs port 1 impedance 600", "hardware-nvox-fxs"),
        ];
        for (text, rule) in lines {
            let source = format!("{text}\n");
            let left = run(&source, Some(&[]), &[], &BTreeSet::new())?;
            let item = left.first().ok_or("no item")?;
            assert_eq!(
                (item.disposition, item.evidence, item.rule_id.as_str()),
                (Disposition::SkipHardware, Some(Evidence::NotAsked), rule),
                "{text}"
            );
            let included = BTreeSet::from([number_of(&source, text)?]);
            let taken = run(&source, Some(&[]), &[], &included)?;
            let copied = taken.first().ok_or("no item")?;
            assert_eq!(
                (copied.disposition, copied.reason),
                (Disposition::Copy, Reason::OperatorIncluded),
                "{text}"
            );
        }
        let capture = "monitor capture interface Bridge0 enable\n";
        let included = BTreeSet::from([number_of(capture, "monitor")?]);
        let items = run(capture, Some(&[]), &[], &included)?;
        let held = items.first().ok_or("no item")?;
        assert_eq!(
            (held.disposition, held.evidence, held.rule_id.as_str()),
            (Disposition::SkipHardware, None, "diagnostic-capture")
        );
        Ok(())
    }

    /// Todo 47: the DECT base PIN is masked in everything a surface prints, and an
    /// included PIN line still goes out through the registered-secret path.
    #[tokio::test]
    async fn a_dect_pin_stays_masked_when_it_is_skipped_and_when_it_is_included()
    -> Result<(), Box<dyn Error>> {
        let pin = format!("{}{}", 4821_u16, 7_u8);
        let text = format!("{HEADER}nvox dect base pin {pin}\n");
        let source = SourceConfig::from_bytes(text.as_bytes())?;
        let target = inventory().await?;
        let maps = MigrationMaps::default();
        let (logs, _guard) = log_capture::start();

        let skipped = Planner::classify(&source, &target, &maps, &Choices::default())?;
        let held = skipped.first().ok_or("no item")?;
        assert_eq!(
            (held.disposition, held.evidence),
            (Disposition::SkipHardware, Some(Evidence::NotAsked))
        );

        let mut choices = Choices::default();
        let number = number_of(&text, "nvox dect base pin")?;
        let _new = choices.include.insert(number);
        let classified = Planner::classify(&source, &target, &maps, &choices)?;
        let copied = classified.first().ok_or("no item")?;
        assert_eq!(
            (copied.disposition, copied.reason, copied.rule_id.as_str()),
            (
                Disposition::Copy,
                Reason::OperatorIncluded,
                "copy-registered-secret"
            )
        );
        assert_eq!(
            copied
                .output
                .as_ref()
                .map(secrecy::ExposeSecret::expose_secret),
            Some(format!("nvox dect base pin {pin}").as_str()),
            "the line sent keeps its value"
        );
        let plan = Planner::plan(&source, &target, &maps, &choices)?;
        let report = MigrationReport::from_plan(&plan, Locale::En);
        let shown = [
            format!("{copied:?}"),
            format!("{classified:?}"),
            copied.before.clone(),
            copied.after.clone().unwrap_or_default(),
            format!("{plan:?}"),
            serde_json::to_string(&plan)?,
            report.to_json()?,
            report.to_markdown(Locale::En),
            report.to_html(Locale::En)?,
            logs.text(),
        ];
        for (index, surface) in shown.iter().enumerate() {
            assert!(!surface.contains(&pin), "surface {index} shows the PIN");
        }
        assert!(
            plan.phases
                .additive
                .iter()
                .any(|planned| planned.expose_command().contains(&pin)),
            "the included line is planned"
        );
        Ok(())
    }

    /// Todo 47: an included line the target's catalog cannot build stays unsupported and
    /// says so; one it can build is planned.
    #[tokio::test]
    async fn an_included_line_the_target_cannot_build_stays_unsupported()
    -> Result<(), Box<dyn Error>> {
        let text =
            format!("{HEADER}interface GigabitEthernet0/Vlan5\n vlan-id 5\n description lab\n!\n");
        let source = SourceConfig::from_bytes(text.as_bytes())?;
        let target = inventory().await?;
        let maps = MigrationMaps::default();
        let mut choices = Choices::default();
        for needle in ["vlan-id", "description"] {
            let _new = choices.include.insert(number_of(&text, needle)?);
        }

        let items = Planner::classify(&source, &target, &maps, &choices)?;
        let refused = line(&items, "vlan-id")?;
        assert_eq!(refused.disposition, Disposition::Unsupported);
        assert_eq!(refused.reason, Reason::UnsupportedCommand);
        assert_eq!(refused.evidence, Some(Evidence::TargetLacks));
        let built = line(&items, "description")?;
        assert_eq!(
            (built.disposition, built.reason),
            (Disposition::Copy, Reason::OperatorIncluded)
        );
        let plan = Planner::plan(&source, &target, &maps, &choices)?;
        assert!(
            plan.phases
                .additive
                .iter()
                .any(|planned| planned.expose_command()
                    == "interface GigabitEthernet0/Vlan5 description lab")
        );
        let report = MigrationReport::from_plan(&plan, Locale::En);
        let shown = report
            .items
            .iter()
            .find(|item| item.before.contains("description"))
            .ok_or("no description item")?;
        assert_eq!(
            shown.reason,
            tr(Locale::En, keys::MIGRATE_REASON_INCLUDED, None)
        );
        Ok(())
    }

    /// Todo 47: a radio the maps send onto a radio of other bands differs, and the line is
    /// left out until it is included.
    #[tokio::test]
    async fn a_radio_mapped_onto_other_bands_differs() -> Result<(), Box<dyn Error>> {
        let text = format!(
            "{HEADER}interface WifiMaster0\n description low\n!\ninterface WifiMaster1\n description high\n!\n"
        );
        let mut source = SourceConfig::from_bytes(text.as_bytes())?;
        let mut target = inventory().await?;
        for radio in &mut target.radios {
            radio.bands = BTreeSet::from([if radio.id == "WifiMaster0" {
                RadioBand::Ghz2_4
            } else {
                RadioBand::Ghz5
            }]);
        }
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

        let same = line(&items, "low")?;
        assert_eq!(
            (same.disposition, same.evidence),
            (Disposition::Copy, Some(Evidence::Matches))
        );
        let other = line(&items, "high")?;
        assert_eq!(
            (other.disposition, other.evidence, other.reason),
            (
                Disposition::SkipHardware,
                Some(Evidence::Differs),
                Reason::HardwareMissingOnTarget
            )
        );
        Ok(())
    }

    /// Todo 47: the plan identity is stable and follows the evidence-chosen dispositions;
    /// the report counts hardware-bound lines from the evidence and shows it.
    #[tokio::test]
    async fn the_plan_id_follows_the_evidence_and_the_report_counts_it()
    -> Result<(), Box<dyn Error>> {
        let text = format!(
            "{HEADER}interface GigabitEthernet0/4\n description uplink\n!\ninterface Bridge5\n description lab\n!\n"
        );
        let source = SourceConfig::from_bytes(text.as_bytes())?;
        let with_port = inventory().await?;
        let mut without_port = with_port.clone();
        without_port.interface_inventory = Some(BTreeSet::new());
        let (maps, choices) = (MigrationMaps::default(), Choices::default());

        let first = Planner::plan(&source, &with_port, &maps, &choices)?;
        let again = Planner::plan(&source, &with_port, &maps, &choices)?;
        let lacking = Planner::plan(&source, &without_port, &maps, &choices)?;
        assert_eq!(first.plan_id, again.plan_id, "the plan id is stable");
        assert_ne!(
            first.plan_id, lacking.plan_id,
            "the evidence changed the plan"
        );

        let report = MigrationReport::from_plan(&lacking, Locale::En);
        assert_eq!(report.hardware_bound, 1);
        let bound = report
            .items
            .iter()
            .find(|item| item.before.contains("GigabitEthernet0/4"))
            .ok_or("no port item")?;
        assert_eq!(
            bound.evidence.as_deref(),
            Some("migration-evidence-target-lacks")
        );
        assert_eq!(
            bound.reason,
            tr(Locale::En, keys::MIGRATE_REASON_HARDWARE_MISSING, None)
        );
        let plain = report
            .items
            .iter()
            .find(|item| item.before.contains("Bridge5"))
            .ok_or("no bridge item")?;
        assert_eq!(plain.evidence, None);
        let lacks_text = tr(Locale::En, keys::MIGRATE_EVIDENCE_TARGET_LACKS, None);
        assert!(report.to_markdown(Locale::En).contains(&lacks_text));
        assert!(report.to_html(Locale::En)?.contains(&lacks_text));
        let counted = MigrationReport::from_plan(&first, Locale::En);
        assert_eq!(counted.hardware_bound, 1);
        let kept = counted
            .items
            .iter()
            .find(|item| item.before.contains("GigabitEthernet0/4"))
            .ok_or("no port item")?;
        assert_eq!(kept.evidence.as_deref(), Some("migration-evidence-matches"));
        assert_eq!(
            kept.reason,
            tr(Locale::En, keys::MIGRATE_REASON_HARDWARE_ON_TARGET, None)
        );
        Ok(())
    }

    /// Todo 47: every answer of the target has its text in the Markdown and HTML report.
    #[test]
    fn every_evidence_answer_has_its_text_in_the_report() -> Result<(), Box<dyn Error>> {
        let answers = [
            ("migration-evidence-matches", keys::MIGRATE_EVIDENCE_MATCHES),
            ("migration-evidence-differs", keys::MIGRATE_EVIDENCE_DIFFERS),
            (
                "migration-evidence-target-lacks",
                keys::MIGRATE_EVIDENCE_TARGET_LACKS,
            ),
            (
                "migration-evidence-not-asked",
                keys::MIGRATE_EVIDENCE_NOT_ASKED,
            ),
        ];
        let items = answers
            .iter()
            .enumerate()
            .map(|(index, (key, _text))| {
                serde_json::json!({
                    "source_index": index, "disposition": "skip-hardware",
                    "before": format!("interface Bridge{index} up"), "after": null,
                    "reason": "r", "evidence": key
                })
            })
            .collect::<Vec<_>>();
        let report: MigrationReport = serde_json::from_value(serde_json::json!({
            "schema_version": 1_u32, "plan_id": "p", "counts": {}, "hardware_bound": items.len(),
            "items": items, "target_not_clean": false, "residual": []
        }))?;
        for locale in [Locale::En, Locale::Ru] {
            let markdown = report.to_markdown(locale);
            let html = report.to_html(locale)?;
            for (key, text) in answers {
                let words = tr(locale, text, None);
                assert!(markdown.contains(&words), "{locale:?} markdown lacks {key}");
                assert!(html.contains(&words), "{locale:?} html lacks {key}");
            }
        }
        Ok(())
    }

    /// Todo 47: a report written before the evidence existed still parses.
    #[test]
    fn a_report_without_evidence_still_parses() -> Result<(), Box<dyn Error>> {
        let old = r#"{"schema_version":1,"plan_id":"p","counts":{"copy":1},"items":[{"source_index":0,"disposition":"copy","before":"a","after":null,"reason":"r"}],"target_not_clean":false,"residual":[]}"#;
        let report: MigrationReport = serde_json::from_str(old)?;
        assert_eq!(report.hardware_bound, 0);
        assert_eq!(
            report.items.first().map(|item| item.evidence.clone()),
            Some(None)
        );
        Ok(())
    }
}
