//! How the migration treats the multicast, PPPoE, IPv6 subnet and speed-limit lines (todo 44):
//! `mdns`, `igmp-proxy` and `pppoe pass` are copied, an `ipv6 subnet` bound to a renamed
//! segment is remapped, and a client's speed limit waits for an operator unless the client
//! is registered on the target or by the source itself.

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

    /// The interface map `source -> target`.
    fn renamed(source: &str, target: &str) -> Result<InterfaceMap, Box<dyn Error>> {
        Ok(serde_json::from_value(
            serde_json::json!({"entries": [{"source": source, "target": target}]}),
        )?)
    }

    /// Classifies `source` onto a target whose running configuration is `target`, with the
    /// 5.1 catalog of a KN-1811 and the interface map `interfaces`.
    fn classify(
        source: &str,
        target: &str,
        interfaces: &InterfaceMap,
    ) -> Result<Vec<ClassifiedItem>, Box<dyn Error>> {
        let catalog =
            Catalog::for_firmware_and_model(FirmwareVersion::from_str("5.1.0")?, Some("KN-1811"))?;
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

    /// The dispositions of the lines of `source` onto `target`, in order.
    fn dispositions(source: &str, target: &str) -> Result<Vec<Disposition>, Box<dyn Error>> {
        Ok(classify(source, target, &InterfaceMap::default())?
            .iter()
            .map(|item| item.disposition)
            .collect())
    }

    /// Todo 44 (B3): the multicast DNS relay, the IGMP proxy and the PPPoE pass-through are
    /// settings of the router that the migration copies unchanged.
    #[test]
    fn multicast_and_pppoe_lines_are_copied() -> Result<(), Box<dyn Error>> {
        let found = classify(
            "mdns\n reflector disable\nigmp-proxy\n fast-leave\npppoe pass through ISP Bridge0\n",
            "",
            &InterfaceMap::default(),
        )?;

        let kinds: Vec<_> = found
            .iter()
            .map(|item| (item.disposition, item.rule_id.as_str()))
            .collect();
        assert_eq!(
            kinds,
            [
                (Disposition::Copy, "default-copy"),
                (Disposition::Copy, "default-copy"),
                (Disposition::Copy, "default-copy")
            ]
        );
        Ok(())
    }

    /// Todo 44 (B3): an IPv6 subnet bound to a segment whose interface the operator renamed
    /// is sent with the renamed interface.
    #[test]
    fn an_ipv6_subnet_follows_the_renamed_segment() -> Result<(), Box<dyn Error>> {
        let found = classify(
            "ipv6 subnet Default\n bind Bridge0\n mode slaac\n",
            "",
            &renamed("Bridge0", "Bridge1")?,
        )?;

        let [bind, mode] = found.as_slice() else {
            return Err("two lines".into());
        };
        assert_eq!(bind.disposition, Disposition::Remap);
        assert_eq!(
            bind.after.as_deref(),
            Some("ipv6 subnet Default bind Bridge1")
        );
        assert_eq!(mode.disposition, Disposition::Copy);
        Ok(())
    }

    /// Todo 44 (B4): a speed limit of a client that will not exist waits for an operator.
    ///
    /// One of a client the source registers, or the target already has, is copied; the limit
    /// of every unregistered client and of a segment are copied.
    #[test]
    fn a_speed_limit_of_a_client_that_will_not_exist_waits_for_an_operator()
    -> Result<(), Box<dyn Error>> {
        let orphan = "ip traffic-shape host 02:00:00:00:44:01 rate 1000\n";
        let registered = "known host host-1 02:00:00:00:44:02\nip traffic-shape host 02:00:00:00:44:02 rate 1000\n";
        let others =
            "ip traffic-shape unknown-host rate 500\ninterface Bridge1\n traffic-shape rate 2000\n";

        let orphaned = classify(orphan, "", &InterfaceMap::default())?;
        assert_eq!(orphaned[0].disposition, Disposition::NeedsInput);
        assert_eq!(orphaned[0].rule_id, "review-traffic-shape-host");
        assert!(orphaned[0].output.is_none());
        assert_eq!(
            dispositions(registered, "")?,
            [Disposition::Copy, Disposition::Copy],
            "the source registers the client"
        );
        assert_eq!(
            dispositions(orphan, "known host host-9 02:00:00:00:44:01\n")?,
            [Disposition::Copy],
            "the target already has the client"
        );
        assert_eq!(
            dispositions(orphan, "known host host-9 02:00:00:00:44:09\n")?,
            [Disposition::NeedsInput],
            "another client of the target is not this one"
        );
        assert_eq!(
            dispositions(others, "")?,
            [Disposition::Copy, Disposition::Copy]
        );
        Ok(())
    }
}
