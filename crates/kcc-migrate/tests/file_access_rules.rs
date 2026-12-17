//! The migration of the file manager's permission rows: a row of `access <directory> <user>
//! <mode>` is copied by its own rule, and the files themselves are never part of a
//! configuration.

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
            self, ClassificationChoices, ClassificationTarget, Disposition, InterfaceInventory,
        },
    };
    use kcc_rci::version::FirmwareVersion;

    extern crate alloc;

    /// The disposition and rule of each line of `source`, classified onto a 5.1 target.
    fn kinds(source: &str) -> Result<Vec<(Disposition, String)>, Box<dyn Error>> {
        let catalog =
            Catalog::for_firmware_and_model(FirmwareVersion::from_str("5.1.0")?, Some("KN-1811"))?;
        let (source_ast, target_ast) = (parse(source)?, parse("")?);
        let installed = BTreeSet::new();
        let known = BTreeSet::from(["Bridge0".to_owned()]);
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
        Ok(rules::classify(&source_ast, view, &choices)?
            .into_iter()
            .map(|item| (item.disposition, item.rule_id))
            .collect())
    }

    /// A permission row is copied by its own rule, whatever its mode.
    #[test]
    fn a_permission_row_is_copied_by_its_own_rule() -> Result<(), Box<dyn Error>> {
        for mode in ["forbidden", "inherited", "read", "read/write", "write"] {
            let found = kinds(&format!("access Media0:/docs user-1 {mode}\n"))?;
            assert_eq!(
                found,
                [(Disposition::Copy, "copy-file-access".to_owned())],
                "{mode}"
            );
        }
        Ok(())
    }

    /// The rule names the `access` family only: an access list keeps its own classification.
    #[test]
    fn an_access_list_is_not_a_permission_row() -> Result<(), Box<dyn Error>> {
        let found = kinds("access-list acl-1\n    deny ip any any\n")?;
        assert!(
            found.iter().all(|(_, rule)| rule != "copy-file-access"),
            "{found:?}"
        );
        Ok(())
    }
}
