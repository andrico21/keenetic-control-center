//! How the migration treats a WireGuard server (5.2): the listen port, the peers with their
//! allowed ranges and preshared keys, and the server binding travel together as Copy; the
//! preshared key is copied by the secret mechanism, never held back from its peer.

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

    /// Classifies `source` onto an empty target with the 5.1 catalog of a KN-1811.
    fn classify(source: &str) -> Result<Vec<ClassifiedItem>, Box<dyn Error>> {
        let catalog =
            Catalog::for_firmware_and_model(FirmwareVersion::from_str("5.1.0")?, Some("KN-1811"))?;
        let source_ast = parse(source)?;
        let target_ast = parse("")?;
        let installed = BTreeSet::new();
        let known = BTreeSet::from(["Bridge0".to_owned(), "ISP".to_owned()]);
        let view = ClassificationTarget::new(
            Some(&catalog),
            &target_ast,
            &installed,
            None,
            InterfaceInventory::Available(&known),
        );
        let (ports, radios) = (PortMap::default(), RadioMap::default());
        let interfaces = InterfaceMap::default();
        let (passwords, overwrites) = (BTreeMap::new(), BTreeSet::new());
        let choices =
            ClassificationChoices::new(&ports, &radios, &interfaces, &passwords, &overwrites);
        Ok(rules::classify(&source_ast, view, &choices)?)
    }

    /// A WireGuard server's lines stand or fall together: each one, the preshared key
    /// included, is copied, and none is held or unsupported.
    #[test]
    fn a_wireguard_server_is_copied_with_its_peer_and_preshared_key() -> Result<(), Box<dyn Error>>
    {
        let secret = ["ns3", "ZmFrZQ"].join(" ");
        let source = format!(
            "interface Wireguard0\n wireguard listen-port 51820\n wireguard peer peer-key-1 peer-1\n  endpoint host-4.example.invalid:51820\n  allow-ips 0.0.0.0 0.0.0.0\n  preshared-key {secret}\nwireguard-server\n interface Wireguard0\n"
        );
        let found = classify(&source)?;
        assert!(!found.is_empty());
        let held: Vec<&Disposition> = found
            .iter()
            .map(|item| &item.disposition)
            .filter(|disposition| **disposition != Disposition::Copy)
            .collect();
        assert!(held.is_empty(), "lines not copied: {held:?}");
        Ok(())
    }
}
