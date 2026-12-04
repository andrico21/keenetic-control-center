//! The class guard of `kcc_rci_read` decides by the validated class alone.

use core::error::Error;

use kcc_catalog::{Catalog, HttpMethod, Risk};
use kcc_rci::version::{FirmwareVersion, Stage};
use serde_json::json;

use crate::{McpFailure, generic::rci::read_class};

/// A management leaf nested under a setting is refused by its class.
///
/// It validates as a GET of the setting and carries the leaf's class: the guard refuses it by
/// that class, whatever the encoder of the query would do with a nested body.
#[test]
fn a_nested_leaf_above_a_read_is_refused_by_the_guard() -> Result<(), Box<dyn Error>> {
    let catalog = Catalog::for_firmware_and_model(
        FirmwareVersion::new(5, 1, Stage::Release, 0, 0),
        Some("KN-1811"),
    )?;
    let nested = catalog
        .validate("interface", HttpMethod::Get, &json!({"power-cycle": {}}))
        .map_err(|issues| format!("{issues:?}"))?;
    assert!(nested.risk > Risk::Read, "{:?}", nested.risk);
    assert_eq!(read_class(&nested), Err(McpFailure::ValidationFailed));
    let shown = catalog
        .validate("show version", HttpMethod::Get, &json!({}))
        .map_err(|issues| format!("{issues:?}"))?;
    assert_eq!(read_class(&shown), Ok(()));
    Ok(())
}
