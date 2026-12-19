//! The firmware lines the raw tools validate against: every embedded catalog.
#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    reason = "test code fails by assertion"
)]

use kcc_catalog::{RawAuthorization, Risk};

use super::{catalog_for_version, preliminary_risk};
use crate::McpFailure;

/// `system backup commit` exists from 5.2 on: the 5.2 catalog validates it, every older
/// one refuses it, and an unknown line stays an invalid argument.
#[test]
fn a_command_of_the_5_2_line_is_known_to_that_line_only() -> Result<(), McpFailure> {
    let line = "system backup commit";
    let validates = |version| -> Result<bool, McpFailure> {
        Ok(catalog_for_version(version)?
            .validate_cli(line, RawAuthorization::default())
            .is_ok())
    };

    assert!(validates("5.2")?, "5.2 validates the command");
    for older in ["4.3", "5.0", "5.1"] {
        assert!(!validates(older)?, "{older} refuses the command");
    }
    assert!(matches!(
        catalog_for_version("5.3"),
        Err(McpFailure::InvalidArguments)
    ));
    Ok(())
}

/// The preliminary class of a raw line is taken from the catalogs that accept it, the 5.2 one
/// included, and a line no catalog accepts is refused.
#[test]
fn the_preliminary_risk_sees_the_5_2_only_commands() -> Result<(), McpFailure> {
    let risk = |line: &'static str| {
        preliminary_risk(|catalog| catalog.validate_cli(line, RawAuthorization::default()))
    };

    assert_eq!(risk("system backup commit")?, Risk::Destructive);
    assert!(matches!(
        risk("system backup no-such-word"),
        Err(McpFailure::ValidationFailed)
    ));
    Ok(())
}
