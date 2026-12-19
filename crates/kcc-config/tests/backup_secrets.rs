//! The credentials of the 5.2 commands: the backup password and the `WireGuard` ASC header
//! protection key never leave kcc in a configuration copy, a redacted text or a log record.
#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::tests_outside_test_module,
    clippy::panic_in_result_fn,
    reason = "integration tests report a leaked marker by assertion"
)]

use core::error::Error;

use kcc_config::{
    log_mask::mask_record,
    mask::{redact_text, redacted_copy},
};

/// A value built at run time, standing for a credential.
fn planted(salt: u16) -> String {
    format!("p{}x{}", 7_u16.pow(3), salt.pow(2))
}

/// The ASC positional arguments before the header protection key: the 16 words
/// `jc` to `i5`, the signature packets as text or as empty strings skipping them.
const ASC_BEFORE_KEY: &str = "5 20 80 10 20 1 2 3 4 15 16 a b c d e";

/// The same words with every signature packet skipped.
const ASC_SKIPPED: &str = "5 20 80 10 20 1 2 3 4 15 16 \"\" \"\" \"\" \"\" \"\"";

/// Every spelling of a credential line, each with `secret` in the credential's place.
fn spellings(secret: &str) -> Vec<String> {
    vec![
        format!("system backup password set {secret}\n"),
        format!("system backup password validate {secret}\n"),
        format!("system\n backup password set {secret}\n!\n"),
        format!("system\n backup password validate {secret}\n!\n"),
        format!("system backup\n password set {secret}\n"),
        format!("copy flash:/backup/a.bin flash:/backup {secret}\n"),
        format!("interface Wireguard0\n wireguard asc {ASC_BEFORE_KEY} {secret} 1 2\n!\n"),
        format!("interface Wireguard0 wireguard asc {ASC_BEFORE_KEY} {secret}\n"),
        format!("interface Wireguard0\n wireguard asc {ASC_SKIPPED} {secret} 1 2\n!\n"),
    ]
}

/// `redact_text` hides the credential of every spelling.
#[test]
fn redact_text_hides_the_backup_password_and_the_asc_key() {
    let secret = planted(1);
    for text in spellings(&secret) {
        let shown = redact_text(&text);
        assert!(!shown.contains(&secret), "redact_text leaks in {shown:?}");
    }
}

/// `redacted_copy` hides the credential of every spelling.
#[test]
fn redacted_copy_hides_the_backup_password_and_the_asc_key() -> Result<(), Box<dyn Error>> {
    let secret = planted(2);
    for text in spellings(&secret) {
        let shown = redacted_copy(&text)?;
        assert!(!shown.contains(&secret), "redacted_copy leaks in {shown:?}");
    }
    Ok(())
}

/// `mask_record` hides the credential of every spelling in a quoted text, as `tracing` shows a
/// command line or a configuration.
#[test]
fn mask_record_hides_the_backup_password_and_the_asc_key() {
    let secret = planted(3);
    // A quoted empty string ends the quoted text the log scan reads, so the skipped form is
    // not a record this layer can read.
    for text in spellings(&secret)
        .into_iter()
        .filter(|text| !text.contains("\"\""))
    {
        let record = format!("DEBUG kcc: line={text:?} sent");
        let shown = mask_record(&record);
        assert!(!shown.contains(&secret), "mask_record leaks in {shown:?}");
    }
}

/// The `no` form and the benign words stay readable: only the credential goes.
#[test]
fn the_rest_of_a_backup_line_stays_readable() {
    let secret = planted(4);
    let shown = redact_text(&format!(
        "no system backup password set\nsystem backup password set {secret}\nsystem backup status\n"
    ));
    assert_eq!(
        shown,
        "no system backup password set\nsystem backup password set <redacted>\nsystem backup status\n"
    );
    let key = redact_text(&format!(
        "interface Wireguard0 wireguard asc {ASC_BEFORE_KEY} {secret}\n"
    ));
    assert!(
        key.contains("wireguard asc 5 20 80") && key.ends_with("<redacted>\n"),
        "{key}"
    );
}
