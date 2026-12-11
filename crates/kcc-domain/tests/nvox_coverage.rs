//! The table of telephony options against the catalog: every row is a catalog command with the
//! arguments the row names, and every `nvox` command the catalog has is a row, an operation of its
//! own or a documented omission with its reason.

#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    clippy::tests_outside_test_module,
    reason = "integration tests use assertions and a boxed error result"
)]

use alloc::collections::BTreeSet;
use core::error::Error;

use kcc_catalog::{ArgumentKind, Catalog};
use kcc_domain::nvox::{arg::Arg, spec};

extern crate alloc;

/// The commands below `nvox` that are no option row, and why kcc does not offer them.
const NOT_OFFERED: &[(&str, &str)] = &[
    ("nvox", "the entry of the telephony context"),
    (
        "nvox call-history clear",
        "its own operation: a destructive change",
    ),
    (
        "nvox call-history delete-call",
        "one call by its id: the clear deletes the history",
    ),
    (
        "nvox call-history dump",
        "writes the history to a file the router keeps",
    ),
    (
        "nvox call-history filter",
        "a view filter of the router's own page, not a setting",
    ),
    (
        "nvox dect base handset-delete",
        "handsets register at the base, not through kcc",
    ),
    (
        "nvox dect base handset-paging",
        "rings a handset: a device action",
    ),
    (
        "nvox dect base handset-register",
        "opens the base to a handset: device-bound registration",
    ),
    ("nvox dect base serial", "the base's device identity"),
    ("nvox dect handset", "the entry of a handset's context"),
    ("nvox fxs", "the entry of the phone ports' context"),
    ("nvox fxs port", "the entry of a phone port's context"),
    (
        "nvox fxs port-paging",
        "rings a phone port: a device action",
    ),
    ("nvox fxs serial", "the phone hardware's device identity"),
    ("nvox phone", "the entry of the phones' context"),
    (
        "nvox phone cadence",
        "seven numbers per ring cadence of the router's own table",
    ),
    ("nvox phonebook delete", "deletes the whole phone book"),
    ("nvox phonebook import", "reads a file the router stores"),
    ("nvox sip", "its own operations: add and remove a line"),
    (
        "nvox sip forward-if-busy",
        "the catalog's synopsis carries no number to forward to",
    ),
    (
        "nvox sip incoming-mask",
        "the catalog types the handset as `1`, `2` or text",
    ),
    (
        "nvox sip outgoing-mask",
        "the catalog types the handset as `1`, `2` or text",
    ),
    ("nvox sip-common", "the entry of the shared SIP context"),
    ("nvox sip-common qos", "the entry of the QoS settings"),
    (
        "nvox sip-common qos rtp-dscp",
        "the manual's synopsis names no parent form",
    ),
    (
        "nvox sip-common qos rtp-so-prio",
        "the manual's synopsis names no parent form",
    ),
    (
        "nvox sip-common qos sip-dscp",
        "the manual's synopsis names no parent form",
    ),
    (
        "nvox sip-common qos sip-so-prio",
        "the manual's synopsis names no parent form",
    ),
];

/// The 5.1 catalog of a KN-1811, which has every `nvox` command.
fn catalog() -> Result<Catalog, Box<dyn Error>> {
    Ok(Catalog::for_firmware_and_model(
        "5.1.0".parse()?,
        Some("KN-1811"),
    )?)
}

/// Every row names a catalog command whose arguments are the ones the row takes (a credential
/// is typed as a password), and no two rows share a key.
#[test]
fn every_option_is_a_catalog_command_with_its_arguments() -> Result<(), Box<dyn Error>> {
    let catalog = catalog()?;
    let mut keys = BTreeSet::new();
    for option in spec::all() {
        let path = option.path();
        let command = catalog
            .lookup(&path)
            .ok_or_else(|| format!("{path}: no such catalog command"))?;
        let taken: BTreeSet<&str> = option.args.iter().filter_map(Arg::name).collect();
        let named: BTreeSet<&str> = command.arguments.keys().map(String::as_str).collect();
        assert_eq!(taken, named, "{path}");
        for arg in option.args {
            if let Arg::Secret { name } = arg {
                let kind = command
                    .arguments
                    .get(*name)
                    .map(|argument| argument.kind.clone());
                assert_eq!(kind, Some(ArgumentKind::Password), "{path}");
            }
        }
        assert!(keys.insert(option.key()), "{path}: a key twice");
    }
    Ok(())
}

/// Every `nvox` command the catalog has is an option row or a documented omission, and no
/// omission is also a row.
#[test]
fn every_catalog_command_is_a_row_or_a_documented_omission() -> Result<(), Box<dyn Error>> {
    let catalog = catalog()?;
    let rows: BTreeSet<String> = spec::all().map(spec::Spec::path).collect();
    let omitted: BTreeSet<&str> = NOT_OFFERED.iter().map(|(path, _)| *path).collect();
    let commands: BTreeSet<String> = catalog
        .commands()
        .map(|command| command.path.clone())
        .filter(|path| path == "nvox" || path.starts_with("nvox "))
        .collect();

    for path in &commands {
        assert!(
            rows.contains(path) || omitted.contains(path.as_str()),
            "{path}: neither an option row nor a documented omission"
        );
    }
    for path in &omitted {
        assert!(
            commands.contains(*path),
            "{path}: omitted but not a command"
        );
        assert!(!rows.contains(*path), "{path}: both a row and an omission");
    }
    assert!(NOT_OFFERED.iter().all(|(_, reason)| !reason.is_empty()));
    Ok(())
}
