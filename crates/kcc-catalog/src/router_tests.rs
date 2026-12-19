//! Todo 43: the router-only commands of the 5.1 catalog.
//!
//! Their risk class is never below what their words say, every credential argument is a
//! declared secret, and a raw line of one is validated instead of falling back to the raw
//! escape.
#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    reason = "test assertions report a broken classification contract"
)]

use core::{error::Error, str::FromStr as _};

use kcc_config::mask::is_secret_name;
use kcc_rci::version::FirmwareVersion;
use serde_json::json;

use crate::{
    ArgumentKind, Catalog, CommandKind, CommandSource, HttpMethod, RawAuthorization, Risk,
};

/// Words that mean the command reboots, resets, erases, formats, ejects, installs or
/// commits something, loads drivers or touches the firmware.
const DESTRUCTIVE_WORDS: [&str; 11] = [
    "reboot",
    "reset",
    "factory",
    "erase",
    "format",
    "eject",
    "upgrade",
    "drivers",
    "install",
    "commit",
    "initialize",
];

/// Words that mean the command changes who may log in or reach the router, or the link
/// kcc reaches it over.
const MANAGEMENT_WORDS: [&str; 12] = [
    "password",
    "pin",
    "key",
    "secret",
    "token",
    "access-group",
    "access-list",
    "security-level",
    "pppoe",
    "http",
    "ssh",
    "telnet",
];

/// Argument-name parts that stand for a credential and that `kcc-config` does not redact by
/// name. With its `is_secret_name` they are this test's own vocabulary: the test never asks
/// the generator's check.
const CREDENTIAL_PARTS: [&str; 9] = [
    "pwd",
    "pass",
    "apikey",
    "cert",
    "hash",
    "otp",
    "puk",
    "auth",
    "signature",
];

/// Whether an argument name stands for a credential.
fn names_a_credential(name: &str) -> bool {
    is_secret_name(name)
        || name
            .split(['-', '_'])
            .any(|part| CREDENTIAL_PARTS.contains(&part.to_ascii_lowercase().as_str()))
}

fn catalog() -> Result<Catalog, Box<dyn Error>> {
    Ok(Catalog::for_firmware_and_model(
        FirmwareVersion::from_str("5.1.0")?,
        None,
    )?)
}

/// The catalogs of the lines a router's own tree is merged into.
fn catalogs() -> Result<Vec<Catalog>, Box<dyn Error>> {
    ["5.1.0", "5.2.0"]
        .into_iter()
        .map(|line| {
            Ok(Catalog::for_firmware_and_model(
                FirmwareVersion::from_str(line)?,
                None,
            )?)
        })
        .collect()
}

/// The router-only commands of the 5.1 catalog: path, kind, risk and argument names with kinds.
fn router_only(catalog: &Catalog) -> Vec<&crate::Command> {
    catalog
        .commands()
        .filter(|command| command.source == CommandSource::Router)
        .collect()
}

/// Todo 43: every router-only command has a class its words allow.
///
/// A read is `Read`, anything else is at least `Write`, a word that reboots, erases or commits
/// makes it `Destructive`, and a word that changes access or the management link makes it at
/// least `Management`.
#[test]
fn every_router_only_command_has_a_class_its_words_allow() -> Result<(), Box<dyn Error>> {
    for catalog in catalogs()? {
        let commands = router_only(&catalog);
        assert!(
            commands.len() > 100,
            "the router added {} commands",
            commands.len()
        );
        for command in commands {
            let path = command.path.as_str();
            let risk = catalog
                .risk(path)
                .ok_or("a visible command has a risk class")?;
            if command.kind == CommandKind::Show {
                assert_eq!(risk, Risk::Read, "{path}");
                continue;
            }
            assert!(risk >= Risk::Write, "{path}: {risk:?}");
            let words = path.split_whitespace().collect::<Vec<_>>();
            if words.iter().any(|word| DESTRUCTIVE_WORDS.contains(word)) {
                assert_eq!(risk, Risk::Destructive, "{path}");
            }
            if words.iter().any(|word| MANAGEMENT_WORDS.contains(word)) {
                assert!(risk >= Risk::Management, "{path}: {risk:?}");
            }
        }
    }
    Ok(())
}

/// Todo 43: the families nobody has classified are destructive down to their last command.
#[test]
fn unclassified_router_only_families_are_destructive() -> Result<(), Box<dyn Error>> {
    for catalog in catalogs()? {
        let mut seen = 0_usize;
        for command in router_only(&catalog) {
            let first = command.path.split_whitespace().next().unwrap_or_default();
            let ndmp = command.path.starts_with("cloud ndmp");
            if command.kind != CommandKind::Show
                && (ndmp || matches!(first, "authentication" | "discovery" | "monitor"))
            {
                seen = seen.saturating_add(1);
                assert_eq!(
                    catalog.risk(&command.path),
                    Some(Risk::Destructive),
                    "{}",
                    command.path
                );
            }
        }
        assert!(seen > 10, "{seen} commands of the unclassified families");
    }
    Ok(())
}

/// Todo 43: every argument of a router-only command whose name stands for a credential is a declared
/// secret (`Password`), and its value never shows in the request's printable projection.
#[test]
fn every_credential_argument_of_a_router_only_command_is_declared() -> Result<(), Box<dyn Error>> {
    for catalog in catalogs()? {
        let mut declared = 0_usize;
        for command in router_only(&catalog) {
            for (name, argument) in &command.arguments {
                let secret = names_a_credential(name);
                assert_eq!(
                    secret,
                    argument.kind == ArgumentKind::Password,
                    "{} {name}",
                    command.path
                );
                if secret {
                    declared = declared.saturating_add(1);
                    let body = json!({ name.as_str(): "planted-fixture-secret" });
                    let request = catalog
                        .validate(&command.path, HttpMethod::Post, &body)
                        .map_err(|issues| format!("{} {name}: {issues:?}", command.path))?;
                    assert!(request.has_secrets(), "{} {name}", command.path);
                    assert!(
                        !format!("{request:?} {}", request.value())
                            .contains("planted-fixture-secret"),
                        "{} {name}",
                        command.path
                    );
                }
            }
        }
        assert!(
            declared > 0,
            "no router-only command has a credential argument"
        );
    }
    Ok(())
}

/// Todo 43: a manual command the router lacks stays in the catalog, and only the view of that model
/// says so.
#[test]
fn a_view_of_the_crawled_model_says_which_commands_the_router_lacks() -> Result<(), Box<dyn Error>>
{
    let firmware = FirmwareVersion::from_str("5.1.0")?;
    let union = Catalog::for_firmware_and_model(firmware, None)?;
    let model = Catalog::for_firmware_and_model(firmware, Some("KN-1811"))?;
    let other = Catalog::for_firmware_and_model(firmware, Some("KN-1010"))?;
    let lacking = union
        .commands()
        .filter(|command| command.absent_on.contains("KN-1811"))
        .map(|command| command.path.as_str())
        .collect::<Vec<_>>();
    assert!(!lacking.is_empty(), "the router lacks manual commands");
    for path in &lacking {
        assert!(union.lookup(path).is_some(), "{path} stays in the catalog");
        assert!(model.lacks(path), "{path}");
        assert!(!union.lacks(path), "{path}: an all-model view cannot say");
        assert!(!other.lacks(path), "{path}: another model was not probed");
    }
    assert!(
        lacking.iter().any(|path| model.lookup(path).is_some()),
        "a command the manual documents for this model is one the router lacks"
    );
    Ok(())
}

/// Todo 43: a raw CLI line of a router-only command is validated with its risk class
/// instead of being an unvalidated destructive call.
#[test]
fn a_raw_line_of_a_router_only_command_is_validated() -> Result<(), Box<dyn Error>> {
    let catalog = catalog()?;
    for (line, risk) in [
        ("show nvox blacklist 1", Risk::Read),
        ("system update acknowledge", Risk::Destructive),
        (
            "monitor capture interface Bridge0 buffer-size 4096",
            Risk::Destructive,
        ),
    ] {
        let request = catalog
            .validate_cli(line, RawAuthorization::default())
            .map_err(|issues| format!("{line}: {issues:?}"))?;
        assert!(!request.unvalidated, "{line}: validated, not raw");
        assert_eq!(request.risk, risk, "{line}");
    }
    Ok(())
}

/// Todo 43: the router's own commands are found by search, and the RCI-layer nodes are documented
/// but are not catalog commands.
#[test]
fn search_finds_router_only_commands_and_the_rci_layer_is_not_in_the_catalog()
-> Result<(), Box<dyn Error>> {
    let catalog = catalog()?;
    assert!(
        catalog
            .search("monitor capture", 20)
            .iter()
            .any(|found| found.command.source == CommandSource::Router),
        "a router-only command ranks for its words"
    );
    for path in [
        "show rc", "show sc", "whoami", "help", "continue", "break", "exec", "probe",
    ] {
        assert!(Catalog::is_rci_layer(path), "{path}");
        assert!(
            catalog.lookup(path).is_none(),
            "{path} is not a catalog command"
        );
    }
    assert!(!Catalog::is_rci_layer("show version"));
    assert!(
        catalog
            .search("show rc", 50)
            .iter()
            .all(|found| !found.command.path.starts_with("show rc"))
    );
    assert!(
        catalog
            .validate("show rc interface", HttpMethod::Get, &json!({}))
            .is_ok(),
        "a configuration read validates without being a listed command"
    );
    Ok(())
}
