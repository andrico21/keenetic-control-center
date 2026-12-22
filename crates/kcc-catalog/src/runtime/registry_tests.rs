//! Every credential argument of an embedded catalog is hidden by the configuration
//! redaction registry.
//!
//! The catalog types an argument `Password` so that its request projection hides it; the
//! registry of `kcc-config` is a second, separate list that hides the same value in
//! configuration text (migration reports, `show running-config` for a read-only role,
//! backup views). A command in one list and not in the other leaks. An argument counts as a
//! credential when it is typed `Password` or its name is one `kcc-config` masks in a router
//! answer, so a credential the catalog left a plain `String` is caught too. The one argument of a
//! command that `secret_path` protects by where it stands (a profile import's URL, a connection's
//! server) counts too, so that a path the catalog protects and the registry does not know cannot
//! appear again.
#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    reason = "test assertions report a credential the registry does not know"
)]

use core::{error::Error, str::FromStr as _};

use kcc_config::{
    config_text::{flatten, parse},
    mask::is_secret_name,
    secrets::redact,
};
use kcc_rci::version::FirmwareVersion;
use serde_json::Value;

use super::{Catalog, parity_value};
use crate::{
    Argument, ArgumentKind, Command,
    cli_grammar::{Synopsis, command_forms},
    secret_value::secret_path,
};

/// Arguments named like a credential that hold a public value, by command path and name.
///
/// A sort key, a dial key, a `WireGuard` public key and the number of a `NextDNS` profile are
/// not secrets.
const PUBLIC_ARGUMENTS: [(&str, &str); 4] = [
    ("dlna sort", "key"),
    ("nvox postdial key", "key"),
    ("interface wireguard peer", "key"),
    ("nextdns assign", "token"),
];

/// Whether `argument` of `command` holds a credential.
fn is_credential(command: &Command, argument: &Argument) -> bool {
    let path = command.path.as_str();
    argument.kind == ArgumentKind::Password
        || (command.arguments.len() == 1 && !path.starts_with("show ") && secret_path(path))
        || (is_secret_name(&argument.name)
            && !PUBLIC_ARGUMENTS
                .iter()
                .any(|(public, name)| path == *public && argument.name == *name))
}

/// The configuration lines of `path`, one per grammar form that spells a credential, with
/// `secret` in the credential's place and a plain sample everywhere else.
fn credential_lines(catalog: &Catalog, path: &str, secret: &str) -> Vec<String> {
    let Some(forms) = command_forms(&catalog.data.synopses, path, false) else {
        return Vec::new();
    };
    forms
        .iter()
        .filter_map(|form| {
            let mut words = Vec::with_capacity(form.len());
            let mut spelled = false;
            for (owner, node) in form {
                match node {
                    Synopsis::Keyword(word) => words.push(word.clone()),
                    Synopsis::Argument(name) => {
                        let command = catalog.lookup(owner)?;
                        let argument = command.arguments.get(name)?;
                        if is_credential(command, argument) {
                            spelled = true;
                            words.push(secret.to_owned());
                        } else {
                            words.push(match parity_value(argument)? {
                                Value::String(text) => text,
                                Value::Number(number) => number.to_string(),
                                Value::Null
                                | Value::Bool(_)
                                | Value::Array(_)
                                | Value::Object(_) => return None,
                            });
                        }
                    }
                    Synopsis::Sequence(_)
                    | Synopsis::Optional(_)
                    | Synopsis::Group(_)
                    | Synopsis::Alternative(_) => return None,
                }
            }
            spelled.then(|| words.join(" "))
        })
        .collect()
}

/// A configuration line of every command with a credential argument, passed through the
/// registry, no longer shows the value.
#[test]
fn every_credential_argument_of_the_catalog_is_in_the_redaction_registry()
-> Result<(), Box<dyn Error>> {
    let mut covered = 0_usize;
    let mut shown = Vec::new();
    let mut unspelled = Vec::new();
    for line in ["4.3.0", "5.0.0", "5.1.0", "5.2.0"] {
        let catalog = Catalog::for_firmware_and_model(FirmwareVersion::from_str(line)?, None)?;
        for command in catalog.commands().filter(|command| {
            command
                .arguments
                .values()
                .any(|argument| is_credential(command, argument))
        }) {
            let secret = format!("planted-{line}-{covered}");
            let lines = credential_lines(&catalog, &command.path, &secret);
            if lines.is_empty() {
                unspelled.push(format!("{line} {}", command.path));
            }
            for text in lines {
                let parsed = parse(&text).map_err(|error| format!("{}: {error}", command.path))?;
                if flatten(&redact(&parsed)).iter().any(|redacted| {
                    redacted
                        .to_string()
                        .split_whitespace()
                        .any(|word| word == secret)
                }) {
                    shown.push(format!("{line}: {}", text.replace(&secret, "<value>")));
                }
            }
            covered = covered.saturating_add(1);
        }
    }
    assert!(covered >= 9, "{covered} credential commands were checked");
    assert!(
        unspelled.is_empty() && shown.is_empty(),
        "no grammar form spells the credential of {unspelled:?}; the redaction registry shows the credential of {shown:?}"
    );
    Ok(())
}
