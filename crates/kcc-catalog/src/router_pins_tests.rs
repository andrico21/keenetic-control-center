//! Pins of the router-only commands whose class comes from an exact path or tree rule.
//!
//! The word lists of `router_tests` cannot see these: `power-cycle`, `nat` and `dhcp relay` are
//! not class words, so dropping one exact-path entry would silently weaken a command that can
//! cut the management link, and a `show` that dials must never be reachable by a plain read.
#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    reason = "test assertions report a broken classification contract"
)]

use core::{error::Error, str::FromStr as _};

use kcc_rci::version::FirmwareVersion;
use serde_json::{Value, json};

use crate::{Catalog, HttpMethod, RawAuthorization, Risk, ValidationIssue};

/// Exact paths whose class no word of the path implies, with the class the router part owes them.
const PINS: [(&str, Risk); 13] = [
    ("interface power-cycle", Risk::Management),
    ("interface ip nat to-source", Risk::Management),
    ("interface ip dhcp relay enable", Risk::Management),
    (
        "interface ip dhcp relay upstream interface",
        Risk::Management,
    ),
    ("interface ip dhcp relay upstream server", Risk::Management),
    ("system update acknowledge", Risk::Destructive),
    ("show nvox try-dial", Risk::Write),
    ("show nvox try-dial-ext", Risk::Write),
    ("mws update start", Risk::Destructive),
    ("mws member update start", Risk::Destructive),
    ("mws update stop", Risk::Write),
    ("mws update check", Risk::Write),
    ("mws member update check", Risk::Write),
];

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

/// Every exact-path exception keeps its class.
#[test]
fn exact_path_class_exceptions_keep_their_class() -> Result<(), Box<dyn Error>> {
    for catalog in catalogs()? {
        for (path, risk) in PINS {
            assert_eq!(
                catalog.risk(path),
                Some(risk),
                "{:?} {path}",
                catalog.version()
            );
        }
    }
    Ok(())
}

/// A `show` that dials is an action: a GET is refused and the POST is a write.
#[test]
fn a_show_that_dials_is_an_action_and_never_a_get() -> Result<(), Box<dyn Error>> {
    for catalog in catalogs()? {
        for path in ["show nvox try-dial", "show nvox try-dial-ext"] {
            let body = Value::Object(
                catalog
                    .lookup(path)
                    .ok_or(path)?
                    .arguments
                    .keys()
                    .map(|name| (name.clone(), json!("100")))
                    .collect(),
            );
            let refused = catalog.validate(path, HttpMethod::Get, &body);
            assert!(
                refused.as_ref().is_err_and(|issues| issues.contains(
                    &ValidationIssue::MethodNotAllowed {
                        method: HttpMethod::Get
                    }
                )),
                "{:?} {path}: a GET is refused: {refused:?}",
                catalog.version()
            );
            let sent = catalog
                .validate(path, HttpMethod::Post, &body)
                .map_err(|issues| format!("{path}: {issues:?}"))?;
            assert_eq!(sent.risk, Risk::Write, "{path}");
        }
        let line = catalog
            .validate_cli(
                "show nvox try-dial handset-1 100",
                RawAuthorization::default(),
            )
            .map_err(|issues| format!("{issues:?}"))?;
        assert_eq!(line.risk, Risk::Write, "the CLI spelling is a write");
    }
    Ok(())
}

/// A catalog path with a word that dials is never a read, so a read-only caller cannot
/// reach it however the catalog came to list it.
#[test]
fn a_path_that_dials_is_never_a_read() -> Result<(), Box<dyn Error>> {
    for catalog in catalogs()? {
        let mut dialing = 0_usize;
        for command in catalog.commands() {
            let acts = command
                .path
                .split([' ', '-'])
                .any(|word| word.eq_ignore_ascii_case("dial"));
            if acts {
                dialing = dialing.saturating_add(1);
                assert!(
                    catalog
                        .risk(&command.path)
                        .is_some_and(|risk| risk >= Risk::Write),
                    "{:?} {}",
                    catalog.version(),
                    command.path
                );
            }
        }
        assert!(dialing >= 2, "{dialing} paths with a dial word");
    }
    Ok(())
}
