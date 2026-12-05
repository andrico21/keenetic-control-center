//! Todo 43a follow-up: which paths a `show rc` or `show sc` read may name, against fixed lists
//! and against properties that do not restate the rule.
#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    reason = "test assertions report a broken classification contract"
)]

extern crate alloc;

use alloc::collections::BTreeSet;
use core::error::Error;

use kcc_rci::version::{FirmwareVersion, Stage};
use serde_json::{Value, json};

use crate::{Catalog, CommandKind, CommandSource, HttpMethod, Risk, ValidationIssue};

/// The all-model catalog of one firmware line.
fn catalog(major: u16, minor: u16) -> Result<Catalog, Box<dyn Error>> {
    Ok(Catalog::for_firmware_and_model(
        FirmwareVersion::new(major, minor, Stage::Release, 0, 0),
        None,
    )?)
}

/// Whether a GET of `path` with `body` validates, and as which class.
fn class(catalog: &Catalog, path: &str, body: &Value) -> Option<Risk> {
    catalog
        .validate(path, HttpMethod::Get, body)
        .ok()
        .map(|request| request.risk)
}

/// Whether some command of the view lies below `path`.
fn has_descendant(catalog: &Catalog, path: &str) -> bool {
    let below = format!("{path} ");
    catalog
        .commands()
        .any(|command| command.path.starts_with(&below))
}

/// Configuration paths a read must accept on every line: settings, and namespaces that hold
/// settings, among them the ones the manuals type as actions.
const READABLE: &[&str] = &[
    "show rc interface",
    "show rc interface ip address",
    "show rc ip http",
    "show rc ip hotspot",
    "show rc ip static",
    "show rc dns-proxy",
    "show rc service",
    "show rc ntp",
    "show rc user",
    "show rc components",
    "show rc easyconfig check",
    "show sc system",
    "show sc interface",
    "show sc ip route",
];

/// Names only the router lists that sit beside manual settings: a read may name them.
const ROUTER_ONLY_READABLE: &[&str] = &[
    "show rc dns-proxy route",
    "show rc dns-proxy timeout",
    "show rc interface ip nat to-source",
    "show rc ip policy rate-limit",
    "show rc ipv6 access-list",
    "show rc ntce filter profile enable",
    "show rc nvox sip melody",
    "show sc service nvox",
];

/// Names only the router lists that read as actions, or that sit in a namespace the manuals
/// do not describe as settings: a read must refuse them.
const ROUTER_ONLY_REFUSED: &[&str] = &[
    "show rc easyconfig components check",
    "show rc easyconfig components commit",
    "show rc easyconfig components install",
    "show rc easyconfig pppoe start",
    "show rc easyconfig pppoe stop",
    "show rc easyconfig pppoe",
    "show rc components list-sandboxes",
    "show rc mws update check",
    "show rc mws update",
    "show rc ussd",
    "show rc media",
    "show rc authentication",
    "show rc interface power-cycle",
    "show rc nvox dect base handset-delete",
    "show rc nvox dect base handset-paging",
    "show rc nvox dect base handset-register",
    "show rc nvox dect base handset-poll-interval",
    "show rc nvox dect base pin",
    "show rc nvox dect handset",
    "show rc system update acknowledge",
    "show rc cloud ndmp reset",
    "show rc discovery full-scan",
    "show rc monitor capture interface",
    "show sc easyconfig pppoe start",
];

/// Fixed lists of paths that must read and paths that must be refused, on the line that has
/// the router-only names.
#[test]
fn the_fixed_lists_of_readable_and_refused_paths_hold() -> Result<(), Box<dyn Error>> {
    let newest = catalog(5, 1)?;
    for path in READABLE.iter().chain(ROUTER_ONLY_READABLE) {
        assert_eq!(class(&newest, path, &json!({})), Some(Risk::Read), "{path}");
    }
    for path in ROUTER_ONLY_REFUSED {
        assert_eq!(class(&newest, path, &json!({})), None, "{path}");
    }
    for line in [catalog(4, 3)?, catalog(5, 0)?] {
        for path in READABLE {
            assert_eq!(class(&line, path, &json!({})), Some(Risk::Read), "{path}");
        }
    }
    Ok(())
}

/// Properties of every line that hold whatever the rule says about router-only names.
///
/// A read is always a read, never names a show, a destructive leaf or a manual action, and
/// always reads a manual setting that is not destructive.
#[test]
fn every_line_reads_settings_and_refuses_shows_actions_and_destructive_leaves()
-> Result<(), Box<dyn Error>> {
    for (major, minor) in [(4_u16, 3_u16), (5, 0), (5, 1)] {
        let catalog = catalog(major, minor)?;
        let mut settings = 0_usize;
        for command in catalog.commands() {
            let leaf = !has_descendant(&catalog, &command.path);
            let path = format!("show rc {}", command.path);
            let class = class(&catalog, &path, &json!({}));
            assert!(class.is_none_or(|risk| risk == Risk::Read), "{path}");
            if command.path.starts_with("show ") {
                assert_eq!(class, None, "{path}");
            }
            if leaf && catalog.risk(&command.path) == Some(Risk::Destructive) {
                assert_eq!(class, None, "{path}");
            }
            if command.source == CommandSource::Manual && leaf {
                match command.kind {
                    CommandKind::Action => assert_eq!(class, None, "{path}"),
                    CommandKind::Setting
                        if catalog.risk(&command.path) != Some(Risk::Destructive) =>
                    {
                        assert_eq!(class, Some(Risk::Read), "{path}");
                        settings += 1;
                    }
                    CommandKind::Setting | CommandKind::Show => {}
                }
            }
        }
        assert!(settings > 100, "{major}.{minor}: {settings}");
    }
    Ok(())
}

/// A key of a read body is one command word: a key that holds a space, another white space
/// or nothing is no word, though the catalog joins its words with a space.
#[test]
fn a_key_that_is_not_one_command_word_is_refused() -> Result<(), Box<dyn Error>> {
    let catalog = catalog(5, 1)?;
    for key in [
        "ip http",
        "ip\thttp",
        "ip\u{a0}http",
        "ip\nhttp",
        " ip",
        "ip ",
        "",
    ] {
        let root = catalog.validate("", HttpMethod::Post, &json!({"show": {"rc": {key: {}}}}));
        let path = catalog.validate("show rc interface", HttpMethod::Get, &json!({key: {}}));
        for result in [root, path] {
            assert!(
                result.as_ref().err().is_some_and(|issues| matches!(
                    issues.as_slice(),
                    [ValidationIssue::UnknownField {
                        field: _,
                        suggestion: _
                    }]
                )),
                "{key:?}: {result:?}"
            );
        }
    }
    let nested = catalog.validate("show rc ip", HttpMethod::Get, &json!({"http": {}}));
    assert!(nested.is_ok(), "{nested:?}");
    Ok(())
}

/// The commands below a path are exactly those that equal it or start with it and a space,
/// in path order, in the all-model view and in a model view.
#[test]
fn the_commands_below_a_path_are_exactly_those_at_or_under_it() -> Result<(), Box<dyn Error>> {
    let firmware = FirmwareVersion::new(5, 1, Stage::Release, 0, 0);
    for model in [None, Some("KN-1811")] {
        let catalog = Catalog::for_firmware_and_model(firmware, model)?;
        let all = catalog
            .commands()
            .map(|command| command.path.as_str())
            .collect::<Vec<_>>();
        let mut probes = all
            .iter()
            .flat_map(|path| {
                let words = path.split(' ').collect::<Vec<_>>();
                (1..=words.len())
                    .map(|count| {
                        words
                            .iter()
                            .take(count)
                            .copied()
                            .collect::<Vec<_>>()
                            .join(" ")
                    })
                    .collect::<Vec<_>>()
            })
            .collect::<BTreeSet<_>>();
        probes.extend(["ip htt", "interfac", "ip http ", "ip  http", "zzz"].map(str::to_owned));
        assert!(probes.len() > 500, "{}", probes.len());
        for probe in probes {
            let below = catalog
                .commands_below(&probe)
                .map(|command| command.path.as_str())
                .collect::<Vec<_>>();
            let within = format!("{probe} ");
            let expected = all
                .iter()
                .copied()
                .filter(|path| *path == probe || path.starts_with(&within))
                .collect::<Vec<_>>();
            assert_eq!(below, expected, "{probe:?} {model:?}");
        }
        assert_eq!(catalog.commands_below("").count(), all.len());
    }
    Ok(())
}
