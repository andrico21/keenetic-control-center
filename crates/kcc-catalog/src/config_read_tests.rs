//! Todo 43a follow-up: `show rc` and `show sc` read a configuration subtree as a read.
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

/// The catalog of one firmware line and the all-model view.
fn catalog(major: u16, minor: u16) -> Result<Catalog, Box<dyn Error>> {
    Ok(Catalog::for_firmware_and_model(
        FirmwareVersion::new(major, minor, Stage::Release, 0, 0),
        None,
    )?)
}

/// The three firmware lines the catalog carries.
fn lines() -> Result<Vec<Catalog>, Box<dyn Error>> {
    Ok(vec![catalog(4, 3)?, catalog(5, 0)?, catalog(5, 1)?])
}

/// The class of a GET of `path`, or its refusal.
fn class(catalog: &Catalog, path: &str, value: &Value) -> Option<Risk> {
    catalog
        .validate(path, HttpMethod::Get, value)
        .ok()
        .map(|request| request.risk)
}

/// A configuration subtree validates as a read on every line, for both verbs.
#[test]
fn a_configuration_path_reads_as_a_read() -> Result<(), Box<dyn Error>> {
    for catalog in lines()? {
        for path in [
            "show rc interface",
            "show rc ip http",
            "show sc system",
            "show sc ip hotspot",
        ] {
            assert_eq!(
                class(&catalog, path, &json!({})),
                Some(Risk::Read),
                "{path}"
            );
            let request = catalog
                .validate(path, HttpMethod::Post, &json!({}))
                .map_err(|issues| format!("{path}: {issues:?}"))?;
            assert_eq!(request.risk, Risk::Read, "{path}");
            assert!(request.persisted_paths.is_empty(), "{path}");
            assert!(request.ordinary_paths.is_empty(), "{path}");
            assert!(!request.persists_immediately, "{path}");
        }
    }
    Ok(())
}

/// Action paths, shows, `no`, unknown words and an empty tail are refused.
#[test]
fn an_action_a_show_or_an_unknown_word_is_refused() -> Result<(), Box<dyn Error>> {
    for catalog in lines()? {
        for path in [
            "show rc tools ping",
            "show rc erase",
            "show rc system reboot",
            "show rc show version",
            "show rc show nvox try-dial",
            "show rc components list",
            "show rc monitor capture interface",
            "show rc cloud ndmp reset",
            "show rc no ip http",
            "show rc ip nonesuch",
            "show rc",
            "show sc",
            "show sc tools",
        ] {
            assert_eq!(class(&catalog, path, &json!({})), None, "{path}");
        }
    }
    Ok(())
}

/// A body of a configuration read carries only subtree nodes and an instance selector.
#[test]
fn the_body_of_a_configuration_read_cannot_set_or_negate() -> Result<(), Box<dyn Error>> {
    let catalog = catalog(5, 1)?;
    assert_eq!(
        class(
            &catalog,
            "show rc interface",
            &json!({"name": "Wireguard0"})
        ),
        Some(Risk::Read)
    );
    for (path, body) in [
        ("show rc interface", json!({"name": "bad name!"})),
        ("show rc interface", json!({"no": true})),
        (
            "show rc interface",
            json!({"name": "Wireguard0", "description": "x"}),
        ),
        ("show rc ip http port", json!({"port": 8080_u16})),
        ("show rc ip hotspot host", json!({"policy": "host-1"})),
        ("show rc ip http", json!({"nonesuch": {}})),
        ("show rc ip", json!({"http": {"port": 8080_u16}})),
    ] {
        assert_eq!(class(&catalog, path, &body), None, "{path} {body}");
    }
    let issues = catalog
        .validate("show rc interface", HttpMethod::Delete, &json!({}))
        .err()
        .unwrap_or_default();
    assert_eq!(
        issues,
        vec![ValidationIssue::MethodNotAllowed {
            method: HttpMethod::Delete
        }]
    );
    Ok(())
}

/// The root form validates the same members and keeps the class of every other member.
#[test]
fn a_root_body_keeps_the_class_of_its_strongest_member() -> Result<(), Box<dyn Error>> {
    let catalog = catalog(5, 1)?;
    let read = |body: Value| -> Result<Risk, Vec<ValidationIssue>> {
        catalog
            .validate("", HttpMethod::Post, &body)
            .map(|request| request.risk)
    };
    assert_eq!(
        read(json!({"show": {"rc": {"ip": {"http": {}}}}})),
        Ok(Risk::Read)
    );
    assert_eq!(
        read(json!({"show": {"sc": {"system": {}}, "version": {}}})),
        Ok(Risk::Read)
    );
    assert_eq!(
        read(json!({"show": {"rc": {"ip": {"http": {}}}}, "system": {"reboot": {}}})),
        Ok(Risk::Destructive)
    );
    let write = read(
        json!({"show": {"rc": {"interface": {}}}, "ip": {"http": {"port": {"port": 8080_u16}}}}),
    )
    .map_err(|issues| format!("{issues:?}"))?;
    assert_eq!(write, Risk::Management);
    for body in [
        json!({"show": {"rc": {}}}),
        json!({"show": {"rc": {"tools": {"ping": {}}}}}),
        json!({"show": {"rc": {"no": true}}}),
        json!({"show": {"rc": {"ip": {"http": {"port": {"port": 8080_u16}}}}}}),
        json!({"show": {"rc": "interface"}}),
    ] {
        assert!(read(body.clone()).is_err(), "{body}");
    }
    Ok(())
}

/// Whether a command keeps configuration, as the test reads the catalog: a manual setting or a
/// router-listed command that is not a show, whose class is not destructive.
fn keeps(catalog: &Catalog, path: &str) -> bool {
    catalog.lookup(path).is_some_and(|command| {
        let typed = match command.source {
            CommandSource::Manual => command.kind == CommandKind::Setting,
            CommandSource::Router => command.kind == CommandKind::Action,
        };
        typed && !path.starts_with("show ") && catalog.risk(path) != Some(Risk::Destructive)
    })
}

/// Every configuration path of every line reads as a read and every action path is refused.
#[test]
fn every_configuration_path_reads_and_every_action_path_is_refused() -> Result<(), Box<dyn Error>> {
    for catalog in lines()? {
        let mut configuration = 0_usize;
        let mut refused = 0_usize;
        let kept = catalog
            .commands()
            .filter(|command| keeps(&catalog, &command.path))
            .flat_map(|command| {
                let words = command.path.split(' ').collect::<Vec<_>>();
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
        for command in catalog.commands() {
            let holds = kept.contains(&command.path);
            for verb in ["rc", "sc"] {
                let path = format!("show {verb} {}", command.path);
                let class = class(&catalog, &path, &json!({}));
                assert_eq!(class, holds.then_some(Risk::Read), "{path}");
                if holds {
                    configuration += 1;
                } else {
                    refused += 1;
                }
            }
        }
        assert!(configuration > 0 && refused > 0);
    }
    Ok(())
}

/// The nodes kcc's own typed reads ask for are readable through the raw path too.
#[test]
fn the_nodes_of_the_typed_reads_are_readable() -> Result<(), Box<dyn Error>> {
    let catalog = catalog(5, 1)?;
    for node in [
        "access-list",
        "dns-proxy",
        "interface",
        "ip dhcp host",
        "ip dhcp pool",
        "ip hotspot",
        "ip nat",
        "ip policy",
        "ip route",
        "ip static",
        "ipv6 access-list",
        "ntp",
        "opkg",
        "service",
        "sstp-server",
        "user",
    ] {
        let path = format!("show rc {node}");
        assert_eq!(
            class(&catalog, &path, &json!({})),
            Some(Risk::Read),
            "{path}"
        );
    }
    Ok(())
}
