//! The 5.2 rules the release notes and the manual's rewrites need: the `no` form of the backup
//! password, what a configuration read reaches, the ASC header protection key and the values
//! the planners send.
#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    reason = "test code fails by panicking and is not rendered API documentation"
)]

use core::error::Error;

use serde_json::json;

use super::firmware_5_2_tests::catalog_of;
use crate::{ArgumentKind, HttpMethod, RawAuthorization};

/// Only the backup password of the release notes has a `no` form: clearing it validates as a
/// request and as a command line, and the actions and the status refuse `no`.
#[test]
fn the_backup_password_can_be_cleared_and_nothing_else_of_the_backup_can()
-> Result<(), Box<dyn Error>> {
    let catalog = catalog_of("5.02.C.2.0-1")?;
    let clear = json!({"no": true});

    drop(
        catalog
            .validate("system backup password set", HttpMethod::Post, &clear)
            .map_err(|issues| format!("no set: {issues:?}"))?,
    );
    drop(
        catalog
            .validate_cli("no system backup password set", RawAuthorization::default())
            .map_err(|issues| format!("no set line: {issues:?}"))?,
    );
    for path in [
        "system backup password generate",
        "system backup password validate",
        "system backup commit",
        "system backup reset",
    ] {
        assert!(
            catalog.validate(path, HttpMethod::Post, &clear).is_err(),
            "{path} has no `no` form"
        );
        assert!(
            catalog
                .validate_cli(&format!("no {path}"), RawAuthorization::default())
                .is_err(),
            "{path} line has no `no` form"
        );
    }
    Ok(())
}

/// A `show rc` read names configuration only: the release-notes settings are configuration, the
/// release-notes actions and shows are not.
#[test]
fn a_configuration_read_reaches_the_release_notes_settings_only() -> Result<(), Box<dyn Error>> {
    let catalog = catalog_of("5.02.C.2.0-1")?;
    let read = |path: &str| catalog.validate(path, HttpMethod::Get, &json!({}));

    for path in ["show rc track", "show rc system backup password set"] {
        assert!(read(path).is_ok(), "{path} is a configuration read");
    }
    for path in [
        "show rc system backup password validate",
        "show rc system backup password generate",
        "show rc show track object",
        "show rc show system backup status",
    ] {
        assert!(read(path).is_err(), "{path} is no configuration read");
    }
    Ok(())
}

/// The key that protects the `WireGuard` ASC packet headers is a secret: typed and redacted
/// like the interface's private key.
#[test]
fn the_asc_header_protection_key_is_a_secret() -> Result<(), Box<dyn Error>> {
    let catalog = catalog_of("5.02.C.2.0-1")?;
    let path = "interface wireguard asc";
    let key = catalog
        .lookup(path)
        .and_then(|command| command.arguments.get("header-protection-key"))
        .ok_or(path)?;
    assert_eq!(key.kind, ArgumentKind::Password);
    let secret = "c".repeat(12);
    let request = catalog
        .validate(
            path,
            HttpMethod::Post,
            &json!({"header-protection-key": secret}),
        )
        .map_err(|issues| format!("{path}: {issues:?}"))?;
    assert_eq!(
        request.value(),
        &json!({"header-protection-key": "<redacted>"})
    );
    Ok(())
}

/// The values the planners send for the 5.2 commands whose manual cell reads differently:
/// an object group by name, an IPv6 rule by protocol word, a `WireGuard` ASC by text.
#[test]
fn the_values_the_planners_send_validate_on_5_2_as_on_5_1() -> Result<(), Box<dyn Error>> {
    let sent = [
        (
            "dns-proxy route object-group",
            json!({"group": "list-1", "interface": "ISP"}),
        ),
        (
            "ipv6 access-list permit",
            json!({"protocol": "tcp", "source": "2001:db8::/32", "destination": "2001:db8:1::/64"}),
        ),
        (
            "ipv6 access-list deny",
            json!({"protocol": "icmp", "icmp-type": "echo-request", "icmp-code": "0"}),
        ),
        (
            "interface wireguard asc",
            json!({"jc": "4", "jmin": "40", "jmax": "70", "s1": "0", "s2": "0"}),
        ),
    ];
    for release in ["5.01.C.10.0-1", "5.02.C.2.0-1"] {
        let catalog = catalog_of(release)?;
        for (path, body) in &sent {
            drop(
                catalog
                    .validate(path, HttpMethod::Post, body)
                    .map_err(|issues| format!("{release} {path}: {issues:?}"))?,
            );
        }
    }
    Ok(())
}
