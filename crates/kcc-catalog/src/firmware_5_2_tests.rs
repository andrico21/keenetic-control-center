//! The 5.2 command catalog.
//!
//! What 5.2 adds is accepted on a 5.2 router and refused before sending on the older lines,
//! and the 5.2 additions the manuals do not document yet carry their release-notes provenance
//! and their risk.
#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    reason = "test code fails by panicking and is not rendered API documentation"
)]

use core::error::Error;

use kcc_rci::version::FirmwareVersion;
use serde_json::{Value, json};

use crate::{
    ArgumentKind, Catalog, CatalogVersion, CommandSource, HttpMethod, Risk, ValidationIssue,
};

/// The KN-1811 catalog selected for the firmware `release` string.
pub(crate) fn catalog_of(release: &str) -> Result<Catalog, Box<dyn Error>> {
    Ok(Catalog::for_firmware_and_model(
        FirmwareVersion::from_release(release)?,
        Some("KN-1811"),
    )?)
}

/// Commands the 5.2 manuals document and no earlier manual does.
fn documented_in_5_2() -> Vec<(&'static str, HttpMethod, Value)> {
    vec![
        (
            "ip hotspot filter profile",
            HttpMethod::Post,
            json!({"name": "guests"}),
        ),
        (
            "ip hotspot filter assign host",
            HttpMethod::Post,
            json!({"host": "02:00:00:00:00:01", "profile": "guests"}),
        ),
        ("show ip hotspot filter profile", HttpMethod::Get, json!({})),
    ]
}

/// Commands the 5.2 release notes name and the manuals do not document yet.
fn from_release_notes() -> Vec<(&'static str, HttpMethod, Value)> {
    vec![
        (
            "system backup password generate",
            HttpMethod::Post,
            json!({}),
        ),
        (
            "system backup password validate",
            HttpMethod::Post,
            json!({"password": "a".repeat(8)}),
        ),
        ("system backup commit", HttpMethod::Post, json!({})),
        ("system backup reset", HttpMethod::Post, json!({})),
        ("show system backup status", HttpMethod::Get, json!({})),
        (
            "track ip-routing",
            HttpMethod::Post,
            json!({"id": "1", "interface": "ISP"}),
        ),
        (
            "track list-boolean",
            HttpMethod::Post,
            json!({"id": "2", "composition": "1"}),
        ),
        ("show track object", HttpMethod::Get, json!({})),
        (
            "interface vrrp group track",
            HttpMethod::Post,
            json!({"group": 1, "track": "1", "decrement": 10}),
        ),
        ("show ip ftp lockout-policy", HttpMethod::Get, json!({})),
        ("show ip http lockout-policy", HttpMethod::Get, json!({})),
        ("show ip telnet lockout-policy", HttpMethod::Get, json!({})),
        ("show ip ssh lockout-policy", HttpMethod::Get, json!({})),
        ("show vpn-server lockout-policy", HttpMethod::Get, json!({})),
        (
            "mws member wlan disable-band",
            HttpMethod::Post,
            json!({"member": "member-1", "id": "1", "band": "all"}),
        ),
        (
            "interface pppoe host-uniq",
            HttpMethod::Post,
            json!({"host-uniq": "0a1b2c"}),
        ),
        (
            "interface openvpn import",
            HttpMethod::Post,
            json!({"url": "https://example.com/a.ovpn"}),
        ),
        (
            "interface wireguard import",
            HttpMethod::Post,
            json!({"url": "https://example.com/a.conf"}),
        ),
        ("show interface dsl stats", HttpMethod::Get, json!({})),
    ]
}

/// A 5.02.C.2.0-1 release string is firmware 5.2.2 and selects the 5.2 catalog.
#[test]
fn a_5_2_2_release_selects_the_5_2_catalog() -> Result<(), Box<dyn Error>> {
    let firmware = FirmwareVersion::from_release("5.02.C.2.0-1")?;
    assert_eq!(firmware.to_string(), "5.2.2");
    assert_eq!(catalog_of("5.02.C.2.0-1")?.version(), CatalogVersion::V5_2);
    assert_eq!(catalog_of("5.01.C.10.0-1")?.version(), CatalogVersion::V5_1);
    Ok(())
}

/// Every command 5.2 adds validates on 5.2.
#[test]
fn the_commands_new_in_5_2_validate_on_5_2() -> Result<(), Box<dyn Error>> {
    let catalog = catalog_of("5.02.C.2.0-1")?;
    for (path, method, body) in documented_in_5_2().into_iter().chain(from_release_notes()) {
        drop(
            catalog
                .validate(path, method, &body)
                .map_err(|issues| format!("{path}: {issues:?}"))?,
        );
    }
    Ok(())
}

/// Every command 5.2 adds is refused before sending on 5.1, 5.0 and 4.3: the path is unknown
/// there.
#[test]
fn the_commands_new_in_5_2_are_refused_on_older_lines() -> Result<(), Box<dyn Error>> {
    for release in ["5.01.C.10.0-1", "5.00.C.12.0-1", "4.03.C.9.0-1"] {
        let catalog = catalog_of(release)?;
        for (path, method, body) in documented_in_5_2().into_iter().chain(from_release_notes()) {
            let issues = catalog
                .validate(path, method, &body)
                .err()
                .ok_or_else(|| format!("{release} accepted {path}"))?;
            assert!(
                issues.contains(&ValidationIssue::UnknownPath {
                    path: path.to_owned()
                }),
                "{release} {path}: {issues:?}"
            );
        }
    }
    Ok(())
}

/// The release-notes commands say where they came from; the manual ones do not claim to be
/// release notes.
#[test]
fn release_notes_commands_carry_their_source() -> Result<(), Box<dyn Error>> {
    let catalog = catalog_of("5.02.C.2.0-1")?;
    for (path, _method, _body) in from_release_notes() {
        let command = catalog.lookup(path).ok_or(path)?;
        assert_eq!(command.source, CommandSource::ReleaseNotes, "{path}");
    }
    for (path, _method, _body) in documented_in_5_2() {
        let command = catalog.lookup(path).ok_or(path)?;
        assert_eq!(command.source, CommandSource::Manual, "{path}");
    }
    Ok(())
}

/// Applying or resetting a staged backup replaces the configuration: destructive; reading the
/// status is a read.
#[test]
fn backup_apply_and_reset_are_destructive_and_the_status_is_a_read() -> Result<(), Box<dyn Error>> {
    let catalog = catalog_of("5.02.C.2.0-1")?;
    for path in ["system backup commit", "system backup reset"] {
        assert_eq!(catalog.risk(path), Some(Risk::Destructive), "{path}");
    }
    assert_eq!(catalog.risk("show system backup status"), Some(Risk::Read));
    Ok(())
}

/// The backup password is a secret: its argument is typed as one and it is redacted in the
/// validated request.
#[test]
fn the_backup_password_is_redacted() -> Result<(), Box<dyn Error>> {
    let catalog = catalog_of("5.02.C.2.0-1")?;
    let secret = "b".repeat(12);
    for path in [
        "system backup password set",
        "system backup password validate",
    ] {
        let argument = catalog
            .lookup(path)
            .and_then(|command| command.arguments.get("password"))
            .ok_or(path)?;
        assert_eq!(argument.kind, ArgumentKind::Password, "{path}");
        let request = catalog
            .validate(path, HttpMethod::Post, &json!({"password": secret}))
            .map_err(|issues| format!("{path}: {issues:?}"))?;
        assert_eq!(
            request.value(),
            &json!({"password": "<redacted>"}),
            "{path}"
        );
    }
    Ok(())
}

/// The address of a profile import can carry a token, so the catalog holds it as a secret: the
/// validated request shows it redacted and scrubs it from what a router echoes.
#[test]
fn the_url_of_a_profile_import_is_a_secret() -> Result<(), Box<dyn Error>> {
    let catalog = catalog_of("5.02.C.2.0-1")?;
    for path in ["interface openvpn import", "interface wireguard import"] {
        let url = format!("https://example.com/p?token=planted-{}", path.len());
        let request = catalog
            .validate(path, HttpMethod::Post, &json!({"url": url}))
            .map_err(|issues| format!("{path}: {issues:?}"))?;
        assert_eq!(*request.value(), json!({"url": "<redacted>"}), "{path}");
        assert_eq!(
            request
                .protected_value()
                .scrub_text(&format!("could not fetch {url}")),
            "could not fetch <redacted>",
            "{path}"
        );
    }
    Ok(())
}
