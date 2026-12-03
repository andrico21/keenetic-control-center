//! A preshared key typed into the peer dialog with an edit that drops an allowed address.
//!
//! The key is written with the peer in the one request, or the combination is refused with a
//! finding on the field; it is never dropped behind a success, and it never leaves the
//! request: no page, link, log line or audit entry carries it.

use axum::http::StatusCode;
use kcc_i18n::keys;
use kcc_testkit::{
    FakeRouter, log_capture,
    model::{Firmware, Model, Profile},
};

use crate::{
    key,
    support::{
        outcome::TestResult,
        page::{en, en_with, form, text},
        web::Fixture,
    },
    vpn_peer_keys::{commands_since, with_peer},
};

/// The `psk` field of the dialog and the values around it: the peer edit that drops the
/// address `192.0.2.0/24` from the list `with_peer` made.
fn dropping<'values>(
    peer_key: &'values str,
    psk: &'values str,
) -> [(&'static str, &'values str); 6] {
    [
        ("tunnel", "Wireguard4"),
        ("peer", peer_key),
        ("endpoint", "198.51.100.7:51820"),
        ("allowed", "198.51.100.0/25"),
        ("keepalive", "25"),
        ("psk", psk),
    ]
}

/// Todo 37: a preshared key typed with an edit that drops an address is written with it, on
/// both firmware profiles.
///
/// The one request removes the address, sets the key and says done; the running configuration
/// holds the key line and no longer the address, and the typed key is in no page, link, log
/// line or audit entry.
#[tokio::test]
async fn a_preshared_key_typed_with_a_dropped_address_is_applied() -> TestResult {
    for firmware in [Firmware::V4_3, Firmware::V5_1] {
        let (captured, _guard) = log_capture::start();
        let router = FakeRouter::builder(Profile::new(Model::Kn1811, firmware)?)
            .reached_directly()
            .build()?;
        let fixture = Fixture::with_router(router).await?;
        let operator = fixture.login("operator").await?;
        let peer_key = with_peer(&fixture, &operator, "192.0.2.0/24, 198.51.100.0/25").await?;
        let psk = key(7);
        let before = fixture.handle().request_log().len();

        let applied = fixture
            .post(
                "/ui/r/home/vpn/form/peer",
                &operator,
                &form(&dropping(&peer_key, &psk)),
            )
            .await?;
        assert_eq!(applied.status(), StatusCode::OK, "{firmware:?}");
        let body = text(applied).await?;

        assert!(
            body.contains(&en(keys::WEB_KIT_DONE_UNSAVED)),
            "{firmware:?}: reported applied: {body}"
        );
        let config = fixture.handle().running_config_text();
        assert!(
            config.contains(&format!("wireguard peer {peer_key} preshared-key ns3 ")),
            "{firmware:?}: the key is on the router: {config}"
        );
        assert!(
            !config.contains("allow-ips 192.0.2.0 255.255.255.0"),
            "{firmware:?}: the address is gone: {config}"
        );
        let lines = commands_since(&fixture, before);
        assert!(
            lines
                .iter()
                .any(|line| line.starts_with("no ") && line.contains("allow-ips 192.0.2.0")),
            "{firmware:?}: one request carries the removal: {lines:?}"
        );
        let audit = format!("{:?}", fixture.audit()?);
        for (place, haystack) in [
            ("page", body.as_str()),
            ("audit", audit.as_str()),
            ("log", &captured.text()),
        ] {
            assert!(
                !haystack.contains(&psk),
                "{firmware:?}: the {place} carries the key"
            );
        }
    }
    Ok(())
}

/// Todo 37: where a confirmation would interpose, a key typed with the peer is refused with a
/// finding on its field, and nothing is sent.
///
/// A router kcc cannot tell its own connection on counts any interface change as one that may
/// cut it off, and asks for the recovery-timer confirmation, which sends the other values
/// again but never the key. Without a key the same edit asks; with one it is refused under
/// `psk`, and no page, link or log line carries the key.
#[tokio::test]
async fn a_preshared_key_is_refused_where_a_confirmation_would_drop_it() -> TestResult {
    let (captured, _guard) = log_capture::start();
    let router = FakeRouter::builder(Profile::new(Model::Kn1811, Firmware::V5_1)?).build()?;
    let fixture = Fixture::with_router(router).await?;
    let operator = fixture.login("operator").await?;
    let peer_key = key(1);
    for line in [
        "interface Wireguard4".to_owned(),
        format!("interface Wireguard4 wireguard peer {peer_key}"),
        format!("interface Wireguard4 wireguard peer {peer_key} allow-ips 192.0.2.0 255.255.255.0"),
        format!(
            "interface Wireguard4 wireguard peer {peer_key} allow-ips 198.51.100.0 255.255.255.128"
        ),
    ] {
        assert!(fixture.handle().configure(&line), "{line}");
    }
    let asking = format!(
        "data-message-key=\"{}\"",
        keys::WEB_KIT_CONFIRM_MANAGEMENT_TEXT.id()
    );
    let before = fixture.handle().request_log().len();
    let plain = text(
        fixture
            .post(
                "/ui/r/home/vpn/form/peer",
                &operator,
                &form(&dropping(&peer_key, "")),
            )
            .await?,
    )
    .await?;
    assert!(plain.contains(&asking), "an edit here asks: {plain}");

    let psk = key(7);
    let refused = fixture
        .post(
            "/ui/r/home/vpn/form/peer",
            &operator,
            &form(&dropping(&peer_key, &psk)),
        )
        .await?;
    let body = text(refused).await?;

    assert!(
        body.contains(&en_with(
            keys::WEB_EXPLORER_ISSUE_VALUE,
            &[("field", "psk")]
        )),
        "refused under its field: {body}"
    );
    assert!(!body.contains(&asking), "no confirmation is asked: {body}");
    let writes: Vec<String> = commands_since(&fixture, before)
        .into_iter()
        .filter(|line| line.contains("wireguard peer"))
        .collect();
    assert!(writes.is_empty(), "nothing was written: {writes:?}");
    let audit = format!("{:?}", fixture.audit()?);
    for (place, haystack) in [
        ("page", body.as_str()),
        ("audit", audit.as_str()),
        ("log", &captured.text()),
    ] {
        assert!(!haystack.contains(&psk), "the {place} carries the key");
    }
    Ok(())
}
