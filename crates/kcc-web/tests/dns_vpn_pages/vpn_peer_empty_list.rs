//! An emptied allowed-address list in the peer's edit dialog.
//!
//! Emptying the list would remove every allowed address of the peer without a question, so
//! it is refused under the field and nothing is sent; the peer's Remove action removes the
//! peer. A list that replaces every address, and a peer that has none, are edited as usual.

use axum::http::StatusCode;
use kcc_i18n::keys;
use kcc_testkit::{
    FakeRouter,
    model::{Firmware, Model, Profile},
};

use crate::{
    support::{
        outcome::TestResult,
        page::{en, form, text},
        web::Fixture,
    },
    vpn_peer_keys::{commands_since, with_peer},
};

/// A fake that answers as a router kcc reaches directly.
fn direct() -> TestResult<FakeRouter> {
    Ok(
        FakeRouter::builder(Profile::new(Model::Kn1811, Firmware::V5_1)?)
            .reached_directly()
            .build()?,
    )
}

/// Todo 37: a list with no address is refused under `allowed` and nothing is sent.
///
/// An empty field, a blank one and one of only separators each leave the peer's two
/// addresses on the router, and no line of any kind reaches the peer.
#[tokio::test]
async fn an_emptied_allowed_list_is_refused_and_nothing_is_sent() -> TestResult {
    let fixture = Fixture::with_router(direct()?).await?;
    let operator = fixture.login("operator").await?;
    let peer_key = with_peer(&fixture, &operator, "192.0.2.0/24, 198.51.100.0/25").await?;
    for list in ["", "  ", ",", " , ,"] {
        let before = fixture.handle().request_log().len();
        let refused = fixture
            .post(
                "/ui/r/home/vpn/form/peer",
                &operator,
                &form(&[
                    ("tunnel", "Wireguard4"),
                    ("peer", peer_key.as_str()),
                    ("allowed", list),
                    ("keepalive", "30"),
                ]),
            )
            .await?;
        assert_eq!(
            refused.status(),
            StatusCode::UNPROCESSABLE_ENTITY,
            "{list:?}"
        );
        let body = text(refused).await?;
        assert!(body.contains(&en(keys::WEB_VPN_ERROR_ALLOWED)), "{list:?}");
        assert!(body.contains("aria-invalid=\"true\""), "{list:?}");
        let writes: Vec<String> = commands_since(&fixture, before)
            .into_iter()
            .filter(|line| line.contains("wireguard peer"))
            .collect();
        assert!(writes.is_empty(), "{list:?}: nothing sent: {writes:?}");
    }
    let config = fixture.handle().running_config_text();
    for kept in [
        "allow-ips 192.0.2.0 255.255.255.0",
        "allow-ips 198.51.100.0 255.255.255.128",
    ] {
        assert!(config.contains(kept), "{kept} stays: {config}");
    }
    Ok(())
}

/// Todo 37: a list that names other addresses replaces every held one, which is not an
/// emptied list.
#[tokio::test]
async fn a_list_that_replaces_every_address_is_applied() -> TestResult {
    let fixture = Fixture::with_router(direct()?).await?;
    let operator = fixture.login("operator").await?;
    let peer_key = with_peer(&fixture, &operator, "192.0.2.0/24, 198.51.100.0/25").await?;
    let before = fixture.handle().request_log().len();

    let applied = fixture
        .post(
            "/ui/r/home/vpn/form/peer",
            &operator,
            &form(&[
                ("tunnel", "Wireguard4"),
                ("peer", peer_key.as_str()),
                ("allowed", "203.0.113.0/24"),
            ]),
        )
        .await?;

    assert_eq!(applied.status(), StatusCode::OK);
    assert!(
        text(applied)
            .await?
            .contains(&en(keys::WEB_KIT_DONE_UNSAVED))
    );
    let config = fixture.handle().running_config_text();
    assert!(
        config.contains("allow-ips 203.0.113.0 255.255.255.0"),
        "{config}"
    );
    assert!(!config.contains("allow-ips 192.0.2.0"), "{config}");
    assert!(!config.contains("allow-ips 198.51.100.0"), "{config}");
    let removals = commands_since(&fixture, before)
        .into_iter()
        .filter(|line| line.starts_with("no ") && line.contains("allow-ips"))
        .count();
    assert_eq!(removals, 2, "both held addresses are removed");
    Ok(())
}

/// Todo 37: a peer that holds no allowed address is edited with an empty list, which removes
/// nothing.
#[tokio::test]
async fn a_peer_without_allowed_addresses_is_edited_with_an_empty_list() -> TestResult {
    let fixture = Fixture::with_router(direct()?).await?;
    let operator = fixture.login("operator").await?;
    let peer_key = with_peer(&fixture, &operator, "").await?;
    let before = fixture.handle().request_log().len();

    let applied = fixture
        .post(
            "/ui/r/home/vpn/form/peer",
            &operator,
            &form(&[
                ("tunnel", "Wireguard4"),
                ("peer", peer_key.as_str()),
                ("allowed", ""),
                ("keepalive", "30"),
            ]),
        )
        .await?;

    assert_eq!(applied.status(), StatusCode::OK);
    assert!(
        text(applied)
            .await?
            .contains(&en(keys::WEB_KIT_DONE_UNSAVED))
    );
    let lines = commands_since(&fixture, before);
    assert!(
        lines
            .iter()
            .any(|line| line.contains("keepalive-interval 30")),
        "the keepalive is sent: {lines:?}"
    );
    assert!(
        lines.iter().all(|line| !line.contains("allow-ips")),
        "{lines:?}"
    );
    Ok(())
}
