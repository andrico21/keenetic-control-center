//! A WireGuard connection's peers page on the answers a real KN-1811 on 5.1.10 gives.
//!
//! Every peer of `show rc interface` and `show interface` is listed with what the router
//! reports of it, and no key value the router keeps secret.

use axum::http::StatusCode;
use kcc_i18n::{format, keys, locale::Locale};
use kcc_testkit::{FakeRouter, model::Profile};
use serde_json::{Value, json};

use crate::{
    support::{
        outcome::TestResult,
        page::{body_rows, en, en_with, form, text},
        web::Fixture,
    },
    vpn_peer_keys::{edit_links, field},
};

/// The real-shape `show interface` fixture.
pub(crate) const INTERFACES: &str =
    include_str!("../../../kcc-testkit/fixtures/KN-1811/real-5.1.10/show-interface.json");

/// The real-shape `show rc interface` fixture.
pub(crate) const RC_INTERFACES: &str =
    include_str!("../../../kcc-testkit/fixtures/KN-1811/real-5.1.10/show-rc-interface.json");

/// A fake answering both real-shape fixtures, `secret` planted as every WireGuard key
/// member the router keeps secret and `carrying`, when given, as the address of the
/// bridge kcc reaches the router through.
pub(crate) fn router(secret: &str, carrying: Option<&str>) -> TestResult<FakeRouter> {
    let mut shown: Value = serde_json::from_str(INTERFACES)?;
    if let Some(address) = carrying
        && let Some(bridge) = shown.pointer_mut("/Bridge0").and_then(Value::as_object_mut)
    {
        drop(bridge.insert("address".to_owned(), json!(address)));
    }
    let whole: Value = serde_json::from_str(RC_INTERFACES)?;
    let mut configured = whole.get("interface").cloned().ok_or("no interface node")?;
    for tunnel in ["Wireguard0", "Wireguard1", "Wireguard2"] {
        let pointer = format!("/{tunnel}/wireguard");
        for answer in [&mut shown, &mut configured] {
            if let Some(members) = answer.pointer_mut(&pointer).and_then(Value::as_object_mut) {
                drop(members.insert("private-key".to_owned(), json!(secret)));
            }
        }
        if let Some(peer) = configured
            .pointer_mut(&format!("{pointer}/peer/0"))
            .and_then(Value::as_object_mut)
        {
            drop(peer.insert("preshared-key".to_owned(), json!(secret)));
        }
    }
    Ok(FakeRouter::builder(Profile::default())
        .show_fixture("interface", shown)
        .rc_fixture("/interface", configured)
        .build()?)
}

/// The cell texts of the body rows of `html`, each with its white space collapsed.
fn rows(html: &str) -> Vec<Vec<String>> {
    body_rows(html)
        .into_iter()
        .map(|row| row.iter().map(|cell| squeezed(cell)).collect())
        .collect()
}

/// `text` with every run of white space as one space.
fn squeezed(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Todo 32 and todo 37: each WireGuard connection's page lists its peer.
///
/// The row shows its whole public key, name, state, endpoint, allowed addresses, keepalive,
/// last handshake and traffic, the side panel shows the router's whole public key, and a
/// secret key value planted in both answers appears nowhere.
#[tokio::test]
async fn the_peers_of_every_real_wireguard_connection_are_shown() -> TestResult {
    let secret = ["PLANTED", "WG", "PAGE"].join("-");
    let fixture = Fixture::with_router(router(&secret, None)?).await?;
    let viewer = fixture.login("viewer").await?;
    let mut pages = Vec::new();
    for tunnel in ["Wireguard0", "Wireguard1", "Wireguard2"] {
        let response = fixture
            .get(&format!("/ui/r/home/vpn/peers/{tunnel}"), &viewer)
            .await?;
        assert_eq!(response.status(), StatusCode::OK, "{tunnel}");
        pages.push(text(response).await?);
    }
    let connections = text(fixture.get("/ui/r/home/vpn", &viewer).await?).await?;

    let ago = |seconds| {
        en_with(
            keys::WEB_VPN_HANDSHAKE_AGO,
            &[("value", &format::duration(Locale::En, seconds))],
        )
    };
    let traffic = |received, sent| {
        en_with(
            keys::WEB_CLIENTS_TRAFFIC_VALUE,
            &[
                ("first", &format::bytes(Locale::En, received)),
                ("last", &format::bytes(Locale::En, sent)),
            ],
        )
    };
    let first = rows(pages.first().ok_or("a page")?);
    let expected: Vec<String> = [
        "peer-key-1".to_owned(),
        "peer-1".to_owned(),
        en(keys::COMMON_ENABLED),
        "198.51.100.11:51820".to_owned(),
        "192.0.2.0/24 198.51.100.0/25".to_owned(),
        "25".to_owned(),
        ago(42),
        traffic(2048, 1024),
        en(keys::WEB_VPN_SECRET_SET),
    ]
    .iter()
    .map(|cell| squeezed(cell))
    .collect();
    assert_eq!(first, [expected]);
    let third = rows(pages.get(2).ok_or("a page")?);
    let row = third.first().ok_or("a peer row")?;
    assert_eq!(row.get(2), Some(&en(keys::COMMON_DISABLED)));
    assert_eq!(row.get(6), Some(&en(keys::WEB_VPN_HANDSHAKE_NEVER)));
    assert_eq!(rows(pages.get(1).ok_or("a page")?).len(), 1);
    for (page, router_key) in pages
        .iter()
        .zip(["router-key-1", "router-key-2", "router-key-3"])
    {
        assert!(
            page.contains(router_key),
            "the side panel shows {router_key}"
        );
    }
    for page in pages.iter().chain([&connections]) {
        assert!(!page.contains(&secret), "a planted key value is shown");
    }
    Ok(())
}

/// Todo 32: every change of the page to an existing connection of the real answers reads
/// them and is planned.
///
/// Switching it off and on, editing a peer by its whole key, adding one, and deleting it after
/// its name is typed each read the bridge membership of `show rc interface` first, whose first
/// bridge gives its single `inherit` member as one object; no answer says that kcc could not
/// read the answer, and each switch is audited as it was made. The peer rows are a fixture the
/// router never changes, so the edit and the addition are sent and read back as not applied.
#[tokio::test]
async fn every_page_change_of_a_real_shape_connection_reads_the_answers() -> TestResult {
    let fixture = Fixture::with_router(router("planted-wg-switch", Some("127.0.0.1"))?).await?;
    let admin = fixture.login("admin").await?;
    let unreadable = en(keys::WEB_KIT_UNREADABLE);
    let peer_key = crate::key(1);
    let peer = [
        ("tunnel", "Wireguard0"),
        ("key", peer_key.as_str()),
        ("endpoint", "198.51.100.7:51820"),
        ("allowed", "192.0.2.0/24"),
        ("keepalive", "25"),
    ];
    let listing = text(
        fixture
            .get("/ui/r/home/vpn/peers/Wireguard0", &admin)
            .await?,
    )
    .await?;
    let links = edit_links(&listing);
    let link = links.first().ok_or("an edit link")?;
    let peer_edited = field(&text(fixture.get(link, &admin).await?).await?, "peer")?;
    let edit = [
        ("tunnel", "Wireguard0"),
        ("peer", peer_edited.as_str()),
        ("endpoint", "198.51.100.8:51820"),
        ("allowed", "192.0.2.0/24, 198.51.100.0/25"),
        ("keepalive", "25"),
    ];
    let changes: [(&str, &[(&str, &str)]); 5] = [
        ("state", &[("tunnel", "Wireguard0"), ("enabled", "off")]),
        ("state", &[("tunnel", "Wireguard0"), ("enabled", "on")]),
        ("form/peer", &edit),
        ("form/peer", &peer),
        (
            "delete",
            &[
                ("object", "Wireguard0"),
                ("confirm_name", "Wireguard0"),
                ("confirm", "yes"),
            ],
        ),
    ];
    for (path, pairs) in changes {
        let response = fixture
            .post(&format!("/ui/r/home/vpn/{path}"), &admin, &form(pairs))
            .await?;
        assert_eq!(response.status(), StatusCode::OK, "{path}");
        let body = text(response).await?;
        assert!(!body.contains(&unreadable), "{path}: {body}");
        // The `interface` rows are a fixture the router never changes, so the read-back of a
        // peer's rows says that it did not apply the change.
        let expected = if path == "form/peer" {
            en_with(
                keys::WEB_KIT_VERIFICATION_FAILED,
                &[("field", "/Wireguard0/wireguard/peer")],
            )
        } else {
            en(keys::WEB_KIT_DONE_UNSAVED)
        };
        assert!(body.contains(&expected), "{path}: {body}");
    }
    assert_eq!(
        fixture.outcomes("web.vpn_state")?,
        ["success", "success"],
        "audited as made"
    );
    Ok(())
}
