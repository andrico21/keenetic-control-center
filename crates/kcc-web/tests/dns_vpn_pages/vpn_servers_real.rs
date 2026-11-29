//! The VPN servers tab on the answers a real router gives.
//!
//! The captured SSTP server node shows its settings, every server the running
//! configuration lacks shows as not configured, and a secret planted in the node reaches no
//! page.

use axum::http::StatusCode;
use kcc_i18n::keys;
use kcc_testkit::{FakeRouter, model::Profile};
use serde_json::{Value, json};

use crate::support::{
    outcome::TestResult,
    page::{en, text},
    web::Fixture,
};

/// The servers tab.
const PAGE: &str = "/ui/r/home/vpn/servers";

/// The real-shape `show rc sstp-server` fixture.
const SSTP: &str =
    include_str!("../../../kcc-testkit/fixtures/KN-1811/real-5.1.10/show-rc-sstp-server.json");

/// The `<section>` of the panel whose heading id is `id`.
fn panel<'html>(html: &'html str, id: &str) -> TestResult<&'html str> {
    let start = html
        .find(&format!("aria-labelledby=\"{id}\""))
        .ok_or_else(|| format!("no panel {id}"))?;
    let rest = html.get(start..).ok_or("panel start")?;
    let end = rest.find("</section>").ok_or("panel end")?;
    Ok(rest.get(..end).ok_or("panel text")?)
}

/// The text between the first `open` after `from` and the next `close` in `html`.
fn between<'html>(html: &'html str, open: &str, close: &str) -> Option<&'html str> {
    let start = html.find(open)?.checked_add(open.len())?;
    let rest = html.get(start..)?;
    rest.get(..rest.find(close)?)
}

/// The state pill of a panel: its `data-status` and text.
fn pill(section: &str) -> Option<(&str, &str)> {
    let status = between(section, "<span class=\"status\" data-status=\"", "\"")?;
    let label = between(section, &format!("data-status=\"{status}\">"), "</span>")?;
    Some((status, label))
}

/// The settings of a panel: each label with its shown value.
fn settings(section: &str) -> Vec<(String, String)> {
    section
        .split("<div class=\"settings__row\">")
        .skip(1)
        .filter_map(|row| {
            let term = between(row, "class=\"settings__label\"", "</dt>")?;
            let label = term.get(term.find('>')?.checked_add(1)?..)?;
            let shown = between(row, "<dd class=\"settings__value\">", "</dd>")?;
            let value = between(shown, ">", "<").unwrap_or(shown);
            Some((label.to_owned(), value.to_owned()))
        })
        .collect()
}

/// A fake answering the captured SSTP node with `plant` applied and the captured service
/// object; every other VPN server node is absent from its running configuration.
fn router(plant: impl FnOnce(&mut Value)) -> TestResult<FakeRouter> {
    let mut node = serde_json::from_str::<Value>(SSTP)?
        .get("sstp-server")
        .cloned()
        .ok_or("sstp node")?;
    plant(&mut node);
    Ok(FakeRouter::builder(Profile::default())
        .rc_fixture("/sstp-server", node)
        .rc_fixture("/service", json!({"sstp-server": true}))
        .build()?)
}

/// Todo 22: the SSTP panel shows the captured node (state on, interface, pool) and the
/// PPTP/L2TP, OpenConnect, IPsec and WireGuard panels say not configured.
///
/// Todo 23: the pool's first address and its number of addresses are two labelled rows,
/// not one unlabelled address and number side by side.
#[tokio::test]
async fn the_servers_tab_shows_the_captured_sstp_server_and_the_absent_ones() -> TestResult {
    let fixture = Fixture::with_router(router(|_| {})?).await?;
    let viewer = fixture.login("viewer").await?;
    let response = fixture.get(PAGE, &viewer).await?;
    assert_eq!(response.status(), StatusCode::OK);
    let html = text(response).await?;

    let sstp = panel(&html, "vpn-sstp")?;
    assert_eq!(
        pill(sstp),
        Some(("online", en(keys::COMMON_ENABLED).as_str()))
    );
    assert_eq!(
        settings(sstp),
        [
            (en(keys::WEB_VPN_SERVER_INTERFACE), "Bridge0".to_owned()),
            (en(keys::WEB_VPN_POOL_BEGIN), "192.0.2.100".to_owned()),
            (en(keys::WEB_VPN_POOL_SIZE), "10".to_owned()),
            (en(keys::WEB_VPN_DNS), en(keys::WEB_KIT_NOT_REPORTED)),
        ]
    );
    let absent = en(keys::WEB_VPN_SERVER_NOT_CONFIGURED);
    for id in ["vpn-vpn", "vpn-oc", "vpn-ipsec", "vpn-wireguard"] {
        assert_eq!(
            pill(panel(&html, id)?),
            Some(("unknown", absent.as_str())),
            "{id}"
        );
    }
    Ok(())
}

/// Todo 22: secrets planted in the SSTP node (a `password` member beside the settings and
/// one inside the pool, which the page shows) reach no page.
#[tokio::test]
async fn a_secret_planted_in_the_server_node_reaches_no_page() -> TestResult {
    let secrets = [["PLANTED", "PW"].join("-"), ["PLANTED", "POOL"].join("-")];
    let [password, pool] = secrets.clone();
    let fixture = Fixture::with_router(router(move |node| {
        if let Some(object) = node.as_object_mut() {
            drop(object.insert("password".to_owned(), json!(password)));
        }
        if let Some(range) = node
            .pointer_mut("/pool-range")
            .and_then(Value::as_object_mut)
        {
            drop(range.insert("password".to_owned(), json!(pool)));
        }
    })?)
    .await?;
    let admin = fixture.login("admin").await?;
    let html = text(fixture.get(PAGE, &admin).await?).await?;

    assert!(html.contains("192.0.2.100"), "the pool is shown");
    for secret in &secrets {
        assert!(!html.contains(secret.as_str()), "{secret} on the page");
    }
    Ok(())
}

/// Todo 22: secret-looking user names leave the tab unchanged.
///
/// Each user has a `password` member; the page renders, its settings cells are unchanged
/// (it lists no user names) and no member value reaches it.
#[tokio::test]
async fn secret_looking_user_names_leave_the_tab_unchanged() -> TestResult {
    let secret = ["PLANTED", "MEMBER"].join("-");
    let plant = secret.clone();
    let fixture = Fixture::with_router(router(move |node| {
        if let Some(users) = node
            .pointer_mut("/config/users")
            .and_then(Value::as_object_mut)
        {
            for name in [
                "secretary",
                "bob-key",
                "upskill",
                "pin",
                "token",
                "key",
                "community",
            ] {
                drop(users.insert(
                    name.to_owned(),
                    json!({"access": true, "address": "198.51.100.20", "password": plant}),
                ));
            }
        }
    })?)
    .await?;
    let admin = fixture.login("admin").await?;
    let response = fixture.get(PAGE, &admin).await?;
    assert_eq!(response.status(), StatusCode::OK);
    let html = text(response).await?;

    assert_eq!(
        settings(panel(&html, "vpn-sstp")?),
        [
            (en(keys::WEB_VPN_SERVER_INTERFACE), "Bridge0".to_owned()),
            (en(keys::WEB_VPN_POOL_BEGIN), "192.0.2.100".to_owned()),
            (en(keys::WEB_VPN_POOL_SIZE), "10".to_owned()),
            (en(keys::WEB_VPN_DNS), en(keys::WEB_KIT_NOT_REPORTED)),
        ]
    );
    assert!(!html.contains(&secret), "the member value is on the page");
    Ok(())
}
