//! The interfaces table's bridge-member and WireGuard-status columns, read from the fake
//! router's own `show interface` answer.

use axum::http::StatusCode;
use fluent_bundle::FluentArgs;
use kcc_i18n::{
    bundle::{MessageKey, tr},
    format, keys,
    locale::Locale,
};
use kcc_testkit::{FakeRouter, model::Profile};
use serde_json::{Value, json};

use crate::support::{
    outcome::TestResult,
    page::{said, text},
    web::Fixture,
};

/// The page under test.
const PAGE: &str = "/ui/r/home/network";

/// The real-shape `show interface` fixture.
const SHOWN: &str =
    include_str!("../../../kcc-testkit/fixtures/KN-1811/real-5.1.10/show-interface.json");

/// The page over a router that answers `show interface` with the real-shape fixture.
async fn real_shape() -> TestResult<(Fixture, Value)> {
    let shown: Value = serde_json::from_str(SHOWN)?;
    Ok((over(shown.clone()).await?, shown))
}

/// The page over a router that answers `show interface` with `shown`.
async fn over(shown: Value) -> TestResult<Fixture> {
    let router = FakeRouter::builder(Profile::default())
        .show_fixture("interface", shown)
        .build()?;
    Fixture::with_router(router).await
}

/// The message `key` in English with its one argument.
fn said_with(key: MessageKey, name: &str, value: &str) -> String {
    let mut args = FluentArgs::new();
    args.set(name, value.to_owned());
    tr(Locale::En, key, Some(&args))
}

/// The text at `pointer` of `value`.
fn word<'value>(value: &'value Value, pointer: &str) -> TestResult<&'value str> {
    value
        .pointer(pointer)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("no text at {pointer}").into())
}

#[tokio::test]
async fn the_table_lists_a_bridges_members_and_a_tunnels_status() -> TestResult {
    let (fixture, shown) = real_shape().await?;
    let member = word(&shown, "/Bridge0/bridge/interface/0/interface")?.to_owned();
    let status = word(&shown, "/Wireguard0/wireguard/status")?.to_owned();
    let ago = said_with(
        keys::WEB_VPN_HANDSHAKE_AGO,
        "value",
        &format::duration(Locale::En, 42),
    );
    for account in ["viewer", "operator", "admin"] {
        let browser = fixture.login(account).await?;
        let response = fixture.get(PAGE, &browser).await?;
        assert_eq!(response.status(), StatusCode::OK, "{account}");
        let page = text(response).await?;
        for expected in [
            said(Locale::En, keys::WEB_NETWORK_MEMBERS),
            said(Locale::En, keys::WEB_NETWORK_WIREGUARD),
            member.clone(),
            format!(
                "{member} ({})",
                said(Locale::En, keys::DOMAINS_INTERFACE_DOWN)
            ),
            status.clone(),
            "1 of 1 peers online".to_owned(),
            ago.clone(),
        ] {
            assert!(
                page.contains(&expected),
                "{account} misses {expected}: {page}"
            );
        }
    }
    Ok(())
}

#[tokio::test]
async fn the_filter_finds_a_bridge_by_its_member() -> TestResult {
    let (fixture, shown) = real_shape().await?;
    let member = word(&shown, "/Bridge0/bridge/interface/0/interface")?.to_lowercase();
    let viewer = fixture.login("viewer").await?;
    let page = text(fixture.get(&format!("{PAGE}?q={member}"), &viewer).await?).await?;
    assert!(
        page.contains(">Bridge0</span>"),
        "the bridge is found: {page}"
    );
    assert!(
        !page.contains(">Wireguard0</span>"),
        "and nothing else: {page}"
    );
    let mut orders = Vec::new();
    for direction in ["asc", "desc"] {
        let sorted = text(
            fixture
                .get(&format!("{PAGE}?sort=members&dir={direction}"), &viewer)
                .await?,
        )
        .await?;
        let bridge = sorted.find(">Bridge0</span>").ok_or("a bridge row")?;
        let tunnel = sorted.find(">Wireguard0</span>").ok_or("a tunnel row")?;
        orders.push(bridge < tunnel);
    }
    assert_eq!(orders, [true, false], "the members column orders the rows");
    Ok(())
}

#[tokio::test]
async fn a_large_bridge_lists_a_bounded_number_of_members_and_counts_the_rest() -> TestResult {
    let mut shown: Value = serde_json::from_str(SHOWN)?;
    let rows: Vec<Value> = (0_u32..30)
        .map(|index| json!({"interface": format!("member-{index}"), "link": true}))
        .collect();
    *shown
        .pointer_mut("/Bridge0/bridge/interface")
        .ok_or("a bridge")? = Value::Array(rows);
    let fixture = over(shown).await?;
    let viewer = fixture.login("viewer").await?;
    let page = text(fixture.get(PAGE, &viewer).await?).await?;
    assert!(page.contains("member-23"), "the 24th member is listed");
    assert!(!page.contains("member-24"), "the 25th is cut: {page}");
    let more = said_with(keys::WEB_NETWORK_MEMBERS_MORE, "count", "6");
    assert!(page.contains(&more), "the rest is counted: {page}");
    Ok(())
}

#[tokio::test]
async fn a_tunnel_no_peer_shook_hands_with_reads_never() -> TestResult {
    let mut shown: Value = serde_json::from_str(SHOWN)?;
    let peer = shown
        .pointer_mut("/Wireguard0/wireguard/peer/0")
        .and_then(Value::as_object_mut)
        .ok_or("a peer")?;
    drop(peer.insert("last-handshake".to_owned(), json!(0x7fff_ffff_u64)));
    drop(peer.insert("online".to_owned(), json!(false)));
    let fixture = over(shown).await?;
    let viewer = fixture.login("viewer").await?;
    let page = text(fixture.get(PAGE, &viewer).await?).await?;
    assert!(
        page.contains(&said(Locale::En, keys::WEB_VPN_HANDSHAKE_NEVER)),
        "never: {page}"
    );
    assert!(page.contains("0 of 1 peers online"), "offline: {page}");
    Ok(())
}
