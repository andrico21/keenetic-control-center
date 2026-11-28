//! The clients and DHCP pages over the real-shape KN-1811 5.1.10 answers: interface ids,
//! device names from the client list or else from the lease and ARP rows, and a lease
//! that never expires.

use std::fs;

use kcc_i18n::{keys, locale::Locale};
use kcc_testkit::{
    FakeRouter,
    model::{Firmware, Model, Profile},
};
use serde_json::{Value, json};

use crate::{
    row,
    support::{
        outcome::TestResult,
        page::{said, text},
        web::Fixture,
    },
};

/// The active leases view.
const LEASES: &str = "/ui/r/home/dhcp/bindings";

/// The ARP view.
const ARP: &str = "/ui/r/home/dhcp/arp";

/// One real-shape fixture by capture item name.
fn fixture(item: &str) -> TestResult<Value> {
    let path = format!(
        "{}/../kcc-testkit/fixtures/KN-1811/real-5.1.10/{item}.json",
        env!("CARGO_MANIFEST_DIR")
    );
    Ok(serde_json::from_str(&fs::read_to_string(path)?)?)
}

/// The Web UI over a KN-1811 5.1 fake answering `hotspot` as its client list, `bindings`
/// as its leases and `arp` as its ARP table.
async fn pages(hotspot: Value, bindings: Value, arp: Value) -> TestResult<Fixture> {
    let fake = FakeRouter::builder(Profile::new(Model::Kn1811, Firmware::V5_1)?)
        .show_fixture("ip/hotspot", hotspot)
        .show_fixture("ip/dhcp/bindings", bindings)
        .show_fixture("ip/arp", arp)
        .reached_directly()
        .build()?;
    Fixture::with_router(fake).await
}

/// The Web UI over the real-shape fixtures, with `hotspot` as the client list.
async fn real_pages(hotspot: Value) -> TestResult<Fixture> {
    pages(
        hotspot,
        fixture("show-ip-dhcp-bindings")?,
        fixture("show-ip-arp")?,
    )
    .await
}

/// `page` as a viewer sees it.
async fn page(pages: &Fixture, page: &str) -> TestResult<String> {
    let browser = pages.login("viewer").await?;
    text(pages.get(page, &browser).await?).await
}

/// The `<tr>` of `mac` on `page` as a viewer sees it.
async fn shown(pages: &Fixture, page_path: &str, mac: &str) -> TestResult<String> {
    let html = page(pages, page_path).await?;
    Ok(row(&html, mac)
        .ok_or_else(|| format!("no row of {mac} on {page_path}"))?
        .to_owned())
}

/// The text of the device cell (the row header) of `row`, trimmed.
fn device(row: &str) -> TestResult<String> {
    let head = row
        .find("<th scope=\"row\"")
        .ok_or_else(|| format!("no row header in {row}"))?;
    let rest = row.get(head..).unwrap_or_default();
    let open = rest.find('>').ok_or("an unclosed row header")?;
    let close = rest.find("</th>").ok_or("no end of the row header")?;
    Ok(rest
        .get(open.saturating_add(1)..close)
        .unwrap_or_default()
        .trim()
        .to_owned())
}

/// The device cell of `mac` on `page_path` as a viewer sees it.
async fn named(pages: &Fixture, page_path: &str, mac: &str) -> TestResult<String> {
    device(&shown(pages, page_path, mac).await?)
}

/// Todo 13: the real `{"host":[...]}` and `{"lease":[...]}` answers fill both pages.
///
/// The clients page shows interface ids and names; the active leases show the client
/// names in their device cell, the expiry and "never" for an `infinity` lease.
#[tokio::test]
async fn real_answers_fill_the_clients_and_lease_views() -> TestResult {
    let pages = real_pages(fixture("show-ip-hotspot")?).await?;
    let wired = shown(&pages, "/ui/r/home/clients", "02:00:00:00:13:01").await?;
    for expected in ["host-1", "Bridge0"] {
        assert!(wired.contains(expected), "{expected} in {wired}");
    }
    let unnamed = shown(&pages, "/ui/r/home/clients", "02:00:00:00:13:02").await?;
    assert!(unnamed.contains("host-2"), "the host name: {unnamed}");
    let expiring = shown(&pages, LEASES, "02:00:00:00:13:01").await?;
    assert_eq!(device(&expiring)?, "host-1", "the client name: {expiring}");
    for expected in ["192.0.2.31", "1\u{a0}h"] {
        assert!(expiring.contains(expected), "{expected} in {expiring}");
    }
    let never = shown(&pages, LEASES, "02:00:00:00:13:02").await?;
    assert!(
        never.contains(&said(Locale::En, keys::WEB_ADMIN_KEY_NEVER)),
        "an infinity lease never expires: {never}"
    );
    Ok(())
}

/// Todo 13: without a client list, the lease and ARP rows name their hosts in the
/// device cell.
///
/// The active leases take the lease's name, then its host name, and the ARP table the
/// ARP row's name.
#[tokio::test]
async fn lease_and_arp_names_stand_in_for_the_client_list() -> TestResult {
    let pages = real_pages(json!({"host":[]})).await?;
    assert_eq!(named(&pages, LEASES, "02:00:00:00:13:01").await?, "host-1");
    assert_eq!(named(&pages, LEASES, "02:00:00:00:13:02").await?, "host-2");
    let arp = shown(&pages, ARP, "02:00:00:00:13:01").await?;
    assert_eq!(device(&arp)?, "host-1", "the ARP name: {arp}");
    assert!(arp.contains("REACHABLE"), "the state: {arp}");
    Ok(())
}

/// Todo 13: the device name joins the client list, then the lease name, then the lease
/// host name, and in the ARP view the client list, then the ARP name.
///
/// Every candidate name is distinct, so each device cell tells which source won.
#[tokio::test]
async fn device_names_join_client_list_lease_and_arp_in_order() -> TestResult {
    let interface = json!({"id":"Bridge0","name":"Home","description":"Home segment"});
    let hotspot = json!({"host":[
        {"mac":"02:00:00:00:13:11","ip":"192.0.2.41","name":"client-name-a",
         "hostname":"client-host-a","active":true,"interface":interface},
        {"mac":"02:00:00:00:13:15","ip":"192.0.2.45","name":"",
         "hostname":"client-host-e","active":true,"interface":interface}
    ]});
    let bindings = json!({"lease":[
        {"ip":"192.0.2.41","mac":"02:00:00:00:13:11","expires":600_u16,
         "name":"lease-name-a","hostname":"lease-host-a"},
        {"ip":"192.0.2.42","mac":"02:00:00:00:13:12","expires":600_u16,
         "name":"lease-name-b","hostname":"lease-host-b"},
        {"ip":"192.0.2.43","mac":"02:00:00:00:13:13","expires":600_u16,"hostname":"lease-host-c"},
        {"ip":"192.0.2.45","mac":"02:00:00:00:13:15","expires":600_u16,
         "name":"lease-name-e","hostname":"lease-host-e"}
    ]});
    let arp = json!([
        {"ip":"192.0.2.41","mac":"02:00:00:00:13:11","name":"arp-name-a",
         "interface":"Bridge0","state":"REACHABLE"},
        {"ip":"192.0.2.44","mac":"02:00:00:00:13:14","name":"arp-name-d",
         "interface":"Bridge0","state":"REACHABLE"}
    ]);
    let pages = pages(hotspot, bindings, arp).await?;
    for (mac, expected) in [
        ("02:00:00:00:13:11", "client-name-a"),
        ("02:00:00:00:13:15", "client-host-e"),
        ("02:00:00:00:13:12", "lease-name-b"),
        ("02:00:00:00:13:13", "lease-host-c"),
    ] {
        assert_eq!(
            named(&pages, LEASES, mac).await?,
            expected,
            "lease of {mac}"
        );
    }
    for (mac, expected) in [
        ("02:00:00:00:13:11", "client-name-a"),
        ("02:00:00:00:13:14", "arp-name-d"),
    ] {
        assert_eq!(named(&pages, ARP, mac).await?, expected, "ARP row of {mac}");
    }
    Ok(())
}

/// Todo 13: sorted by expiry, a lease that never expires follows every expiring lease
/// and precedes a lease without a reported expiry; descending reverses that order.
#[tokio::test]
async fn a_never_expiring_lease_sorts_after_the_expiring_ones() -> TestResult {
    let bindings = json!({"lease":[
        {"ip":"192.0.2.51","mac":"02:00:00:00:13:21","hostname":"host-21"},
        {"ip":"192.0.2.52","mac":"02:00:00:00:13:22","expires":"infinity","hostname":"host-22"},
        {"ip":"192.0.2.53","mac":"02:00:00:00:13:23","expires":7200_u16,"hostname":"host-23"},
        {"ip":"192.0.2.54","mac":"02:00:00:00:13:24","expires":60_u16,"hostname":"host-24"}
    ]});
    let pages = pages(json!({"host":[]}), bindings, json!([])).await?;
    let order = |html: &str| -> TestResult<Vec<&'static str>> {
        let mut found = ["21", "22", "23", "24"]
            .into_iter()
            .map(|suffix| {
                html.find(&format!("02:00:00:00:13:{suffix}"))
                    .map(|at| (at, suffix))
                    .ok_or_else(|| format!("no lease {suffix}"))
            })
            .collect::<Result<Vec<_>, _>>()?;
        found.sort_unstable();
        Ok(found.into_iter().map(|(_, suffix)| suffix).collect())
    };
    let ascending = page(&pages, &format!("{LEASES}?sort=expires&dir=asc")).await?;
    assert_eq!(order(&ascending)?, ["24", "23", "22", "21"], "ascending");
    let descending = page(&pages, &format!("{LEASES}?sort=expires&dir=desc")).await?;
    assert_eq!(order(&descending)?, ["21", "22", "23", "24"], "descending");
    Ok(())
}
