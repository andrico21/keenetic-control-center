//! WireGuard public keys on the Web: a peer is shown by its fingerprint and edited through
//! an opaque row token, never by a key in a page, a link, a log line or an audit entry.

use axum::http::StatusCode;
use kcc_i18n::keys;
use kcc_testkit::{FakeRouter, log_capture, model::Profile};
use serde_json::{Value, json};
use url::form_urlencoded::byte_serialize;

use crate::{
    key,
    support::{
        outcome::TestResult,
        page::{body_rows, en, form, html, text},
        web::Fixture,
    },
    vpn_peers_real::{INTERFACES, RC_INTERFACES},
};

/// The three WireGuard connections of the real-shape answers.
const TUNNELS: [&str; 3] = ["Wireguard0", "Wireguard1", "Wireguard2"];

/// The address of the bridge kcc reaches the router through, as a change reads it.
const CARRYING: &str = "127.0.0.1";

/// The planted keys: the peer key and the router key of each connection.
///
/// Their Base64 starts with `+` and `/`, which a URL carries percent-encoded.
fn planted() -> (Vec<String>, Vec<String>) {
    let made = |bytes: [u8; 3]| bytes.into_iter().map(key).collect();
    (made([0xFB, 0xFA, 0xF9]), made([0xE1, 0xE2, 0xE3]))
}

/// A fake answering both real-shape fixtures with a key planted for each connection: the
/// peer key (status `public-key`, configuration `key`) and the router key (`public-key`).
fn keyed_router(peers: &[String], routers: &[String]) -> TestResult<FakeRouter> {
    let mut shown: Value = serde_json::from_str(INTERFACES)?;
    let whole: Value = serde_json::from_str(RC_INTERFACES)?;
    let mut configured = whole.get("interface").cloned().ok_or("no interface node")?;
    if let Some(bridge) = shown.pointer_mut("/Bridge0").and_then(Value::as_object_mut) {
        drop(bridge.insert("address".to_owned(), json!(CARRYING)));
    }
    for ((tunnel, peer_key), router_key) in TUNNELS.iter().zip(peers).zip(routers) {
        for answer in [&mut shown, &mut configured] {
            if let Some(members) = answer
                .pointer_mut(&format!("/{tunnel}/wireguard"))
                .and_then(Value::as_object_mut)
            {
                drop(members.insert("public-key".to_owned(), json!(router_key)));
            }
        }
        if let Some(peer) = shown
            .pointer_mut(&format!("/{tunnel}/wireguard/peer/0"))
            .and_then(Value::as_object_mut)
        {
            drop(peer.insert("public-key".to_owned(), json!(peer_key)));
        }
        if let Some(peer) = configured
            .pointer_mut(&format!("/{tunnel}/wireguard/peer/0"))
            .and_then(Value::as_object_mut)
        {
            drop(peer.insert("key".to_owned(), json!(peer_key)));
        }
    }
    Ok(FakeRouter::builder(Profile::default())
        .show_fixture("interface", shown)
        .rc_fixture("/interface", configured)
        .build()?)
}

/// Whether `haystack` holds `key` as it is, escaped for HTML or percent-encoded.
fn carries(haystack: &str, key: &str) -> bool {
    let encoded: String = byte_serialize(key.as_bytes()).collect();
    [key.to_owned(), html(key), encoded]
        .iter()
        .any(|variant| haystack.contains(variant.as_str()))
}

/// `address` as the browser sends it: the entities of an attribute undone.
fn unescaped(address: &str) -> String {
    address.replace("&#38;", "&").replace("&amp;", "&")
}

/// The address of every peer edit link of `page`, in the order of its rows.
pub(crate) fn edit_links(page: &str) -> Vec<String> {
    page.split("/vpn/form/peer?")
        .skip(1)
        .filter_map(|rest| rest.split_once('"'))
        .map(|(query, _)| unescaped(query))
        .filter(|query| query.contains("peer="))
        .map(|query| format!("/ui/r/home/vpn/form/peer?{query}"))
        .collect()
}

/// The value of the hidden input `name` of the dialog `page`.
pub(crate) fn hidden(page: &str, name: &str) -> TestResult<String> {
    let start = format!("<input type=\"hidden\" name=\"{name}\" value=\"");
    let (_, rest) = page.split_once(&start).ok_or("no such hidden input")?;
    let (value, _) = rest.split_once('"').ok_or("an unclosed value")?;
    Ok(unescaped(value))
}

/// Todo 32: no key a router reports reaches a page, a link, a dialog, the log or the audit.
///
/// A peer key and a router key planted in both answers of every connection appear in no
/// page of the peers and connections tabs, no edit link, no dialog, no refusal, no log line
/// and no audit entry; each peer shows its fingerprint (the first 8 characters of its key)
/// instead, and a key typed into the add dialog is not shown again when the dialog comes back
/// with an error.
#[tokio::test]
async fn no_reported_key_reaches_a_page_a_link_the_log_or_the_audit() -> TestResult {
    let (peers, routers) = planted();
    let every: Vec<&String> = peers.iter().chain(&routers).collect();
    let (captured, _guard) = log_capture::start();
    let fixture = Fixture::with_router(keyed_router(&peers, &routers)?).await?;
    let admin = fixture.login("admin").await?;
    let mut seen = Vec::new();
    for tunnel in TUNNELS {
        let page = text(
            fixture
                .get(&format!("/ui/r/home/vpn/peers/{tunnel}"), &admin)
                .await?,
        )
        .await?;
        seen.push(page);
    }
    seen.push(text(fixture.get("/ui/r/home/vpn", &admin).await?).await?);
    seen.push(
        text(
            fixture
                .get("/ui/r/home/vpn/form/peer?tunnel=Wireguard0", &admin)
                .await?,
        )
        .await?,
    );
    for page in &seen {
        for secret in &every {
            assert!(!carries(page, secret), "a page shows {secret}");
        }
    }
    let fingerprint = peers.first().and_then(|key| key.get(..8)).ok_or("a key")?;
    assert!(
        seen.first().is_some_and(|page| page.contains(fingerprint)),
        "the peer shows its fingerprint"
    );

    let first = seen.first().ok_or("a page")?;
    let links = edit_links(first);
    let link = links.first().ok_or("an edit link")?;
    let dialog = text(fixture.get(link, &admin).await?).await?;
    let token = hidden(&dialog, "peer")?;
    let edit = [
        ("tunnel", "Wireguard0"),
        ("peer", token.as_str()),
        ("endpoint", "198.51.100.8:51820"),
        ("allowed", "192.0.2.0/24"),
        ("keepalive", "25"),
    ];
    let done = text(
        fixture
            .post("/ui/r/home/vpn/form/peer", &admin, &form(&edit))
            .await?,
    )
    .await?;
    let invalid = [
        ("tunnel", "Wireguard0"),
        ("peer", token.as_str()),
        ("endpoint", "not an endpoint"),
    ];
    let refused = text(
        fixture
            .post("/ui/r/home/vpn/form/peer", &admin, &form(&invalid))
            .await?,
    )
    .await?;
    let typed = peers.get(1).ok_or("a key")?;
    let add = [
        ("tunnel", "Wireguard0"),
        ("key", typed.as_str()),
        ("endpoint", "not an endpoint"),
    ];
    let again = text(
        fixture
            .post("/ui/r/home/vpn/form/peer", &admin, &form(&add))
            .await?,
    )
    .await?;
    let audit = format!("{:?}", fixture.audit()?);
    let log = captured.text();
    for secret in &every {
        for (name, body) in [
            ("link", link),
            ("dialog", &dialog),
            ("edit", &done),
            ("refusal", &refused),
            ("add dialog", &again),
            ("audit", &audit),
            ("log", &log),
        ] {
            assert!(!carries(body, secret), "the {name} carries {secret}");
        }
    }
    assert!(done.contains(&en(keys::WEB_KIT_DONE_UNSAVED)), "{done}");
    Ok(())
}

/// Todo 32: a write through a row token that no longer names its peer is refused.
///
/// The token is a peer's position in the connection's peer list and its fingerprint. After
/// the list changed it names another peer or none, and the write is refused with the
/// dialog's message and nothing is sent; the fresh link of the same peer still works and
/// changes that peer only, whatever key a client adds to the form.
#[tokio::test]
async fn a_row_token_of_a_changed_peer_list_is_refused_and_nothing_is_sent() -> TestResult {
    let fixture = Fixture::new().await?;
    let operator = fixture.login("operator").await?;
    let page = "/ui/r/home/vpn";
    let created = form(&[("name", "Wireguard4")]);
    drop(
        fixture
            .post(&format!("{page}/form/create"), &operator, &created)
            .await?,
    );
    let (later, earlier) = (key(1), key(0));
    let add = |peer: &str| form(&[("tunnel", "Wireguard4"), ("key", peer)]);
    drop(
        fixture
            .post(&format!("{page}/form/peer"), &operator, &add(&later))
            .await?,
    );
    let peers = format!("{page}/peers/Wireguard4");
    let before = text(fixture.get(&peers, &operator).await?).await?;
    let links = edit_links(&before);
    let stale = links.first().ok_or("an edit link")?;
    let token = hidden(&text(fixture.get(stale, &operator).await?).await?, "peer")?;
    drop(
        fixture
            .post(&format!("{page}/form/peer"), &operator, &add(&earlier))
            .await?,
    );
    let config = fixture.handle().running_config_text();

    let edit = |row_token: &str| {
        form(&[
            ("tunnel", "Wireguard4"),
            ("peer", row_token),
            ("key", earlier.as_str()),
            ("endpoint", "198.51.100.99:51820"),
        ])
    };
    let refused = fixture
        .post(&format!("{page}/form/peer"), &operator, &edit(&token))
        .await?;
    assert_eq!(refused.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert!(
        text(refused)
            .await?
            .contains(&en(keys::WEB_VPN_ERROR_PEER_CHANGED))
    );
    assert_eq!(
        fixture.handle().running_config_text(),
        config,
        "nothing sent"
    );
    let forged = text(
        fixture
            .post(&format!("{page}/form/peer"), &operator, &edit("7.AAAAAAAA"))
            .await?,
    )
    .await?;
    assert!(forged.contains(&en(keys::WEB_VPN_ERROR_PEER_CHANGED)));
    assert_eq!(
        fixture.handle().running_config_text(),
        config,
        "nothing sent"
    );

    let now = text(fixture.get(&peers, &operator).await?).await?;
    let fresh = edit_links(&now);
    let link = fresh.get(1).ok_or("the second row's link")?;
    let renewed = hidden(&text(fixture.get(link, &operator).await?).await?, "peer")?;
    let changed = fixture
        .post(&format!("{page}/form/peer"), &operator, &edit(&renewed))
        .await?;
    assert_eq!(changed.status(), StatusCode::OK);
    let rows = body_rows(&text(fixture.get(&peers, &operator).await?).await?);
    let changed_rows: Vec<usize> = rows
        .iter()
        .enumerate()
        .filter(|(_, row)| row.iter().any(|cell| cell.contains("198.51.100.99")))
        .map(|(position, _)| position)
        .collect();
    assert_eq!(changed_rows, [1], "only the second peer: {rows:?}");
    Ok(())
}
