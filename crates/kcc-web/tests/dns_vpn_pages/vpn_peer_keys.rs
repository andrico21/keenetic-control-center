//! WireGuard public keys and a peer's allowed addresses on the Web.
//!
//! A key is shown whole, the edit dialog shows the peer's current allowed addresses, and
//! submitting it makes them equal the edited list. A peer is addressed by its whole key,
//! which the write finds on the router again before anything is sent.

use axum::http::StatusCode;
use kcc_i18n::keys;
use kcc_testkit::{
    FakeRouter, log_capture,
    model::{Firmware, Model, Profile},
};
use serde_json::{Value, json};

use crate::{
    key,
    support::{
        outcome::TestResult,
        page::{body_rows, en, en_with, form, text},
        web::{Browser, Fixture},
    },
    vpn_peers_real::{INTERFACES, RC_INTERFACES, router},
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

/// A fake answering both real-shape fixtures with a key planted for each connection.
///
/// The peer key is planted as the status `public-key` and the configuration `key`, the router
/// key as `public-key`, and `secret` as every private and preshared key.
fn keyed_router(peers: &[String], routers: &[String], secret: &str) -> TestResult<FakeRouter> {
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
                drop(members.insert("private-key".to_owned(), json!(secret)));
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
            drop(peer.insert("preshared-key".to_owned(), json!(secret)));
        }
    }
    Ok(FakeRouter::builder(Profile::default())
        .show_fixture("interface", shown)
        .rc_fixture("/interface", configured)
        .build()?)
}

/// `address` as the browser sends it: the entities of an attribute undone.
fn unescaped(address: &str) -> String {
    address
        .replace("&#60;", "<")
        .replace("&#62;", ">")
        .replace("&#34;", "\"")
        .replace("&#39;", "'")
        .replace("&#38;", "&")
        .replace("&amp;", "&")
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

/// The value of the input `name` of the dialog `page`.
pub(crate) fn field(page: &str, name: &str) -> TestResult<String> {
    let (_, named) = page
        .split_once(&format!("name=\"{name}\""))
        .ok_or("no such input")?;
    let (_, valued) = named
        .split_once("value=\"")
        .ok_or("an input without a value")?;
    let (value, _) = valued.split_once('"').ok_or("an unclosed value")?;
    Ok(unescaped(value))
}

/// The allowed-address lines of the first row of the peers page `page`, as the table shows.
fn shown_allowed(page: &str) -> TestResult<Vec<String>> {
    let rows = body_rows(page);
    let row = rows.first().ok_or("a peer row")?;
    Ok(row
        .get(4)
        .ok_or("an allowed-addresses cell")?
        .split_whitespace()
        .map(str::to_owned)
        .collect())
}

/// Every parser line the router received after its first `before` requests, the lines of a
/// batch included.
pub(crate) fn commands_since(fixture: &Fixture, before: usize) -> Vec<String> {
    fixture
        .handle()
        .request_log()
        .iter()
        .skip(before)
        .flat_map(|record| {
            record
                .commands()
                .flatten()
                .map(str::to_owned)
                .collect::<Vec<_>>()
        })
        .collect()
}

/// The `allow-ips` commands the router received after its first `before` requests.
fn allowed_commands(fixture: &Fixture, before: usize) -> Vec<String> {
    commands_since(fixture, before)
        .into_iter()
        .filter(|command| command.contains("allow-ips"))
        .collect()
}

/// Sends `pairs` to the peer dialog's address as `browser`, which drops an allowed address.
///
/// The edit is a plain change like removing a route, so the router is not asked for its ID and
/// the change is applied by that one request.
async fn removing(fixture: &Fixture, browser: &Browser, pairs: &[(&str, &str)]) -> TestResult<()> {
    let applied = fixture
        .post("/ui/r/home/vpn/form/peer", browser, &form(pairs))
        .await?;
    assert_eq!(applied.status(), StatusCode::OK, "the change");
    let body = text(applied).await?;
    let marker = format!(
        "data-message-key=\"{}\"",
        keys::WEB_KIT_CONFIRM_DESTRUCTIVE_TEXT.id()
    );
    assert!(!body.contains(&marker), "no router ID is asked: {body}");
    assert!(
        body.contains(&en(keys::WEB_KIT_DONE_UNSAVED)),
        "the change is reported applied: {body}"
    );
    Ok(())
}

/// Sends `pairs` to the peer dialog's address as `browser`, to a router whose `interface`
/// configuration is a fixture.
///
/// A fixture root replaces the live configuration in every `show rc` answer, so the router
/// never shows a change. The lines are sent and the read-back of the peer's rows says that the
/// router did not apply them.
pub(crate) async fn unapplied(
    fixture: &Fixture,
    browser: &Browser,
    pairs: &[(&str, &str)],
) -> TestResult<()> {
    let sent = fixture
        .post("/ui/r/home/vpn/form/peer", browser, &form(pairs))
        .await?;
    assert_eq!(sent.status(), StatusCode::OK, "the change");
    let body = text(sent).await?;
    let failed = en_with(
        keys::WEB_KIT_VERIFICATION_FAILED,
        &[("field", "/Wireguard0/wireguard/peer")],
    );
    assert!(
        body.contains(&failed),
        "the rows still show the old value: {body}"
    );
    Ok(())
}

/// The page address of the peers of `tunnel`.
fn peers_page(tunnel: &str) -> String {
    format!("/ui/r/home/vpn/peers/{tunnel}")
}

/// The first peer's edit link on the peers page of `tunnel` and its dialog.
async fn edit_dialog(
    fixture: &Fixture,
    browser: &Browser,
    tunnel: &str,
) -> TestResult<(String, String)> {
    let page = text(fixture.get(&peers_page(tunnel), browser).await?).await?;
    let link = edit_links(&page).into_iter().next().ok_or("an edit link")?;
    let dialog = text(fixture.get(&link, browser).await?).await?;
    Ok((link, dialog))
}

/// Todo 37: a peer's and the router's public keys are shown whole, and no secret key is.
///
/// A peer key and a router key planted in both answers of every connection are the first
/// cell of the peer's row and a row of the side panel, to a viewer too; a private key and a
/// preshared key planted next to them appear in no page, no dialog, no log line and no audit
/// entry.
#[tokio::test]
async fn public_keys_are_shown_whole_and_no_secret_key_is() -> TestResult {
    let (peers, routers) = planted();
    let secret = ["PLANTED", "WG", "KEYS"].join("-");
    let (captured, _guard) = log_capture::start();
    let fixture = Fixture::with_router(keyed_router(&peers, &routers, &secret)?).await?;
    let viewer = fixture.login("viewer").await?;
    let admin = fixture.login("admin").await?;
    let mut seen = Vec::new();
    for ((tunnel, peer_key), router_key) in TUNNELS.iter().zip(&peers).zip(&routers) {
        let page = text(fixture.get(&peers_page(tunnel), &viewer).await?).await?;
        let rows = body_rows(&page);
        assert_eq!(
            rows.first().and_then(|row| row.first()).map(String::as_str),
            Some(peer_key.as_str()),
            "{tunnel}: the peer's key, whole"
        );
        assert!(page.contains(router_key), "{tunnel}: the router's key");
        seen.push(page);
    }
    seen.push(text(fixture.get("/ui/r/home/vpn", &viewer).await?).await?);
    seen.push(
        text(
            fixture
                .get("/ui/r/home/vpn/form/peer?tunnel=Wireguard0", &admin)
                .await?,
        )
        .await?,
    );
    let (link, dialog) = edit_dialog(&fixture, &admin, "Wireguard0").await?;
    seen.push(link);
    seen.push(dialog);
    let audit = format!("{:?}", fixture.audit()?);
    for (place, body) in seen
        .iter()
        .map(|page| ("page", page.as_str()))
        .chain([("audit", audit.as_str()), ("log", &captured.text())])
    {
        assert!(!body.contains(&secret), "the {place} carries a secret key");
    }
    Ok(())
}

/// Adds a connection `Wireguard4` with one peer `key(1)` holding `allowed`, as `operator`
/// does from the dialogs.
pub(crate) async fn with_peer(
    fixture: &Fixture,
    operator: &Browser,
    allowed: &str,
) -> TestResult<String> {
    let page = "/ui/r/home/vpn/form";
    drop(
        fixture
            .post(
                &format!("{page}/create"),
                operator,
                &form(&[("name", "Wireguard4")]),
            )
            .await?,
    );
    let peer_key = key(1);
    let add = form(&[
        ("tunnel", "Wireguard4"),
        ("key", &peer_key),
        ("endpoint", "198.51.100.7:51820"),
        ("allowed", allowed),
        ("keepalive", "25"),
    ]);
    let added = fixture
        .post(&format!("{page}/peer"), operator, &add)
        .await?;
    assert_eq!(added.status(), StatusCode::OK, "the peer is added");
    Ok(peer_key)
}

/// Todo 37: the edit dialog shows a peer's current allowed addresses, and submitting an
/// edited list adds and removes exactly the differences, on both firmware profiles.
///
/// The dialog's field holds the comma-separated list the table shows, with its endpoint and
/// keepalive. Adding an address sends one `allow-ips` line. Dropping one is a change like
/// removing a route: an operator may make it, the router is not asked for its ID, and the one
/// request sends one `no` line for each address dropped and one line for each added, nothing
/// for an address that stays. The peers page reads the resulting list back, and an emptied
/// list removes the rest.
#[tokio::test]
async fn an_edited_list_adds_and_removes_exactly_the_differences() -> TestResult {
    for firmware in [Firmware::V4_3, Firmware::V5_1] {
        let router = FakeRouter::builder(Profile::new(Model::Kn1811, firmware)?)
            .reached_directly()
            .build()?;
        let fixture = Fixture::with_router(router).await?;
        let operator = fixture.login("operator").await?;
        let peer_key = with_peer(&fixture, &operator, "192.0.2.0/24, 198.51.100.0/25").await?;
        let line = |verb: &str, (address, mask): (&str, &str)| {
            format!(
                "{verb}interface Wireguard4 wireguard peer {peer_key} allow-ips {address} {mask}"
            )
        };

        let (_, dialog) = edit_dialog(&fixture, &operator, "Wireguard4").await?;
        assert_eq!(
            field(&dialog, "allowed")?,
            "192.0.2.0/24, 198.51.100.0/25",
            "{firmware:?}: the current list"
        );
        assert_eq!(field(&dialog, "peer")?, peer_key, "{firmware:?}");
        assert_eq!(field(&dialog, "endpoint")?, "198.51.100.7:51820");
        assert_eq!(field(&dialog, "keepalive")?, "25");
        assert_eq!(
            field(&dialog, "psk")?,
            "",
            "the preshared key is never shown"
        );
        assert!(
            dialog.contains(&format!("{peer_key}</h2>")),
            "the title names the key"
        );
        assert!(
            dialog.contains(&format!(">{}</label>", en(keys::WEB_VPN_ALLOWED))),
            "{firmware:?}: the field is the list, not the additions"
        );

        let edit = |allowed: &'static str| {
            [
                ("tunnel", "Wireguard4"),
                ("peer", peer_key.as_str()),
                ("endpoint", "198.51.100.7:51820"),
                ("allowed", allowed),
                ("keepalive", "25"),
            ]
        };
        let before = fixture.handle().request_log().len();
        let added = fixture
            .post(
                "/ui/r/home/vpn/form/peer",
                &operator,
                &form(&edit("192.0.2.0/24, 198.51.100.0/25, 203.0.113.0/24")),
            )
            .await?;
        assert_eq!(added.status(), StatusCode::OK, "{firmware:?}");
        assert_eq!(
            allowed_commands(&fixture, before),
            [line("", ("203.0.113.0", "255.255.255.0"))],
            "{firmware:?}: an addition is sent at once, the held ones are not"
        );

        let dropping = edit("198.51.100.0/25, 203.0.113.0/24, 198.51.100.128/25");
        let before_drop = fixture.handle().request_log().len();
        removing(&fixture, &operator, &dropping).await?;
        assert_eq!(
            allowed_commands(&fixture, before_drop),
            [
                line("", ("198.51.100.128", "255.255.255.128")),
                line("no ", ("192.0.2.0", "255.255.255.0")),
            ],
            "{firmware:?}: the added address, then the dropped one; the kept ones are not sent"
        );
        let page = text(fixture.get(&peers_page("Wireguard4"), &operator).await?).await?;
        assert_eq!(
            shown_allowed(&page)?,
            ["198.51.100.0/25", "203.0.113.0/24", "198.51.100.128/25"],
            "{firmware:?}: read back by the peer's key and the resulting list"
        );

        let before_clear = fixture.handle().request_log().len();
        removing(&fixture, &operator, &edit("")).await?;
        assert_eq!(
            allowed_commands(&fixture, before_clear),
            [
                line("no ", ("198.51.100.0", "255.255.255.128")),
                line("no ", ("203.0.113.0", "255.255.255.0")),
                line("no ", ("198.51.100.128", "255.255.255.128")),
            ],
            "{firmware:?}: an emptied list removes the rest"
        );
        let config = fixture.handle().running_config_text();
        assert!(!config.contains("allow-ips"), "{firmware:?}: {config}");
    }
    Ok(())
}

/// Todo 37: submitting the list unchanged sends no allowed address at all, whatever its
/// order or spacing, and a form that does not carry the field leaves the list as it is.
#[tokio::test]
async fn an_unchanged_list_sends_no_allowed_address() -> TestResult {
    let fixture = Fixture::new().await?;
    let operator = fixture.login("operator").await?;
    let peer_key = with_peer(&fixture, &operator, "192.0.2.0/24, 198.51.100.0/25").await?;
    let sent = |pairs: &[(&str, &str)]| {
        let mut all = vec![("tunnel", "Wireguard4"), ("peer", peer_key.as_str())];
        all.extend_from_slice(pairs);
        form(&all)
    };
    for pairs in [
        &[("allowed", "192.0.2.0/24, 198.51.100.0/25")][..],
        &[("allowed", "198.51.100.0/25,192.0.2.0/24")],
        &[("allowed", " 192.0.2.0/24 ,, 198.51.100.0/25 ,")],
        &[("endpoint", "198.51.100.8:51820")],
    ] {
        let before = fixture.handle().request_log().len();
        let response = fixture
            .post("/ui/r/home/vpn/form/peer", &operator, &sent(pairs))
            .await?;
        assert_eq!(response.status(), StatusCode::OK, "{pairs:?}");
        assert!(
            text(response)
                .await?
                .contains(&en(keys::WEB_KIT_DONE_UNSAVED)),
            "{pairs:?}: applied at once, nothing asked or refused"
        );
        assert_eq!(
            allowed_commands(&fixture, before),
            Vec::<String>::new(),
            "{pairs:?}: nothing for the list"
        );
    }
    Ok(())
}

/// Todo 37: on a real KN-1811's 5.1.10 answers the edit dialog shows the current addresses.
///
/// It shows the peer's allowed addresses, endpoint and keepalive, and an edited list adds and
/// removes the differences by the peer's whole key.
#[tokio::test]
async fn the_real_shape_dialog_shows_the_current_addresses_and_an_edit_changes_them() -> TestResult
{
    let fixture = Fixture::with_router(router("planted-secret", Some(CARRYING))?).await?;
    let admin = fixture.login("admin").await?;
    let (_, dialog) = edit_dialog(&fixture, &admin, "Wireguard0").await?;
    assert_eq!(field(&dialog, "allowed")?, "192.0.2.0/24, 198.51.100.0/25");
    assert_eq!(field(&dialog, "endpoint")?, "198.51.100.11:51820");
    assert_eq!(field(&dialog, "keepalive")?, "25");
    assert_eq!(field(&dialog, "peer")?, "peer-key-1");
    assert!(
        dialog.contains("peer-key-1</h2>"),
        "the title names the whole key"
    );

    let edit = |allowed: &'static str| {
        [
            ("tunnel", "Wireguard0"),
            ("peer", "peer-key-1"),
            ("allowed", allowed),
        ]
    };
    let before = fixture.handle().request_log().len();
    unapplied(&fixture, &admin, &edit("192.0.2.0/24, 203.0.113.0/24")).await?;
    assert_eq!(
        allowed_commands(&fixture, before),
        [
            "interface Wireguard0 wireguard peer peer-key-1 allow-ips 203.0.113.0 255.255.255.0",
            "no interface Wireguard0 wireguard peer peer-key-1 allow-ips 198.51.100.0 255.255.255.128",
        ]
    );
    let before_same = fixture.handle().request_log().len();
    let unchanged = fixture
        .post(
            "/ui/r/home/vpn/form/peer",
            &admin,
            &form(&edit("198.51.100.0/25, 192.0.2.0/24")),
        )
        .await?;
    assert_eq!(unchanged.status(), StatusCode::OK);
    assert_eq!(
        allowed_commands(&fixture, before_same),
        Vec::<String>::new()
    );
    Ok(())
}

/// Todo 37: a write names a peer by its whole key and is refused, with nothing sent, when
/// the router does not list that key for that connection.
///
/// A key no connection lists, a key another connection lists, and a key the connection lists
/// with other characters around it are each refused with the dialog's message; a `key` field
/// beside a listed `peer` changes the listed peer only.
#[tokio::test]
async fn a_peer_the_router_does_not_list_is_refused_and_nothing_is_sent() -> TestResult {
    let fixture = Fixture::with_router(router("planted-secret", Some(CARRYING))?).await?;
    let admin = fixture.login("admin").await?;
    let changed = en(keys::WEB_VPN_ERROR_PEER_CHANGED);
    for (tunnel, peer) in [
        ("Wireguard0", "no-such-key"),
        ("Wireguard0", "peer-key-2"),
        ("Wireguard0", "peer-key-1 "),
        ("Wireguard0", "PEER-KEY-1"),
        ("Wireguard9", "peer-key-1"),
    ] {
        let before = fixture.handle().request_log().len();
        let config = fixture.handle().running_config_text();
        let refused = fixture
            .post(
                "/ui/r/home/vpn/form/peer",
                &admin,
                &form(&[
                    ("tunnel", tunnel),
                    ("peer", peer),
                    ("allowed", "192.0.2.0/24"),
                ]),
            )
            .await?;
        assert_eq!(
            refused.status(),
            StatusCode::UNPROCESSABLE_ENTITY,
            "{tunnel} {peer}"
        );
        assert!(text(refused).await?.contains(&changed), "{tunnel} {peer}");
        assert_eq!(
            commands_since(&fixture, before),
            Vec::<String>::new(),
            "{tunnel} {peer}: nothing sent"
        );
        assert_eq!(fixture.handle().running_config_text(), config);
    }
    let before = fixture.handle().request_log().len();
    let forged = form(&[
        ("tunnel", "Wireguard0"),
        ("peer", "peer-key-1"),
        ("key", "peer-key-2"),
        ("allowed", "192.0.2.0/24, 198.51.100.0/25, 203.0.113.0/24"),
    ]);
    let done = fixture
        .post("/ui/r/home/vpn/form/peer", &admin, &forged)
        .await?;
    assert_eq!(done.status(), StatusCode::OK);
    let sent = commands_since(&fixture, before);
    assert!(!sent.is_empty(), "the listed peer is changed");
    for command in sent {
        assert!(!command.contains("peer-key-2"), "{command}");
    }
    Ok(())
}

/// Todo 37: a viewer is refused before any router request, for the dialog and for the
/// change.
#[tokio::test]
async fn a_viewer_is_refused_before_any_router_request() -> TestResult {
    let fixture = Fixture::with_router(router("planted-secret", Some(CARRYING))?).await?;
    let admin = fixture.login("admin").await?;
    let (link, _) = edit_dialog(&fixture, &admin, "Wireguard0").await?;
    let viewer = fixture.login("viewer").await?;
    let before = fixture.request_counts();
    let dialog = fixture.get(&link, &viewer).await?;
    assert_eq!(dialog.status(), StatusCode::FORBIDDEN);
    let edit = form(&[
        ("tunnel", "Wireguard0"),
        ("peer", "peer-key-1"),
        ("allowed", ""),
    ]);
    let change = fixture
        .post("/ui/r/home/vpn/form/peer", &viewer, &edit)
        .await?;
    assert_eq!(change.status(), StatusCode::FORBIDDEN);
    assert_eq!(fixture.request_counts(), before, "no router was asked");
    Ok(())
}

/// Todo 37: an address or mask the list cannot carry is refused with the field named, before
/// anything is sent.
///
/// Not an IPv4 range, a prefix past 32, a host without a prefix and an IPv6 range are
/// refused under `allowed` (the catalog types a peer's allowed mask as IPv4 only); the peer
/// keeps its addresses.
#[tokio::test]
async fn an_invalid_address_in_the_list_is_refused_naming_the_field() -> TestResult {
    let fixture = Fixture::with_router(router("planted-secret", Some(CARRYING))?).await?;
    let admin = fixture.login("admin").await?;
    let invalid = en(keys::WEB_VPN_ERROR_ALLOWED);
    for list in [
        "192.0.2.0/24, 203.0.113.0/33",
        "192.0.2.0/24, 203.0.113.7",
        "192.0.2.0/24, not-an-address/24",
        "192.0.2.0/24, 2001:db8::/32",
    ] {
        let before = fixture.handle().request_log().len();
        let refused = fixture
            .post(
                "/ui/r/home/vpn/form/peer",
                &admin,
                &form(&[
                    ("tunnel", "Wireguard0"),
                    ("peer", "peer-key-1"),
                    ("allowed", list),
                ]),
            )
            .await?;
        assert_eq!(refused.status(), StatusCode::UNPROCESSABLE_ENTITY, "{list}");
        let body = text(refused).await?;
        assert!(body.contains(&invalid), "{list}: {body}");
        assert!(body.contains("aria-invalid=\"true\""), "{list}");
        assert_eq!(
            commands_since(&fixture, before),
            Vec::<String>::new(),
            "{list}: nothing sent"
        );
    }
    Ok(())
}

/// Todo 37: an address the router reports in a form kcc cannot remove has to stay in the list.
///
/// Here it is an IPv6 range: it stays in the dialog's list, dropping it is refused with the
/// field named and nothing sent, and keeping it changes the rest.
#[tokio::test]
async fn an_address_kcc_cannot_remove_has_to_stay_in_the_list() -> TestResult {
    let mut shown: Value = serde_json::from_str(INTERFACES)?;
    let whole: Value = serde_json::from_str(RC_INTERFACES)?;
    let mut configured = whole.get("interface").cloned().ok_or("no interface node")?;
    if let Some(bridge) = shown.pointer_mut("/Bridge0").and_then(Value::as_object_mut) {
        drop(bridge.insert("address".to_owned(), json!(CARRYING)));
    }
    if let Some(rows) = configured
        .pointer_mut("/Wireguard0/wireguard/peer/0/allow-ips")
        .and_then(Value::as_array_mut)
    {
        rows.push(json!({"address": "2001:db8::", "mask": "32"}));
    }
    let fake = FakeRouter::builder(Profile::default())
        .show_fixture("interface", shown)
        .rc_fixture("/interface", configured)
        .build()?;
    let fixture = Fixture::with_router(fake).await?;
    let admin = fixture.login("admin").await?;
    let (_, dialog) = edit_dialog(&fixture, &admin, "Wireguard0").await?;
    assert_eq!(
        field(&dialog, "allowed")?,
        "192.0.2.0/24, 198.51.100.0/25, 2001:db8::/32"
    );
    let edit = |allowed: &'static str| {
        [
            ("tunnel", "Wireguard0"),
            ("peer", "peer-key-1"),
            ("allowed", allowed),
        ]
    };
    let before = fixture.handle().request_log().len();
    let refused = fixture
        .post(
            "/ui/r/home/vpn/form/peer",
            &admin,
            &form(&edit("192.0.2.0/24, 198.51.100.0/25")),
        )
        .await?;
    assert_eq!(refused.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert!(
        text(refused)
            .await?
            .contains(&en(keys::WEB_VPN_ERROR_ALLOWED_KEPT))
    );
    assert_eq!(commands_since(&fixture, before), Vec::<String>::new());
    let before_kept = fixture.handle().request_log().len();
    unapplied(&fixture, &admin, &edit("192.0.2.0/24, 2001:db8::/32")).await?;
    assert_eq!(
        allowed_commands(&fixture, before_kept),
        [
            "no interface Wireguard0 wireguard peer peer-key-1 allow-ips 198.51.100.0 255.255.255.128"
        ]
    );
    Ok(())
}
