//! Revealing a WireGuard connection's private key and its peers' preshared keys on the Web
//! (todo 40).
//!
//! A role holding `RevealSecrets` on the router gets a Reveal action on the peers page; its
//! POST answers a dialog with the keys, audited, never cached and never in a URL. Without the
//! permission the page keeps `Set` and `Not set`, the control is not rendered and the POST is
//! refused. No key is in any page, header, log line, audit entry or file kcc keeps.

use core::hash::{BuildHasher as _, Hasher as _};
use std::{fs, hash::RandomState, path::Path};

use axum::http::{StatusCode, header};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use kcc_i18n::keys;
use kcc_testkit::{FakeRouter, log_capture, model::Profile};
use serde_json::{Value, json};

use crate::{
    support::{
        outcome::TestResult,
        page::{body_rows, en, form, text},
        web::Fixture,
    },
    vpn_peers_real::{INTERFACES, RC_INTERFACES},
};

/// The three WireGuard connections of the real-shape answers.
const TUNNELS: [&str; 3] = ["Wireguard0", "Wireguard1", "Wireguard2"];

/// What the dialog's `Cache-Control` says: the keys are never stored.
const NEVER_STORED: &str = "no-store, no-cache, max-age=0";

/// A WireGuard-shaped key: 44 characters of Base64 over random bytes made at run time.
fn random_key() -> String {
    let bytes: Vec<u8> = (0_u8..4)
        .flat_map(|round| {
            let mut hasher = RandomState::new().build_hasher();
            hasher.write_u8(round);
            hasher.finish().to_le_bytes()
        })
        .collect();
    STANDARD.encode(bytes)
}

/// The keys planted for one connection.
struct Keys {
    /// Its private key.
    private: String,
    /// The preshared key of its peer.
    preshared: String,
    /// The public key of its peer.
    peer: String,
}

impl Keys {
    /// Three fresh random keys.
    fn new() -> Self {
        Self {
            private: random_key(),
            preshared: random_key(),
            peer: random_key(),
        }
    }
}

/// The keys planted in the router's answers, one set per connection.
struct Planted {
    /// The keys of `Wireguard0`, `Wireguard1` and `Wireguard2`.
    tunnels: [Keys; 3],
}

impl Planted {
    /// Fresh random keys for every connection.
    fn new() -> Self {
        Self {
            tunnels: [Keys::new(), Keys::new(), Keys::new()],
        }
    }

    /// The private and preshared keys of every connection.
    fn secrets(&self) -> Vec<&str> {
        self.tunnels
            .iter()
            .flat_map(|keys| [keys.private.as_str(), keys.preshared.as_str()])
            .collect()
    }

    /// The real answers with every key planted and `change` applied to the configuration.
    fn router_with(&self, change: impl FnOnce(&mut Value)) -> TestResult<FakeRouter> {
        let mut shown: Value = serde_json::from_str(INTERFACES)?;
        let whole: Value = serde_json::from_str(RC_INTERFACES)?;
        let mut configured = whole.get("interface").cloned().ok_or("no interface node")?;
        for (tunnel, keys) in TUNNELS.iter().zip(&self.tunnels) {
            for (answer, member) in [(&mut shown, "public-key"), (&mut configured, "key")] {
                let peer = answer
                    .pointer_mut(&format!("/{tunnel}/wireguard/peer/0"))
                    .and_then(Value::as_object_mut)
                    .ok_or("a peer")?;
                drop(peer.insert(member.to_owned(), json!(keys.peer)));
            }
            let members = configured
                .pointer_mut(&format!("/{tunnel}/wireguard"))
                .and_then(Value::as_object_mut)
                .ok_or("a tunnel")?;
            drop(members.insert("private-key".to_owned(), json!(keys.private)));
            let peer = configured
                .pointer_mut(&format!("/{tunnel}/wireguard/peer/0"))
                .and_then(Value::as_object_mut)
                .ok_or("a configured peer")?;
            drop(peer.insert("preshared-key".to_owned(), json!(keys.preshared)));
        }
        change(&mut configured);
        Ok(FakeRouter::builder(Profile::default())
            .show_fixture("interface", shown)
            .rc_fixture("/interface", configured)
            .build()?)
    }
}

/// The address of the Reveal POST of `tunnel`.
fn reveal(tunnel: &str) -> String {
    format!("/ui/r/home/vpn/peers/{tunnel}/reveal")
}

/// The address of the peers page of `tunnel`.
fn page(tunnel: &str) -> String {
    format!("/ui/r/home/vpn/peers/{tunnel}")
}

/// Every file below `directory`, as text.
fn files(directory: &Path) -> TestResult<Vec<String>> {
    let mut found = Vec::new();
    for entry in fs::read_dir(directory)? {
        let path = entry?.path();
        if path.is_dir() {
            found.extend(files(&path)?);
        } else {
            found.push(String::from_utf8_lossy(&fs::read(&path)?).into_owned());
        }
    }
    Ok(found)
}

/// Todo 40: a viewer and an operator, who lack `RevealSecrets`, never get a key.
///
/// The peers page of every connection keeps `Set` for the preshared key and has no Reveal
/// control; the Reveal POST is refused with 403 and audited as forbidden; no page, header,
/// log line, audit entry or file holds a planted key.
#[tokio::test]
async fn a_role_without_reveal_secrets_never_gets_a_key() -> TestResult {
    let planted = Planted::new();
    let (captured, _guard) = log_capture::start();
    let fixture = Fixture::with_router(planted.router_with(|_configured| {})?).await?;
    let mut seen = Vec::new();
    for role in ["viewer", "operator"] {
        let browser = fixture.login(role).await?;
        for tunnel in TUNNELS {
            let body = text(fixture.get(&page(tunnel), &browser).await?).await?;
            assert!(
                !body.contains(&reveal(tunnel)),
                "{role} {tunnel}: no Reveal control"
            );
            let rows = body_rows(&body);
            let cell = rows.first().and_then(|row| row.get(8));
            assert_eq!(
                cell.map(|text| text.trim()),
                Some(en(keys::WEB_VPN_SECRET_SET).as_str()),
                "{role} {tunnel}: the preshared key reads Set"
            );
            seen.push(body);
        }
        let refused = fixture
            .post_form(&reveal("Wireguard0"), &browser, &[])
            .await?;
        assert_eq!(refused.status(), StatusCode::FORBIDDEN, "{role}");
        seen.push(format!("{:?}", refused.headers()));
        seen.push(text(refused).await?);
    }
    assert_eq!(
        fixture.outcomes("web.wireguard_reveal")?,
        ["forbidden", "forbidden"],
        "each refusal is audited"
    );
    seen.push(format!("{:?}", fixture.audit()?));
    seen.push(captured.text());
    seen.extend(files(&fixture.state_dir())?);
    for secret in planted.secrets() {
        for (index, place) in seen.iter().enumerate() {
            assert!(!place.contains(secret), "place {index} holds a key");
        }
    }
    Ok(())
}

/// Todo 40: an administrator reveals the keys of one connection with a POST, and they are
/// shown nowhere else.
///
/// The peers page offers the control but still shows `Set`; the POST answers 200 with the
/// private key, the peer's public key and its preshared key, `Cache-Control` says they are
/// never stored, and no header, URL, log line, audit entry or saved file holds a key. The
/// page after the reveal is as before, the dialog holds no other connection's key, and one
/// audit entry records the reveal for the router and the connection.
#[tokio::test]
async fn an_administrator_reveals_the_keys_and_they_appear_nowhere_else() -> TestResult {
    let planted = Planted::new();
    let (captured, _guard) = log_capture::start();
    let fixture = Fixture::with_router(planted.router_with(|_configured| {})?).await?;
    let admin = fixture.login("admin").await?;

    let before = text(fixture.get(&page("Wireguard0"), &admin).await?).await?;
    assert!(
        before.contains(&format!("hx-post=\"{}\"", reveal("Wireguard0"))),
        "the control posts to the Reveal address: {before}"
    );
    let rows = body_rows(&before);
    assert_eq!(
        rows.first()
            .and_then(|row| row.get(8))
            .map(|text| text.trim()),
        Some(en(keys::WEB_VPN_SECRET_SET).as_str()),
        "the page without the Reveal POST shows Set"
    );

    let revealed = fixture
        .post_form(&reveal("Wireguard0"), &admin, &[])
        .await?;
    assert_eq!(revealed.status(), StatusCode::OK);
    assert_eq!(
        revealed
            .headers()
            .get(header::CACHE_CONTROL)
            .and_then(|value| value.to_str().ok()),
        Some(NEVER_STORED),
        "the dialog is never stored"
    );
    let headers = format!("{:?}", revealed.headers());
    let dialog = text(revealed).await?;
    let [zero, one, two] = &planted.tunnels;
    assert!(dialog.contains(&zero.private), "the private key");
    assert!(dialog.contains(&zero.preshared), "the preshared key");
    assert!(dialog.contains(&zero.peer), "next to its peer");
    for key in [&one.private, &one.preshared, &two.private, &two.preshared] {
        assert!(!dialog.contains(key.as_str()), "another connection's key");
    }

    let after = text(fixture.get(&page("Wireguard0"), &admin).await?).await?;
    assert_eq!(
        body_rows(&after),
        body_rows(&before),
        "the page is as before"
    );
    let outside = [
        before,
        after,
        headers,
        reveal("Wireguard0"),
        format!("{:?}", fixture.audit()?),
        captured.text(),
    ];
    for secret in planted.secrets() {
        for (index, place) in outside.iter().enumerate() {
            assert!(!place.contains(secret), "place {index} holds a key");
        }
        for (index, file) in files(&fixture.state_dir())?.iter().enumerate() {
            assert!(!file.contains(secret), "file {index} holds a key");
        }
    }
    let entries: Vec<_> = fixture
        .audit()?
        .into_iter()
        .filter(|entry| entry.action == "web.wireguard_reveal")
        .collect();
    assert_eq!(entries.len(), 1, "{entries:?}");
    let entry = entries.first().ok_or("an entry")?;
    assert_eq!(entry.outcome, "shown");
    assert_eq!(entry.router.as_deref(), Some("home"));
    assert_eq!(entry.target.as_deref(), Some("Wireguard0"));
    Ok(())
}

/// Todo 40: the Reveal is a POST that needs the token, the permission and the router.
///
/// A GET answers 405 and shows no key, a POST without the CSRF token 403, a role whose scope
/// is another router 403, a connection the router does not have 404; none of them audits a
/// reveal that was shown.
#[tokio::test]
async fn the_reveal_needs_a_post_the_token_the_permission_and_the_router() -> TestResult {
    let planted = Planted::new();
    let fixture = Fixture::with_router(planted.router_with(|_configured| {})?).await?;
    let admin = fixture.login("admin").await?;
    let outsider = fixture.login("outsider").await?;
    let mut answers = Vec::new();

    let got = fixture.get(&reveal("Wireguard0"), &admin).await?;
    assert_eq!(
        got.status(),
        StatusCode::METHOD_NOT_ALLOWED,
        "no GET reveal"
    );
    answers.push(text(got).await?);
    let tokenless = fixture
        .post_without_token(&reveal("Wireguard0"), &admin, &form(&[]))
        .await?;
    assert_eq!(tokenless.status(), StatusCode::FORBIDDEN, "no token");
    answers.push(text(tokenless).await?);
    let scoped = fixture
        .post_form(&reveal("Wireguard0"), &outsider, &[])
        .await?;
    assert_eq!(
        scoped.status(),
        StatusCode::FORBIDDEN,
        "another router's role"
    );
    answers.push(text(scoped).await?);
    let missing = fixture
        .post_form(&reveal("Wireguard9"), &admin, &[])
        .await?;
    assert_eq!(
        missing.status(),
        StatusCode::NOT_FOUND,
        "no such connection"
    );
    answers.push(text(missing).await?);

    assert!(
        !fixture.audited("web.wireguard_reveal", "shown")?,
        "nothing was revealed"
    );
    for secret in planted.secrets() {
        for (index, answer) in answers.iter().enumerate() {
            assert!(!answer.contains(secret), "answer {index} holds a key");
        }
    }
    Ok(())
}

/// Todo 40: a key the router does not report, a peer it lists twice and a peer without a
/// preshared key show no value.
///
/// `Wireguard0` lists its peer twice with different preshared keys, `Wireguard1` reports no
/// private key and `Wireguard2`'s peer has no preshared key: the dialogs show none of the
/// planted preshared keys, say the router does not report the private key, and read `Not
/// set` for the peer without one.
#[tokio::test]
async fn an_ambiguous_or_unreported_key_is_not_shown() -> TestResult {
    let planted = Planted::new();
    let other = random_key();
    let fixture = Fixture::with_router(planted.router_with(|configured| {
        if let Some(rows) = configured
            .pointer_mut("/Wireguard0/wireguard/peer")
            .and_then(Value::as_array_mut)
            && let Some(mut again) = rows.first().cloned()
        {
            if let Some(row) = again.as_object_mut() {
                drop(row.insert("preshared-key".to_owned(), json!(other)));
            }
            rows.push(again);
        }
        if let Some(tunnel) = configured
            .pointer_mut("/Wireguard1/wireguard")
            .and_then(Value::as_object_mut)
        {
            drop(tunnel.remove("private-key"));
        }
        if let Some(peer) = configured
            .pointer_mut("/Wireguard2/wireguard/peer/0")
            .and_then(Value::as_object_mut)
        {
            drop(peer.remove("preshared-key"));
        }
    })?)
    .await?;
    let admin = fixture.login("admin").await?;

    let twice = text(
        fixture
            .post_form(&reveal("Wireguard0"), &admin, &[])
            .await?,
    )
    .await?;
    let [zero, one, two] = &planted.tunnels;
    assert!(twice.contains(&zero.private), "its private key");
    for key in [&zero.preshared, &other] {
        assert!(!twice.contains(key.as_str()), "a peer listed twice");
    }
    assert!(
        twice.contains(&en(keys::WEB_VPN_REVEAL_UNREPORTED)),
        "the peer's key is not reported: {twice}"
    );
    let unreported = text(
        fixture
            .post_form(&reveal("Wireguard1"), &admin, &[])
            .await?,
    )
    .await?;
    assert!(
        unreported.contains(&en(keys::WEB_VPN_REVEAL_UNREPORTED)),
        "no private key: {unreported}"
    );
    assert!(!unreported.contains(&one.private), "no private key");
    let bare = text(
        fixture
            .post_form(&reveal("Wireguard2"), &admin, &[])
            .await?,
    )
    .await?;
    let rows = body_rows(&bare);
    assert_eq!(
        rows.first()
            .and_then(|row| row.get(1))
            .map(|cell| cell.trim()),
        Some(en(keys::WEB_VPN_SECRET_UNSET).as_str()),
        "a peer without a preshared key reads Not set: {bare}"
    );
    assert!(bare.contains(&two.private), "its private key");
    Ok(())
}
