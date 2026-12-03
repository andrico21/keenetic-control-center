//! The interfaces page.
//!
//! What each role sees, a description read back with the unsaved badge, a value refused
//! before anything is sent and a router refusal in the router's own words.

use axum::http::StatusCode;
use kcc_i18n::{keys, locale::Locale};
use kcc_testkit::{FakeRouter, model::Profile};
use serde_json::{Value, json};

use crate::{
    interface,
    support::{
        outcome::TestResult,
        page::{form, header_text, said, text},
        web::{Fixture, ROUTER},
    },
};

/// The page under test.
const PAGE: &str = "/ui/r/home/network";

/// The Disable button of `Bridge0`.
pub(crate) const DISABLE_BRIDGE: &str =
    "hx-post=\"/ui/r/home/network/state?name=Bridge0&#38;state=down\"";

#[tokio::test]
async fn each_role_sees_the_interfaces_and_only_its_controls() -> TestResult {
    let fixture = Fixture::new().await?;
    for (account, disables) in [("viewer", false), ("operator", true), ("admin", true)] {
        let browser = fixture.login(account).await?;
        let response = fixture.get(PAGE, &browser).await?;
        assert_eq!(response.status(), StatusCode::OK, "{account}");
        let page = text(response).await?;
        for shown in [
            said(Locale::En, keys::WEB_NETWORK_TITLE),
            "<span class=\"mono\">Bridge0</span>".to_owned(),
            "<span class=\"mono\">GigabitEthernet0/0</span>".to_owned(),
            "192.0.2.1/24".to_owned(),
            "href=\"/ui/r/home/internet\"".to_owned(),
            "aria-current=\"page\">".to_owned(),
            "hx-get=\"/ui/r/home/network/detail?name=Bridge0\"".to_owned(),
            "id=\"page-outcome\"".to_owned(),
            "<option value=\"home\" selected>".to_owned(),
        ] {
            assert!(page.contains(&shown), "{account} misses {shown}");
        }
        assert_eq!(page.contains(DISABLE_BRIDGE), disables, "{account} disable");
    }
    let viewer = fixture.login("viewer").await?;
    let refused = fixture
        .post(
            "/ui/r/home/network/state?name=Bridge0&state=up",
            &viewer,
            "",
        )
        .await?;
    assert_eq!(refused.status(), StatusCode::FORBIDDEN, "the route checks");
    let dialog = fixture
        .get("/ui/r/home/network/description?name=Bridge0", &viewer)
        .await?;
    assert_eq!(dialog.status(), StatusCode::FORBIDDEN, "no dialog either");
    let missing = fixture.get("/ui/r/cottage/network", &viewer).await?;
    assert_eq!(missing.status(), StatusCode::NOT_FOUND, "unknown router");
    let sorted = text(
        fixture
            .get(&format!("{PAGE}?q=bridge&sort=type&dir=desc"), &viewer)
            .await?,
    )
    .await?;
    assert!(
        sorted.contains(">Bridge0</span>"),
        "the filter keeps Bridge0"
    );
    assert!(
        !sorted.contains(">GigabitEthernet0/0</span>"),
        "and drops the rest: {sorted}"
    );
    assert!(
        sorted.contains("aria-sort=\"descending\"><a class=\"sort\" href=\"/ui/r/home/network?q=bridge&#38;sort=type&#38;dir=asc\""),
        "the sort keeps the filter"
    );
    let ukrainian = fixture.login("ukrainian").await?;
    let localized = text(fixture.get(PAGE, &ukrainian).await?).await?;
    assert!(
        localized.contains(&said(Locale::Uk, keys::WEB_NETWORK_TITLE)),
        "the account's language"
    );
    Ok(())
}

#[tokio::test]
async fn a_description_is_read_back_with_the_unsaved_badge() -> TestResult {
    let fixture = Fixture::new().await?;
    let operator = fixture.login("operator").await?;
    let path = "/ui/r/home/network/description?name=Bridge0";
    let dialog = fixture.get(path, &operator).await?;
    assert_eq!(dialog.status(), StatusCode::OK, "dialog");
    let shown = text(dialog).await?;
    assert!(
        shown.contains("value=\"Home network\""),
        "the dialog starts from the current value: {shown}"
    );
    let wanted = "Upstairs LAN";
    let response = fixture
        .post(path, &operator, &form(&[("value", wanted)]))
        .await?;
    assert_eq!(response.status(), StatusCode::OK, "applied");
    assert_eq!(
        header_text(&response, "hx-trigger").as_deref(),
        Some("kcc:dialog-close"),
        "the dialog closes"
    );
    let body = text(response).await?;
    for expected in [
        said(Locale::En, keys::WEB_KIT_DONE_UNSAVED),
        "id=\"unsaved-badge\" hx-swap-oob=\"true\"".to_owned(),
        "id=\"net-region\" hx-swap-oob=\"true\"".to_owned(),
        format!("<span class=\"net-table__note\">{wanted}</span>"),
    ] {
        assert!(body.contains(&expected), "missing {expected} in {body}");
    }
    let read_back = interface(&fixture, "Bridge0").await?;
    assert_eq!(
        read_back
            .get("description")
            .and_then(|value| value.as_str()),
        Some(wanted),
        "the router has it"
    );
    assert_eq!(fixture.backups()?, 1, "one pre-change backup");
    let audit = fixture.audit()?;
    assert!(
        audit
            .iter()
            .any(|entry| entry.action == "web.interface_description"
                && entry.outcome == "success"
                && entry.router.as_deref() == Some(ROUTER)),
        "audited"
    );
    assert!(
        audit.iter().any(|entry| entry.action == "router.change_cli"
            && entry.target.as_deref() == Some("interface description")),
        "the change workflow's own entry"
    );
    assert!(
        audit
            .iter()
            .all(|entry| !entry.params_redacted.to_string().contains(wanted)),
        "field names only"
    );
    Ok(())
}

#[tokio::test]
async fn an_invalid_description_is_refused_before_anything_is_sent() -> TestResult {
    let fixture = Fixture::new().await?;
    let operator = fixture.login("operator").await?;
    drop(fixture.get(PAGE, &operator).await?);
    let before = fixture.handle().request_count();
    let long = "x".repeat(129);
    let response = fixture
        .post(
            "/ui/r/home/network/description?name=Bridge0",
            &operator,
            &form(&[("value", &long)]),
        )
        .await?;
    assert_eq!(
        response.status(),
        StatusCode::UNPROCESSABLE_ENTITY,
        "field error"
    );
    assert_eq!(
        header_text(&response, "hx-retarget").as_deref(),
        Some("#dialog-content"),
        "back into the dialog"
    );
    let body = text(response).await?;
    let rule = said(Locale::En, keys::WEB_SYSTEM_DESCRIPTION_ERROR);
    assert!(
        body.contains(&format!(
            "<p class=\"field__error\" id=\"net-value-error\">{rule}</p>"
        )),
        "the server's message: {body}"
    );
    assert!(
        body.contains(&format!(
            "required maxlength=\"128\" data-kcc-invalid=\"{rule}\""
        )),
        "the same rule for the browser's check"
    );
    assert!(body.contains(&format!("value=\"{long}\"")), "as typed");
    assert_eq!(fixture.handle().request_count(), before, "nothing sent");
    assert!(
        fixture
            .audit()?
            .iter()
            .any(|entry| entry.action == "web.interface_description"
                && entry.outcome == "validation_failed"),
        "audited"
    );
    Ok(())
}

/// The real-shape `show interface` fixture.
const SHOWN: &str =
    include_str!("../../../kcc-testkit/fixtures/KN-1811/real-5.1.10/show-interface.json");

/// Stack review S1 and todo 37: no interface page and no explorer read shows a secret-named
/// member of `show interface`, and the WireGuard public keys are shown whole.
///
/// Key-like values planted as the public key of the router's own `wireguard` member and of
/// its peer are on the peers page of a viewer and of an administrator and in the viewer's
/// explorer answer, who holds no `RevealSecrets`; secret values under `private-key`,
/// `preshared-key`, `psk`, `secret`, `token` and `obfs-key` of both appear in no page (the
/// interfaces list, the connection's drawer, the VPN pages) and in no explorer answer.
#[tokio::test]
async fn interface_pages_show_the_public_keys_and_no_secret_named_member() -> TestResult {
    let (router_key, peer_key) = (
        format!("{}=", "+rt9".repeat(10)),
        format!("{}=", "+pr9".repeat(10)),
    );
    let names = [
        "private-key",
        "preshared-key",
        "psk",
        "secret",
        "token",
        "obfs-key",
    ];
    let secrets: Vec<String> = names
        .iter()
        .map(|name| format!("PLANTED-{name}-VALUE"))
        .collect();
    let mut shown: Value = serde_json::from_str(SHOWN)?;
    for (pointer, key) in [
        ("/Wireguard0/wireguard", &router_key),
        ("/Wireguard0/wireguard/peer/0", &peer_key),
    ] {
        let members = shown
            .pointer_mut(pointer)
            .and_then(Value::as_object_mut)
            .ok_or("a holder of keys")?;
        drop(members.insert("public-key".to_owned(), json!(key)));
        for (name, secret) in names.iter().zip(&secrets) {
            drop(members.insert((*name).to_owned(), json!(secret)));
        }
    }
    let router = FakeRouter::builder(Profile::default())
        .show_fixture("interface", shown)
        .build()?;
    let fixture = Fixture::with_router(router).await?;
    let mut pages = Vec::new();
    for account in ["viewer", "admin"] {
        let browser = fixture.login(account).await?;
        for path in [
            "/ui/r/home/network",
            "/ui/r/home/network/detail?name=Wireguard0",
            "/ui/r/home/vpn",
            "/ui/r/home/vpn/peers/Wireguard0",
        ] {
            let response = fixture.get(path, &browser).await?;
            assert_eq!(response.status(), StatusCode::OK, "{account} {path}");
            pages.push(format!("{account} {path}: {}", text(response).await?));
        }
    }
    let viewer = fixture.login("viewer").await?;
    let explorer = fixture
        .post(
            "/ui/r/home/explorer/execute",
            &viewer,
            &form(&[("path", "show interface")]),
        )
        .await?;
    pages.push(format!("explorer: {}", text(explorer).await?));

    for page in &pages {
        for secret in &secrets {
            assert!(!page.contains(secret.as_str()), "{secret} leaks: {page}");
        }
    }
    let keyed =
        |page: &&String| page.contains("/vpn/peers/Wireguard0:") || page.starts_with("explorer");
    let mut keyed_pages = 0_usize;
    for page in pages.iter().filter(keyed) {
        for key in [&router_key, &peer_key] {
            assert!(page.contains(key.as_str()), "{key} is not shown: {page}");
        }
        keyed_pages = keyed_pages.saturating_add(1);
    }
    assert_eq!(
        keyed_pages, 3,
        "the peers page of both roles and the explorer"
    );
    Ok(())
}
