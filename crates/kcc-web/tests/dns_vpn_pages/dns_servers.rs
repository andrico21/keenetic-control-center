//! Remove server on the DNS servers tab.
//!
//! The row's Remove opens a confirmation that asks for the server typed back; the removal
//! runs through the change workflow and is verified by the server's key; a viewer sees no
//! Remove and is refused.

use axum::http::StatusCode;
use kcc_i18n::{keys, locale::Locale};
use kcc_testkit::FaultInjection;
use url::form_urlencoded;

use crate::support::{
    outcome::TestResult,
    page::{en_with, form, html, said, text},
    web::Fixture,
};

/// The servers tab under test.
const PAGE: &str = "/ui/r/home/dns";

/// A DNS-over-HTTPS server the router holds, as a real 5.1.10 router keeps such a write.
const DOH: &str = "dns-proxy https upstream https://doh-1.example.invalid/dns-query dnsm";

/// The removal address of the seed plain server, as the page writes it.
const SEED: &str = "/ui/r/home/dns/server/remove?protocol=plain&server=192.0.2.53";

/// The removal address of [`DOH`].
const DOH_REMOVE: &str = "/ui/r/home/dns/server/remove?protocol=https&server=https%3A%2F%2Fdoh-1.example.invalid%2Fdns-query";

/// The plain server every test starts with.
const PLAIN: &str = "ip name-server 192.0.2.53";

/// The confirmation's answer typing `typed` for `object`.
fn typed(object: &str, typed: &str) -> String {
    form(&[
        ("object", object),
        ("confirm", "yes"),
        ("confirm_name", typed),
    ])
}

/// Todo 25: an operator sees Remove on each row, the dialog asks for the server, and the
/// removal applies, is verified by the server's key and is audited.
#[tokio::test]
async fn an_operator_removes_a_doh_and_a_plain_server_after_typing_them() -> TestResult {
    let fixture = Fixture::new().await?;
    assert!(fixture.handle().configure(DOH));
    assert!(fixture.handle().configure(PLAIN));
    let operator = fixture.login("operator").await?;
    let page = text(fixture.get(PAGE, &operator).await?).await?;
    for href in [SEED, DOH_REMOVE] {
        assert!(
            page.contains(&format!("hx-get=\"{}\"", html(href))),
            "{href} in {page}"
        );
    }
    let dialog = fixture.get(DOH_REMOVE, &operator).await?;
    assert_eq!(dialog.status(), StatusCode::OK);
    let asked = text(dialog).await?;
    let title = en_with(
        keys::WEB_DNS_SERVER_REMOVE_TITLE,
        &[("name", "https://doh-1.example.invalid/dns-query")],
    );
    assert!(asked.contains(&title), "{asked}");
    assert!(
        asked.contains(&format!("hx-post=\"{}\"", html(DOH_REMOVE))),
        "{asked}"
    );

    let url = "https://doh-1.example.invalid/dns-query";
    for (address, object) in [(DOH_REMOVE, url), (SEED, "192.0.2.53")] {
        let response = fixture
            .post(address, &operator, &typed(object, object))
            .await?;
        assert_eq!(response.status(), StatusCode::OK, "{object}");
        let body = text(response).await?;
        assert!(
            body.contains(&said(Locale::En, keys::WEB_KIT_DONE_UNSAVED)),
            "{object}: {body}"
        );
        assert!(
            !body.contains(&format!("<code>{}</code>", html(object))),
            "{body}"
        );
    }
    let running = fixture.handle().running_config_text();
    assert!(!running.contains("https upstream"), "{running}");
    assert!(!running.contains("ip name-server 192.0.2.53"), "{running}");
    let sent: Vec<String> = fixture
        .handle()
        .request_log()
        .iter()
        .filter_map(|record| record.command().map(str::to_owned))
        .collect();
    for line in [
        "no dns-proxy https upstream https://doh-1.example.invalid/dns-query",
        "no ip name-server 192.0.2.53",
    ] {
        assert!(sent.iter().any(|found| found == line), "{line}: {sent:?}");
    }
    assert_eq!(
        fixture.outcomes("web.dns_server_remove")?,
        ["success", "success"]
    );
    Ok(())
}

/// Todo 25: a mistyped server is asked again (422) and nothing is sent; a row the router
/// does not list, or a typed object that is not the row's server, is 404.
#[tokio::test]
async fn a_mistyped_or_unknown_server_is_not_removed() -> TestResult {
    let fixture = Fixture::new().await?;
    assert!(fixture.handle().configure(PLAIN));
    let operator = fixture.login("operator").await?;
    drop(fixture.get(PAGE, &operator).await?);
    let mistyped = fixture
        .post(SEED, &operator, &typed("192.0.2.53", "192.0.2.5"))
        .await?;
    assert_eq!(mistyped.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let body = text(mistyped).await?;
    assert!(
        body.contains(&said(Locale::En, keys::WEB_ADMIN_ERROR_CONFIRM)),
        "{body}"
    );
    let unknown = "/ui/r/home/dns/server/remove?protocol=plain&server=192.0.2.54";
    for (address, object) in [(unknown, "192.0.2.54"), (SEED, "192.0.2.54")] {
        let response = fixture
            .post(address, &operator, &typed(object, object))
            .await?;
        assert_eq!(response.status(), StatusCode::NOT_FOUND, "{address}");
    }
    let malformed = fixture
        .get(
            "/ui/r/home/dns/server/remove?protocol=udp&server=192.0.2.53",
            &operator,
        )
        .await?;
    assert_eq!(malformed.status(), StatusCode::NOT_FOUND);
    assert!(
        fixture.handle().request_log().iter().all(|record| record
            .commands()
            .flatten()
            .all(|line| !line.starts_with("no "))),
        "nothing removed"
    );
    assert!(
        fixture
            .handle()
            .running_config_text()
            .contains("ip name-server 192.0.2.53")
    );
    Ok(())
}

/// Todo 25: a viewer sees the servers without Remove, and its dialog and removal are
/// refused.
#[tokio::test]
async fn a_viewer_cannot_remove_a_server() -> TestResult {
    let fixture = Fixture::new().await?;
    assert!(fixture.handle().configure(PLAIN));
    let viewer = fixture.login("viewer").await?;
    let page = text(fixture.get(PAGE, &viewer).await?).await?;
    assert!(page.contains("192.0.2.53"), "{page}");
    assert!(!page.contains("dns/server/remove"), "{page}");
    assert_eq!(
        fixture.get(SEED, &viewer).await?.status(),
        StatusCode::FORBIDDEN
    );
    let refused = fixture
        .post(SEED, &viewer, &typed("192.0.2.53", "192.0.2.53"))
        .await?;
    assert_eq!(refused.status(), StatusCode::FORBIDDEN);
    assert!(
        fixture
            .handle()
            .running_config_text()
            .contains("ip name-server 192.0.2.53")
    );
    Ok(())
}

/// Todo 25: a removal the router acknowledges but does not apply is reported as not
/// applied, naming the server's rows.
#[tokio::test]
async fn a_server_the_router_keeps_is_reported_not_removed() -> TestResult {
    let fixture = Fixture::with_faults(FaultInjection::default().silent_noop_path("parse")).await?;
    assert!(fixture.handle().configure(PLAIN));
    let operator = fixture.login("operator").await?;
    let response = fixture
        .post(SEED, &operator, &typed("192.0.2.53", "192.0.2.53"))
        .await?;
    let body = text(response).await?;
    let failed = en_with(
        keys::WEB_KIT_VERIFICATION_FAILED,
        &[("field", "show/rc/ip/name-server")],
    );
    assert!(body.contains(&failed), "{body}");
    assert!(!body.contains(&said(Locale::En, keys::WEB_KIT_DONE_UNSAVED)));
    assert_eq!(
        fixture.outcomes("web.dns_server_remove")?,
        ["verification_failed"]
    );
    Ok(())
}

/// Todo 25: a server name the router holds with markup is shown escaped on the page and in
/// the confirmation.
#[tokio::test]
async fn a_server_with_markup_is_escaped() -> TestResult {
    let fixture = Fixture::new().await?;
    let planted = "https://doh.example.invalid/<script>alert(25)</script>";
    assert!(
        fixture
            .handle()
            .configure(&format!("dns-proxy https upstream {planted}"))
    );
    let operator = fixture.login("operator").await?;
    let page = text(fixture.get(PAGE, &operator).await?).await?;
    let address = format!(
        "/ui/r/home/dns/server/remove?protocol=https&server={}",
        form_urlencoded::byte_serialize(planted.as_bytes()).collect::<String>()
    );
    let dialog = text(fixture.get(&address, &operator).await?).await?;
    for shown in [&page, &dialog] {
        assert!(!shown.contains("<script>alert(25)"), "{shown}");
        assert!(shown.contains(&html(planted)), "{shown}");
    }
    Ok(())
}
