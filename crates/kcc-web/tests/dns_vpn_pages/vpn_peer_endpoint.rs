//! A peer edit whose endpoint the router keeps as a host name, and an endpoint that changes.
//!
//! The dialog shows the configured endpoint, which on a real router can be `host:port` with a
//! name. Submitting it unchanged sends no endpoint line, so any other change of such a peer
//! is applied; a changed endpoint is sent as the catalog's grammar takes it, an IP address
//! and a port, and a name is refused under its field with nothing sent.

use axum::{http::StatusCode, response::Response};
use kcc_i18n::keys;
use kcc_testkit::{
    FakeRouter, log_capture,
    model::{Firmware, Model, Profile},
};

use crate::{
    key,
    support::{
        outcome::TestResult,
        page::{en, form, text},
        web::{Browser, Fixture},
    },
    vpn_peer_keys::{commands_since, edit_links, field},
};

/// The peer's whole public key.
fn peer_key() -> String {
    key(1)
}

/// A router whose `Wireguard4` has one peer with `endpoint` (an address or a name) and the
/// port 51820, two allowed addresses and a keepalive.
async fn with_endpoint(endpoint: &str) -> TestResult<Fixture> {
    let router = FakeRouter::builder(Profile::new(Model::Kn1811, Firmware::V5_1)?)
        .reached_directly()
        .build()?;
    let fixture = Fixture::with_router(router).await?;
    let peer = format!("interface Wireguard4 wireguard peer {}", peer_key());
    for line in [
        "interface Wireguard4".to_owned(),
        peer.clone(),
        format!("{peer} endpoint {endpoint} 51820"),
        format!("{peer} keepalive-interval 25"),
        format!("{peer} allow-ips 192.0.2.0 255.255.255.0"),
        format!("{peer} allow-ips 198.51.100.0 255.255.255.128"),
    ] {
        assert!(fixture.handle().configure(&line), "{line}");
    }
    Ok(fixture)
}

/// The endpoint field the first peer's edit dialog of `Wireguard4` shows.
async fn shown_endpoint(fixture: &Fixture, browser: &Browser) -> TestResult<String> {
    let page = text(
        fixture
            .get("/ui/r/home/vpn/peers/Wireguard4", browser)
            .await?,
    )
    .await?;
    let link = edit_links(&page).into_iter().next().ok_or("an edit link")?;
    field(&text(fixture.get(&link, browser).await?).await?, "endpoint")
}

/// Posts the edit of the peer with `more` beside its connection and key.
async fn edit(fixture: &Fixture, browser: &Browser, more: &[(&str, &str)]) -> TestResult<Response> {
    let peer = peer_key();
    let mut pairs = vec![("tunnel", "Wireguard4"), ("peer", peer.as_str())];
    pairs.extend_from_slice(more);
    fixture
        .post("/ui/r/home/vpn/form/peer", browser, &form(&pairs))
        .await
}

/// Todo 37: an edit that leaves the endpoint as the dialog shows it sends no endpoint line,
/// whatever the endpoint is, and is applied.
///
/// The router keeps the endpoint as a host name, an IPv6 address or an IPv4 address; changing
/// only the keepalive, or only the allowed list, is done and the endpoint stays as it was.
#[tokio::test]
async fn an_unchanged_endpoint_is_not_sent_and_the_rest_of_the_edit_is_applied() -> TestResult {
    for (configured, shown) in [
        ("host-1.example", "host-1.example:51820"),
        ("2001:db8::1", "[2001:db8::1]:51820"),
        ("198.51.100.7", "198.51.100.7:51820"),
    ] {
        let fixture = with_endpoint(configured).await?;
        let operator = fixture.login("operator").await?;
        assert_eq!(
            shown_endpoint(&fixture, &operator).await?,
            shown,
            "the dialog shows the configured endpoint"
        );
        let held = "192.0.2.0/24, 198.51.100.0/25";
        for more in [
            [("endpoint", shown), ("allowed", held), ("keepalive", "30")],
            [
                ("endpoint", shown),
                ("allowed", "192.0.2.0/24, 198.51.100.0/25, 203.0.113.0/24"),
                ("keepalive", "25"),
            ],
        ] {
            let before = fixture.handle().request_log().len();
            let applied = edit(&fixture, &operator, &more).await?;
            assert_eq!(applied.status(), StatusCode::OK, "{shown}: {more:?}");
            assert!(
                text(applied)
                    .await?
                    .contains(&en(keys::WEB_KIT_DONE_UNSAVED)),
                "{shown}: {more:?}: applied"
            );
            let lines = commands_since(&fixture, before);
            assert!(
                lines.iter().all(|line| !line.contains(" endpoint ")),
                "{shown}: {more:?}: no endpoint line: {lines:?}"
            );
            assert!(
                lines.iter().any(|line| line.contains("keepalive-interval")
                    || line.contains("allow-ips 203.0.113.0")),
                "{shown}: {more:?}: the change was sent: {lines:?}"
            );
        }
        let config = fixture.handle().running_config_text();
        assert!(
            config.contains(&format!("endpoint {configured} 51820")),
            "{shown}: the endpoint is as it was: {config}"
        );
    }
    Ok(())
}

/// Todo 37: a changed endpoint is an IP address and a port, as the catalog's grammar for
/// `interface wireguard peer endpoint` takes it; a host name is refused, and nothing leaves.
///
/// The catalog types the address `IpAddress`, so a name, even the configured name with
/// another port, is refused under `endpoint` before anything is sent, and the typed value
/// is in no response header, log line, audit entry or request. An IP address and a port is
/// one endpoint line.
#[tokio::test]
async fn a_changed_endpoint_has_to_be_an_ip_address_and_a_port() -> TestResult {
    let (captured, _guard) = log_capture::start();
    let fixture = with_endpoint("host-1.example").await?;
    let operator = fixture.login("operator").await?;
    for typed in ["host-2.example:51820", "host-1.example:51821"] {
        let before = fixture.handle().request_log().len();
        let refused = edit(&fixture, &operator, &[("endpoint", typed)]).await?;
        assert_eq!(
            refused.status(),
            StatusCode::UNPROCESSABLE_ENTITY,
            "{typed}"
        );
        let headers = format!("{:?}", refused.headers());
        let body = text(refused).await?;
        assert!(body.contains(&en(keys::WEB_VPN_ERROR_ENDPOINT)), "{typed}");
        assert!(body.contains("aria-invalid=\"true\""), "{typed}");
        assert_eq!(
            commands_since(&fixture, before),
            Vec::<String>::new(),
            "{typed}: nothing sent"
        );
        let audit = format!("{:?}", fixture.audit()?);
        for (place, haystack) in [
            ("header", headers.as_str()),
            ("audit", audit.as_str()),
            ("log", captured.text().as_str()),
            ("request", &format!("{:?}", fixture.handle().request_log())),
        ] {
            assert!(!haystack.contains(typed), "{typed}: the {place} carries it");
        }
    }

    let before = fixture.handle().request_log().len();
    let applied = edit(&fixture, &operator, &[("endpoint", "198.51.100.9:51821")]).await?;
    assert_eq!(applied.status(), StatusCode::OK);
    assert!(
        text(applied)
            .await?
            .contains(&en(keys::WEB_KIT_DONE_UNSAVED))
    );
    let lines: Vec<String> = commands_since(&fixture, before)
        .into_iter()
        .filter(|line| line.contains(" endpoint "))
        .collect();
    assert_eq!(
        lines,
        [format!(
            "interface Wireguard4 wireguard peer {} endpoint 198.51.100.9 51821",
            peer_key()
        )]
    );
    Ok(())
}
