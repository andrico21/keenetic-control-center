//! Importing an OpenVPN or WireGuard connection on a router that reports KeeneticOS 5.2.
//!
//! The address of the profile is a secret, and an import over a connection that exists asks for
//! the confirmation of a destructive change.

use std::process;

use axum::http::StatusCode;
use kcc_i18n::keys;
use kcc_testkit::{FakeRouter, RequestRecord, model::Profile};

use crate::support::{
    outcome::TestResult,
    page::{en, form, text},
    web::Fixture,
};

/// The tunnels tab.
const PAGE: &str = "/ui/r/home/vpn/tunnels";

/// The VPN connections page, which lists the WireGuard connections.
const CONNECTIONS: &str = "/ui/r/home/vpn";

/// Where the dialog posts.
const ADD: &str = "/ui/r/home/vpn/tunnel/add";

/// The address a profile is planted at, built at run time: a path and a query that carry what an
/// access token would.
fn address() -> String {
    format!(
        "https://profiles.example.test/p/planted-path-{pid}?token=planted-token-{pid}",
        pid = process::id()
    )
}

/// A router that reports 5.2.2, reached directly.
async fn fixture() -> TestResult<Fixture> {
    Fixture::with_router(
        FakeRouter::builder(Profile::default())
            .firmware("5.2.2", "5.02.C.2.0-1")
            .reached_directly()
            .build()?,
    )
    .await
}

/// The commands the router received after its first `before` requests; a secret-bearing line is
/// shown as a placeholder.
fn commands_since(fixture: &Fixture, before: usize) -> Vec<String> {
    fixture
        .handle()
        .request_log()
        .iter()
        .skip(before)
        .flat_map(RequestRecord::commands)
        .map(|line| line.unwrap_or("<secret-bearing line>").to_owned())
        .collect()
}

/// The form of an import of `kind` as `name` from `url`, brought up.
fn new_import<'value>(
    kind: &'value str,
    name: &'value str,
    url: &'value str,
) -> [(&'static str, &'value str); 4] {
    [("kind", kind), ("name", name), ("url", url), ("up", "on")]
}

/// A profile is imported and brought up, the connection is listed, and the address is on no page
/// and in no audit entry.
#[tokio::test]
async fn an_imported_connection_is_listed_and_its_address_is_never_shown() -> TestResult {
    let url = address();
    for (kind, name) in [("openvpn", "OpenVPN0"), ("wireguard", "Wireguard1")] {
        let fixture = fixture().await?;
        let operator = fixture.login("operator").await?;
        let dialog = text(fixture.get(ADD, &operator).await?).await?;
        assert!(
            dialog.contains("name=\"url\""),
            "{kind}: the dialog has the field"
        );
        let before = fixture.handle().request_log().len();

        let answer = fixture
            .post_form(ADD, &operator, &new_import(kind, name, &url))
            .await?;
        assert_eq!(answer.status(), StatusCode::OK, "{kind}");
        let reply = text(answer).await?;
        let sent = commands_since(&fixture, before);
        let listing = if kind == "wireguard" {
            CONNECTIONS
        } else {
            PAGE
        };
        let page = text(fixture.get(listing, &operator).await?).await?;
        let audit = format!("{:?}", fixture.audit()?);

        assert!(page.contains(name), "{kind}: listed");
        assert_eq!(
            sent.last().map(String::as_str),
            Some(format!("interface {name} up").as_str()),
            "{kind}: {sent:?}"
        );
        for shown in [&dialog, &reply, &page, &audit] {
            assert!(!shown.contains(&url), "{kind}: the address is shown");
            assert!(
                !shown.contains("planted-token"),
                "{kind}: the token is shown"
            );
        }
    }
    Ok(())
}

/// An address the planner refuses is refused with its field message before any command, and the
/// refusal does not show it.
#[tokio::test]
async fn an_address_the_planner_refuses_is_refused_with_its_message() -> TestResult {
    let fixture = fixture().await?;
    let operator = fixture.login("operator").await?;
    let before = fixture.handle().request_log().len();

    for url in [
        "ftp://profiles.example.test/p?token=planted-token",
        "https://user:planted-word@profiles.example.test/p",
        "https://profiles.example.test/p;reboot",
        "https://localhost/p",
        "",
    ] {
        let answer = fixture
            .post_form(ADD, &operator, &new_import("openvpn", "OpenVPN0", url))
            .await?;
        assert_eq!(answer.status(), StatusCode::UNPROCESSABLE_ENTITY, "{url}");
        let reply = text(answer).await?;
        assert!(reply.contains(&en(keys::WEB_VPN_TUNNEL_URL_ERROR)), "{url}");
        assert!(
            !reply.contains("planted-token") && !reply.contains("planted-word"),
            "{url}"
        );
    }
    assert_eq!(commands_since(&fixture, before), Vec::<String>::new());
    Ok(())
}

/// An import over a connection that exists needs the destructive permission and its confirmation.
///
/// A role that may only write is refused and nothing is sent; an administrator is asked first,
/// nothing is sent before the confirmation, and confirmed, the import runs.
#[tokio::test]
async fn an_import_over_an_existing_connection_asks_first_and_needs_the_destructive_permission()
-> TestResult {
    let url = address();
    let fixture = fixture().await?;
    assert!(fixture.handle().configure("interface OpenVPN0"));
    let before = fixture.handle().request_log().len();

    let operator = fixture.login("operator").await?;
    let refused = fixture
        .post(
            ADD,
            &operator,
            &form(&new_import("openvpn", "OpenVPN0", &url)),
        )
        .await?;
    let notice = text(refused).await?;
    assert!(
        notice.contains(&en(keys::ERRORS_FORBIDDEN)),
        "the operator is refused: {notice}"
    );
    assert_eq!(commands_since(&fixture, before), Vec::<String>::new());

    let admin = fixture.login("admin").await?;
    let asked = fixture
        .post(ADD, &admin, &form(&new_import("openvpn", "OpenVPN0", &url)))
        .await?;
    assert_eq!(asked.status(), StatusCode::OK);
    let dialog = text(asked).await?;
    let marker = format!(
        "data-message-key=\"{}\"",
        keys::WEB_KIT_CONFIRM_DESTRUCTIVE_TEXT.id()
    );
    assert!(dialog.contains(&marker), "the dialog: {dialog}");
    assert!(!dialog.contains(&url) && !dialog.contains("planted-token"));
    assert_eq!(commands_since(&fixture, before), Vec::<String>::new());

    let mut mistyped = new_import("openvpn", "OpenVPN0", &url).to_vec();
    mistyped.extend([("confirm", "yes"), ("confirm_name", "elsewhere")]);
    let unconfirmed = fixture.post_form(ADD, &admin, &mistyped).await?;
    assert_eq!(unconfirmed.status(), StatusCode::OK);
    assert_eq!(
        commands_since(&fixture, before),
        Vec::<String>::new(),
        "a mistyped router ID confirms nothing"
    );

    let mut confirmed = new_import("openvpn", "OpenVPN0", &url).to_vec();
    confirmed.extend([("confirm", "yes"), ("confirm_name", "home")]);
    let answer = fixture.post_form(ADD, &admin, &confirmed).await?;
    assert_eq!(answer.status(), StatusCode::OK);
    let sent = commands_since(&fixture, before);
    assert!(
        sent.iter()
            .any(|line| line.starts_with("interface OpenVPN0 openvpn import ")),
        "the import ran: {sent:?}"
    );
    Ok(())
}
