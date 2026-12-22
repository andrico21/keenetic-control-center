//! The WireGuard server on the VPN servers tab: its listen port and each client peer's routing,
//! the dialogs that change them for a role that may, and the confirmation a port change needs.

use axum::http::StatusCode;
use kcc_i18n::keys;
use kcc_testkit::{FakeRouter, model::Profile};
use serde_json::json;

use crate::support::{
    asked::{asks_first, commands_since},
    outcome::TestResult,
    page::{en, form, text},
    web::Fixture,
};

/// The servers tab.
const PAGE: &str = "/ui/r/home/vpn/servers";

/// The whole public key of the client peer, built at run time.
fn peer() -> String {
    format!("{}=", "A".repeat(43))
}

/// The pages over a router with the bound WireGuard server `Wireguard0` and one client peer.
async fn fixture() -> TestResult<Fixture> {
    let fake = FakeRouter::builder(Profile::default())
        .show_fixture(
            "interface",
            json!({"Wireguard0": {"type": "Wireguard", "wireguard": {
                "listen-port": 51_820_u16,
                "peer": [{"public-key": peer(), "enabled": true}],
            }}}),
        )
        .rc_fixture(
            "/wireguard-server",
            json!({"interface": [{"interface": "Wireguard0"}]}),
        )
        .reached_directly()
        .build()?;
    let fixture = Fixture::with_router(fake).await?;
    for line in [
        "interface Wireguard0".to_owned(),
        "interface Wireguard0 wireguard listen-port 51820".to_owned(),
        format!("interface Wireguard0 wireguard peer {}", peer()),
    ] {
        assert!(fixture.handle().configure(&line), "{line}");
    }
    Ok(fixture)
}

/// The tab shows the port and each peer's routing with the dialogs that change them to a role
/// that may change a server, and shows them without those dialogs to one that may not.
#[tokio::test]
async fn the_servers_tab_shows_the_port_and_the_routing_with_their_dialogs() -> TestResult {
    let fixture = fixture().await?;
    let admin = fixture.login("admin").await?;
    let html = text(fixture.get(PAGE, &admin).await?).await?;
    for shown in [
        format!("Wireguard0: {}", en(keys::WEB_VPN_WIREGUARD_PORT)),
        "51820".to_owned(),
        format!("Wireguard0: {}", peer()),
        en(keys::WEB_VPN_ROUTING_LOCAL),
        "vpn/form/wireguard-port?server=Wireguard0".to_owned(),
        "vpn/form/wireguard-routing?server=Wireguard0".to_owned(),
    ] {
        assert!(html.contains(&shown), "the tab misses {shown}: {html}");
    }
    let viewer = fixture.login("viewer").await?;
    let read_only = text(fixture.get(PAGE, &viewer).await?).await?;
    assert!(read_only.contains("51820"));
    assert!(!read_only.contains("vpn/form/wireguard-"), "{read_only}");
    Ok(())
}

/// A listen port change is a management change: without the confirmation nothing is sent, with
/// it the port is changed on the named server only.
#[tokio::test]
async fn a_listen_port_change_waits_for_the_confirmation() -> TestResult {
    let fixture = fixture().await?;
    let admin = fixture.login("admin").await?;
    let path = "/ui/r/home/vpn/form/wireguard-port";
    let before = fixture.handle().request_log().len();
    drop(
        asks_first(
            &fixture,
            &admin,
            (path, &[("server", "Wireguard0"), ("port", "51900")]),
        )
        .await?,
    );

    let confirmed = fixture
        .post(
            path,
            &admin,
            &form(&[
                ("server", "Wireguard0"),
                ("port", "51900"),
                ("confirm", "yes"),
            ]),
        )
        .await?;
    assert_eq!(confirmed.status(), StatusCode::OK);
    assert_eq!(
        commands_since(&fixture, before)
            .into_iter()
            .filter(|line| line.contains("listen-port"))
            .collect::<Vec<_>>(),
        ["interface Wireguard0 wireguard listen-port 51900"]
    );
    Ok(())
}

/// A port outside 1 to 65535 and a server the router does not list send nothing.
#[tokio::test]
async fn a_bad_port_or_an_unlisted_server_sends_nothing() -> TestResult {
    let fixture = fixture().await?;
    let admin = fixture.login("admin").await?;
    let before = fixture.handle().request_log().len();
    for pairs in [
        [("server", "Wireguard0"), ("port", "0")],
        [("server", "Wireguard0"), ("port", "70000")],
        [("server", "Wireguard9"), ("port", "51900")],
    ] {
        let mut sent = pairs.to_vec();
        sent.push(("confirm", "yes"));
        drop(
            fixture
                .post("/ui/r/home/vpn/form/wireguard-port", &admin, &form(&sent))
                .await?,
        );
    }
    assert_eq!(commands_since(&fixture, before), Vec::<String>::new());
    Ok(())
}
