//! The RCI console reads a configuration subtree (`show rc`, `show sc`) as a read, masked for a
//! role without `RevealSecrets`; an action path or a malformed one sends nothing.

use axum::http::StatusCode;
use kcc_testkit::{FakeRouter, FaultInjection, model::Profile};
use serde_json::json;

use crate::support::{
    outcome::TestResult,
    page::{form, html, text},
    web::Fixture,
};

/// A private key, a preshared key and an `ns3` password built at run time.
fn plants() -> [String; 3] {
    [("Kk", 1_u8), ("Pp", 2), ("Nn", 3)].map(|(pair, index)| format!("{}{index}", pair.repeat(16)))
}

/// A router whose configuration answer holds the `plants`.
async fn configured(plants: &[String; 3]) -> TestResult<Fixture> {
    let [private, preshared, ns3] = plants;
    let faults = FaultInjection::default()
        .rc_override(
            "/interface/Wireguard0",
            json!({"wireguard": {
                "private-key": private,
                "peer": {"host-1": {"preshared-key": preshared}}}}),
        )
        .rc_override(
            "/interface/PPPoE0",
            json!({"authentication": {"password": {"ns3": ns3}}}),
        );
    let router = FakeRouter::builder(Profile::default())
        .faults(faults)
        .build()?;
    Fixture::with_router(router).await
}

/// A configuration read of the console, as a role that holds raw RCI and does not reveal
/// secrets sends it.
async fn send(fixture: &Fixture, user: &str, path: &str) -> TestResult<(StatusCode, String)> {
    let browser = fixture.login(user).await?;
    let reply = fixture
        .post(
            "/ui/r/home/console/rci/send",
            &browser,
            &form(&[("method", "GET"), ("path", path), ("body", "")]),
        )
        .await?;
    let status = reply.status();
    Ok((status, text(reply).await?))
}

/// A subtree reads, and a role without `RevealSecrets` sees every secret masked.
#[tokio::test]
async fn the_console_reads_a_subtree_and_masks_it() -> TestResult {
    let plants = plants();
    let fixture = configured(&plants).await?;
    let (status, page) = send(&fixture, "rawdes", "show rc interface").await?;
    assert_eq!(status, StatusCode::OK, "{page}");
    assert!(page.contains(&html("\"interface\"")), "{page}");
    assert!(page.contains("********"), "masked: {page}");
    for plant in &plants {
        assert!(!page.contains(plant.as_str()), "leaks {plant}: {page}");
    }
    Ok(())
}

/// An action path, a `no` form and an unknown word are refused and the router sees nothing.
#[tokio::test]
async fn the_console_refuses_an_action_path_unsent() -> TestResult {
    let fixture = configured(&plants()).await?;
    let (status, _page) = send(&fixture, "admin", "show rc ip http").await?;
    assert_eq!(status, StatusCode::OK, "a configuration path reads");
    let before = fixture.handle().request_count();
    for path in [
        "show rc tools ping",
        "show rc erase",
        "show rc system reboot",
        "show rc no ip http",
        "show rc ip nonesuch",
    ] {
        let (refused, _body) = send(&fixture, "admin", path).await?;
        assert_eq!(refused, StatusCode::UNPROCESSABLE_ENTITY, "{path}");
    }
    assert_eq!(
        fixture.handle().request_count(),
        before,
        "something was sent"
    );
    Ok(())
}
