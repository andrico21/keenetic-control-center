//! The `Diagnostics` permission on the diagnostics, capture and cable pages.
//!
//! Starting a ping or traceroute, setting, starting or resetting a capture and testing a cable
//! are refused (403, audited, nothing sent) for a role without the permission, however much
//! else it holds; reading the pages needs only `Read`.

use axum::http::StatusCode;
use kcc_i18n::keys;

use crate::support::{
    outcome::TestResult,
    page::{en, form, text},
    web::{Browser, Fixture},
};

/// The diagnostics page.
const PAGE: &str = "/ui/r/home/system/diagnostics";

/// The capture page.
const CAPTURE: &str = "/ui/r/home/system/capture";

/// The cable page.
const CABLE: &str = "/ui/r/home/system/cable";

/// The confirmation of a destructive change: the router name typed.
const CONFIRMED: [(&str, &str); 2] = [("confirm", "yes"), ("confirm_name", "home")];

/// The fields of a valid capture rule on `Bridge0`.
fn rule() -> Vec<(&'static str, &'static str)> {
    vec![
        ("name", "Bridge0"),
        ("timeout_ms", "60000"),
        ("frame_bytes", "1500"),
    ]
}

/// Every CLI line the router was sent.
fn sent(fixture: &Fixture) -> Vec<String> {
    fixture
        .handle()
        .request_log()
        .iter()
        .flat_map(|record| record.commands().flatten().map(str::to_owned))
        .collect()
}

/// Starts a ping as `browser` and returns the job's stream endpoint.
async fn ping(fixture: &Fixture, browser: &Browser) -> TestResult<String> {
    let fields = [("tool", "ping"), ("host", "192.0.2.1"), ("count", "3")];
    let panel = text(fixture.post(PAGE, browser, &form(&fields)).await?).await?;
    panel
        .split_once("sse-connect=\"")
        .and_then(|(_, tail)| tail.split_once('"'))
        .map(|(value, _)| value.to_owned())
        .ok_or_else(|| "no job stream".into())
}

/// Only a role holding `Diagnostics` starts a diagnostic.
///
/// A role that only reads, and a custom role that holds `Write` but not `Diagnostics`, are
/// refused (403, audited, nothing sent to the router) and see no form; `Read` plus
/// `Diagnostics` is enough, and the built-in operator and administrator start one.
#[tokio::test]
async fn only_a_role_holding_diagnostics_starts_a_diagnostic() -> TestResult {
    let fixture = Fixture::new().await?;
    let fields = form(&[("tool", "ping"), ("host", "192.0.2.1"), ("count", "3")]);
    for account in ["viewer", "writer"] {
        let browser = fixture.login(account).await?;
        let refused = fixture.post(PAGE, &browser, &fields).await?;
        assert_eq!(refused.status(), StatusCode::FORBIDDEN, "{account} start");
        let page = text(fixture.get(PAGE, &browser).await?).await?;
        assert!(
            page.contains(&en(keys::WEB_SYSTEM_DIAG_NO_PERMISSION)),
            "{account} is told why there is no form"
        );
        assert!(!page.contains("diagnostics-form"), "{account} sees a form");
    }
    assert!(
        fixture.audited("web.diagnostics_ping", "forbidden")?,
        "the refusal is audited"
    );
    assert!(
        fixture
            .handle()
            .request_log()
            .iter()
            .all(|record| !record.path().starts_with("/rci/tools/")),
        "a refused start sends nothing"
    );
    for account in ["diagnostician", "operator", "admin"] {
        let browser = fixture.login(account).await?;
        let page = text(fixture.get(PAGE, &browser).await?).await?;
        assert!(page.contains("diagnostics-form"), "{account} sees the form");
        let stream = ping(&fixture, &browser).await?;
        assert!(!stream.is_empty(), "{account} started a job");
    }
    Ok(())
}

/// The cable test and the capture need the diagnostics permission.
///
/// `Read` plus `Diagnostics` runs the cable test (with the confirmation), a custom role that
/// holds `Write` without `Diagnostics` is refused, and a capture needs
/// `Destructive` besides `Diagnostics`, so `Read` plus `Diagnostics` alone, and `Read` plus
/// `Destructive` without `Diagnostics`, are refused there.
#[tokio::test]
async fn the_cable_test_and_the_capture_need_the_diagnostics_permission() -> TestResult {
    let fixture = Fixture::new().await?;
    assert!(
        fixture
            .handle()
            .configure("monitor capture interface Bridge0 timeout 5000")
    );
    let cable = format!("{CABLE}/test?name=GigabitEthernet0/1");
    let writer = fixture.login("writer").await?;
    let denied = fixture.post(&cable, &writer, "confirm=yes").await?;
    assert_eq!(
        denied.status(),
        StatusCode::FORBIDDEN,
        "Write is not enough"
    );
    let page = text(fixture.get(CABLE, &writer).await?).await?;
    assert!(
        !page.contains("/ui/r/home/system/cable/test?name="),
        "no cable control without Diagnostics"
    );
    assert!(
        sent(&fixture)
            .iter()
            .all(|line| !line.contains("cable-diagnostics")),
        "nothing was sent"
    );
    let diagnostician = fixture.login("diagnostician").await?;
    drop(fixture.post(&cable, &diagnostician, "confirm=yes").await?);
    assert!(
        sent(&fixture).contains(&"interface GigabitEthernet0/1 cable-diagnostics".to_owned()),
        "Diagnostics alone runs the cable test: {:?}",
        sent(&fixture)
    );
    let mut body = rule();
    body.extend_from_slice(&CONFIRMED);
    let rawdes = fixture.login("rawdes").await?;
    for (account, browser) in [("diagnostician", &diagnostician), ("rawdes", &rawdes)] {
        for path in ["rule", "start?name=Bridge0", "reset?name=Bridge0"] {
            let refused = fixture
                .post(&format!("{CAPTURE}/{path}"), browser, &form(&body))
                .await?;
            assert_eq!(refused.status(), StatusCode::FORBIDDEN, "{account} {path}");
        }
    }
    assert!(
        sent(&fixture)
            .iter()
            .all(|line| !line.starts_with("monitor")),
        "no capture change was sent"
    );
    Ok(())
}
