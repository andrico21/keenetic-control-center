//! Packet capture, and the cable test and self-test of the cable page.
//!
//! Per-role controls, a rule set behind the typed router name and never started by itself,
//! values refused before anything is sent, a start that needs a bounded rule, and the cable
//! test as a confirmed management change.

use axum::http::StatusCode;
use kcc_i18n::keys;
use kcc_testkit::FaultInjection;

use crate::support::{
    outcome::TestResult,
    page::{en, en_with, form, text},
    web::Fixture,
};

/// The page under test.
const PAGE: &str = "/ui/r/home/system/capture";

/// The cable page.
const CABLE: &str = "/ui/r/home/system/cable";

/// The confirmation of a destructive change: the router name typed.
const CONFIRMED: [(&str, &str); 2] = [("confirm", "yes"), ("confirm_name", "home")];

/// The fields of a valid rule on `Bridge0`, plus `extra`.
fn rule<'field>(extra: &[(&'field str, &'field str)]) -> Vec<(&'field str, &'field str)> {
    let mut fields = vec![
        ("name", "Bridge0"),
        ("timeout_ms", "60000"),
        ("frame_bytes", "1500"),
    ];
    fields.extend_from_slice(extra);
    fields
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

#[tokio::test]
async fn each_role_sees_the_page_and_only_its_controls() -> TestResult {
    let fixture = Fixture::new().await?;
    assert!(
        fixture
            .handle()
            .configure("monitor capture interface Bridge0 timeout 5000")
    );
    let set = "hx-get=\"/ui/r/home/system/capture/rule\"";
    let reset = "/ui/r/home/system/capture/reset?name=Bridge0";
    let start = "/ui/r/home/system/capture/start?name=Bridge0";
    let cable = "/ui/r/home/system/cable/test?name=GigabitEthernet0%2F1";
    for (account, destructive) in [("viewer", false), ("operator", false), ("admin", true)] {
        let browser = fixture.login(account).await?;
        let page = text(fixture.get(PAGE, &browser).await?).await?;
        assert!(page.contains("Bridge0"), "{account} misses the rule");
        assert_eq!(page.contains(set), destructive, "{account} set");
        assert_eq!(page.contains(reset), destructive, "{account} reset");
        assert_eq!(page.contains(start), destructive, "{account} start");
        let tests = text(fixture.get(CABLE, &browser).await?).await?;
        assert_eq!(
            tests.contains(cable),
            account != "viewer",
            "{account} cable"
        );
    }
    let viewer = fixture.login("viewer").await?;
    for path in ["rule", "start?name=Bridge0", "reset?name=Bridge0"] {
        let body = if path == "rule" {
            form(&rule(&[]))
        } else {
            String::new()
        };
        let denied = fixture
            .post(&format!("{PAGE}/{path}"), &viewer, &body)
            .await?;
        assert_eq!(denied.status(), StatusCode::FORBIDDEN, "{path}");
    }
    let denied = fixture
        .post(
            &format!("{CABLE}/test?name=GigabitEthernet0%2F1"),
            &viewer,
            "",
        )
        .await?;
    assert_eq!(denied.status(), StatusCode::FORBIDDEN, "cable");
    let operator = fixture.login("operator").await?;
    for path in ["rule", "start?name=Bridge0", "reset?name=Bridge0"] {
        let mut body = rule(&[]);
        body.extend_from_slice(&CONFIRMED);
        let refused = fixture
            .post(&format!("{PAGE}/{path}"), &operator, &form(&body))
            .await?;
        assert_eq!(
            refused.status(),
            StatusCode::FORBIDDEN,
            "an operator holds Write, not Destructive: {path}"
        );
    }
    assert!(
        sent(&fixture)
            .iter()
            .all(|line| !line.starts_with("monitor"))
    );
    Ok(())
}

#[tokio::test]
async fn a_rule_needs_the_typed_router_name_and_never_starts_the_capture() -> TestResult {
    let fixture = Fixture::new().await?;
    let admin = fixture.login("admin").await?;

    let asked = fixture
        .post(&format!("{PAGE}/rule"), &admin, &form(&rule(&[])))
        .await?;
    assert_eq!(asked.status(), StatusCode::OK);
    assert!(
        sent(&fixture)
            .iter()
            .all(|line| !line.starts_with("monitor")),
        "nothing is sent before the name is typed"
    );

    let mut confirmed = rule(&[]);
    confirmed.extend_from_slice(&CONFIRMED);
    let done = fixture
        .post(&format!("{PAGE}/rule"), &admin, &form(&confirmed))
        .await?;
    assert_eq!(done.status(), StatusCode::OK);
    let lines = sent(&fixture);
    assert!(
        lines.contains(&"monitor capture interface Bridge0 timeout 60000".to_owned()),
        "{lines:?}"
    );
    assert!(
        lines.iter().all(|line| !line.ends_with(" enable")),
        "{lines:?}"
    );
    let shown = text(fixture.get(PAGE, &admin).await?).await?;
    assert!(shown.contains("60000"));
    Ok(())
}

#[tokio::test]
async fn a_refused_value_sends_nothing_and_is_shown_in_the_dialog() -> TestResult {
    let fixture = Fixture::new().await?;
    let admin = fixture.login("admin").await?;
    for extra in [
        [("timeout_ms", "0")],
        [("filter", "tcp; reset")],
        [("direction", "sideways")],
    ] {
        let mut fields = vec![("name", "Bridge0")];
        fields.extend_from_slice(&extra);
        fields.extend_from_slice(&CONFIRMED);
        let answer = fixture
            .post(&format!("{PAGE}/rule"), &admin, &form(&fields))
            .await?;
        assert_eq!(
            answer.status(),
            StatusCode::UNPROCESSABLE_ENTITY,
            "{extra:?}"
        );
        let body = text(answer).await?;
        assert!(
            body.contains(&en(keys::WEB_CAPTURE_FIELD_ERROR)),
            "{extra:?}"
        );
    }
    let empty = fixture
        .post(
            &format!("{PAGE}/rule"),
            &admin,
            &form(&[("name", "Bridge0")]),
        )
        .await?;
    assert_eq!(empty.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert!(
        sent(&fixture)
            .iter()
            .all(|line| !line.starts_with("monitor"))
    );
    Ok(())
}

#[tokio::test]
async fn a_start_needs_a_bounded_rule_and_a_reset_removes_the_sole_rule() -> TestResult {
    let fixture = Fixture::new().await?;
    assert!(
        fixture
            .handle()
            .configure("monitor capture interface Bridge0 max-frame-size 1500")
    );
    let admin = fixture.login("admin").await?;
    let start = format!("{PAGE}/start?name=Bridge0");
    let reset = format!("{PAGE}/reset?name=Bridge0");
    let body = form(&CONFIRMED);

    drop(fixture.post(&start, &admin, &body).await?);
    assert!(
        sent(&fixture).iter().all(|line| !line.ends_with(" enable")),
        "unbounded: refused"
    );

    assert!(
        fixture
            .handle()
            .configure("monitor capture interface Bridge0 timeout 5000")
    );
    drop(fixture.post(&start, &admin, "").await?);
    assert!(
        sent(&fixture).iter().all(|line| !line.ends_with(" enable")),
        "the router name was not typed: nothing is sent"
    );
    drop(fixture.post(&start, &admin, &body).await?);
    assert!(sent(&fixture).contains(&"monitor capture interface Bridge0 enable".to_owned()));
    let running = text(fixture.get(PAGE, &admin).await?).await?;
    assert!(running.contains(&en(keys::WEB_CAPTURE_RUNNING)));

    drop(fixture.post(&reset, &admin, &body).await?);
    assert!(
        !fixture
            .handle()
            .running_config_text()
            .contains("monitor capture")
    );
    Ok(())
}

#[tokio::test]
async fn a_cable_test_asks_first_and_is_sent_once_confirmed() -> TestResult {
    let fixture = Fixture::new().await?;
    let operator = fixture.login("operator").await?;
    let cable = format!("{CABLE}/test?name=GigabitEthernet0/1");

    let asked = fixture.post(&cable, &operator, "").await?;
    assert_eq!(asked.status(), StatusCode::OK);
    assert!(
        sent(&fixture)
            .iter()
            .all(|line| !line.contains("cable-diagnostics"))
    );

    drop(fixture.post(&cable, &operator, "confirm=yes").await?);
    assert!(
        sent(&fixture).contains(&"interface GigabitEthernet0/1 cable-diagnostics".to_owned()),
        "{:?}",
        sent(&fixture)
    );
    let bridge = fixture
        .post(
            &format!("{CABLE}/test?name=Bridge0"),
            &operator,
            "confirm=yes",
        )
        .await?;
    drop(bridge);
    assert!(
        sent(&fixture)
            .iter()
            .all(|line| !line.contains("Bridge0 cable"))
    );
    Ok(())
}

#[tokio::test]
async fn an_unreadable_status_still_shows_the_rules() -> TestResult {
    let faults = FaultInjection::default().fail_read_matching("monitor/capture", 100);
    let fixture = Fixture::with_faults(faults).await?;
    assert!(
        fixture
            .handle()
            .configure("monitor capture interface Bridge0 timeout 5000")
    );
    let admin = fixture.login("admin").await?;
    let page = text(fixture.get(PAGE, &admin).await?).await?;
    assert!(page.contains("Bridge0"));
    Ok(())
}

#[tokio::test]
async fn a_failed_cable_read_is_not_shown_as_no_result() -> TestResult {
    let failed = en_with(keys::WEB_KIT_HTTP_ERROR, &[("status", "500")]);
    for (read, claimed) in [
        ("cable-diagnostics", keys::WEB_KIT_NOT_REPORTED),
        ("show/self-test", keys::WEB_SELFTEST_EMPTY),
        ("show/interface", keys::WEB_KIT_NOT_REPORTED),
    ] {
        let faults = FaultInjection::default()
            .show_requires_post("show/interface")
            .fail_read_matching(read, 100);
        let fixture = Fixture::with_faults(faults).await?;
        let viewer = fixture.login("viewer").await?;
        let page = text(fixture.get(CABLE, &viewer).await?).await?;
        assert!(page.contains(&failed), "{read}: {page}");
        let (ports, self_test) = page
            .split_once("id=\"cable-title\"")
            .and_then(|(_, rest)| rest.split_once("id=\"selftest-title\""))
            .ok_or("no cable regions")?;
        let region = if read == "show/self-test" {
            self_test
        } else {
            ports
        };
        assert!(!region.contains(&en(claimed)), "{read}: {region}");
    }
    Ok(())
}
