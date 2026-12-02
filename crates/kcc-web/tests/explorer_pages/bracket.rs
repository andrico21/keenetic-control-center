//! A Web management change: who may open its bracket, and what a failed bracket says about
//! the recovery timer.
#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    reason = "acceptance assertions establish the recovery contract"
)]
use axum::http::StatusCode;
use kcc_i18n::{bundle::MessageKey, keys};
use kcc_testkit::{
    FakeRouter, FaultInjection,
    bracket::{Fate, Recovery},
    migration,
    model::Profile,
};
use serde_json::json;

use crate::support::{
    outcome::TestResult,
    page::{en, form, text},
    web::Fixture,
};

#[path = "bracket_batch.rs"]
mod batch;
#[path = "bracket_budget.rs"]
mod budget;
#[path = "bracket_dead_audit.rs"]
mod dead_audit;
#[path = "bracket_mode.rs"]
mod mode;
#[path = "bracket_ordinary.rs"]
mod ordinary;

/// The fixture over a fake router reporting `mode` with `faults`.
// NOT cancel-safe: setup creates router and application tasks.
pub(crate) async fn fixture(mode: &str, faults: FaultInjection) -> TestResult<Fixture> {
    let mut scenario = migration::Fixture::default();
    scenario.mode = Some(mode.to_owned());
    Fixture::with_router(
        FakeRouter::builder(Profile::default())
            .faults(faults)
            .build()?
            .with_migration(scenario),
    )
    .await
}

/// The parser lines the fake received.
pub(crate) fn commands(fixture: &Fixture) -> Vec<String> {
    fixture
        .handle()
        .request_log()
        .iter()
        .filter_map(|record| record.command().map(str::to_owned))
        .collect()
}

/// The keys that say the timer may still be armed.
const ARMED_KEYS: [MessageKey; 3] = [
    keys::MANAGEMENT_NOT_SENT_ARMED,
    keys::MANAGEMENT_DISARM_FAILED,
    keys::MANAGEMENT_OUTCOME_UNKNOWN_ARMED,
];

/// A raw role without ordinary write permission closes its management bracket.
// NOT cancel-safe: the fixture owns router and HTTP tasks.
#[tokio::test]
async fn management_bracket_without_write_permission() -> TestResult {
    let fixture = fixture("router", FaultInjection::default()).await?;
    let browser = fixture.login("rawdes").await?;
    let request = form(&[
        ("method", "POST"),
        ("path", "ip http port"),
        ("body", r#"{"port":8082}"#),
        ("confirm", "yes"),
    ]);
    let response = fixture
        .post("/ui/r/home/console/rci/send", &browser, &request)
        .await?;
    assert_eq!(response.status(), StatusCode::OK);
    let sent = commands(&fixture);
    assert_eq!(
        sent.first().map(String::as_str),
        Some(Recovery::FailSafeTimer.arm()),
        "{sent:?}"
    );
    assert_eq!(
        sent.last().map(String::as_str),
        Some(Recovery::FailSafeTimer.disarm()),
        "{sent:?}"
    );
    Ok(())
}

/// Todo 32: a timer the router acknowledges but does not arm says why nothing was applied.
///
/// The arm's read-back does not show the timer armed, so the bracket sends nothing and the
/// page names the cause class "accepted, but reading it back did not show it applied".
// NOT cancel-safe: the fixture owns router and HTTP tasks.
#[tokio::test]
async fn a_silent_arm_names_the_not_applied_cause() -> TestResult {
    let line = "ip http port 8430";
    let fixture = fixture("router", FaultInjection::default().fail_safe_arm_noop(true)).await?;
    let browser = fixture.login("admin").await?;
    let request = form(&[("line", line), ("confirm", "yes"), ("confirm_name", "home")]);

    let response = fixture
        .post("/ui/r/home/console/cli/send", &browser, &request)
        .await?;

    assert_eq!(response.status(), StatusCode::OK);
    let body = text(response).await?;
    assert!(body.contains(&en(keys::MANAGEMENT_NOT_APPLIED)), "{body}");
    for class in [keys::WRITE_CAUSE_REFUSED, keys::WRITE_CAUSE_UNREADABLE] {
        assert!(!body.contains(&en(class)), "{class:?}: {body}");
    }
    assert!(body.contains(&en(keys::WRITE_CAUSE_NOT_APPLIED)), "{body}");
    assert!(!commands(&fixture).iter().any(|sent| sent == line), "sent");
    assert!(!fixture.handle().recovery_armed(), "the timer is off");
    Ok(())
}

/// Every failed bracket shows the message of its fate and flags its audit entry when the
/// timer may be armed; a refusal whose disarm closed the timer keeps the router's words.
///
/// Todo 32: the bracket's message also names the cause class of the failure behind it.
///
/// T-10: one row per shared bracket fate; the full matrix is the domain's.
// NOT cancel-safe: the fixture owns router and HTTP tasks.
#[tokio::test]
async fn bracket_failure_matrix_retains_recovery() -> TestResult {
    let port = "ip http port 8430";
    for fate in Fate::ALL {
        let refused = Some(keys::WRITE_CAUSE_REFUSED);
        let ((line, key, armed), cause) = match fate {
            Fate::OutcomeUnknown => (
                (port, Some(keys::MANAGEMENT_OUTCOME_UNKNOWN_ARMED), true),
                Some(keys::WRITE_CAUSE_UNREADABLE),
            ),
            Fate::DisarmRefused => ((port, Some(keys::MANAGEMENT_DISARM_FAILED), true), refused),
            Fate::NotSent => ((port, Some(keys::MANAGEMENT_NOT_SENT_ARMED), true), refused),
            Fate::ArmRefused => ((port, Some(keys::MANAGEMENT_NOT_APPLIED), false), refused),
            Fate::WorkRefused => (("no user unused", None, false), None),
            _ => return Err(format!("no Web row for {fate:?}").into()),
        };
        let faults = fate.faults(Recovery::FailSafeTimer, line);
        let fixture = fixture("router", faults).await?;
        let browser = fixture.login("admin").await?;
        let request = form(&[("line", line), ("confirm", "yes"), ("confirm_name", "home")]);

        let response = fixture
            .post("/ui/r/home/console/cli/send", &browser, &request)
            .await?;

        assert_eq!(response.status(), StatusCode::OK);
        let body = text(response).await?;
        let label = format!("{line} {:?}: {body}", key.map(MessageKey::id));
        for other in ARMED_KEYS {
            assert_eq!(body.contains(&en(other)), key == Some(other), "{label}");
        }
        match key {
            Some(shown) => assert!(body.contains(&en(shown)), "{label}"),
            None => assert!(body.contains("injected"), "the router's refusal: {label}"),
        }
        for class in [
            keys::WRITE_CAUSE_REFUSED,
            keys::WRITE_CAUSE_NOT_APPLIED,
            keys::WRITE_CAUSE_UNREADABLE,
        ] {
            assert_eq!(body.contains(&en(class)), cause == Some(class), "{label}");
        }
        if key == Some(keys::MANAGEMENT_DISARM_FAILED) {
            let config = fixture.handle().running_config_text();
            assert!(config.contains("port 8430"), "applied: {label}");
        }
        // A refused arm left no timer on the fake, though kcc cannot know that.
        let running = armed && key != Some(keys::MANAGEMENT_NOT_SENT_ARMED);
        assert_eq!(fixture.handle().recovery_armed(), running, "{label}");
        let entries = fixture.audit()?;
        let failed = entries
            .iter()
            .find(|entry| entry.action == "web.console_cli")
            .ok_or("missing web audit")?;
        assert_eq!(
            failed.params_redacted.get("fail_safe_armed"),
            armed.then_some(&json!(true)),
            "{failed:?}"
        );
        if armed {
            assert_eq!(failed.outcome, "failed", "{failed:?}");
        }
    }
    Ok(())
}
