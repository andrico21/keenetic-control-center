//! The counters of the lockout policies and the connection limits panel: the numbers the
//! router answers, the protection switched off, an empty answer and a failed read.

use kcc_i18n::{bundle::MessageKey, keys};
use kcc_testkit::{FakeRouter, FakeRouterBuilder, FaultInjection, model::Profile};
use serde_json::{Value, json};

use crate::support::{
    outcome::TestResult,
    page::{en, text},
    web::Fixture,
};

/// The page under test.
const PAGE: &str = "/ui/r/home/system/security";

/// A KN-1811 reporting KeeneticOS 5.2.2 that answers `show ip conntrack lockout` with
/// `answer` (the fake sets `enabled` from the `lockout disable` line).
fn answering(answer: Value) -> FakeRouterBuilder {
    FakeRouter::builder(Profile::default())
        .firmware("5.2.2", "5.02.C.2.0-0")
        .show_fixture("ip/conntrack/lockout", answer)
        .reached_directly()
}

/// The page an admin is shown.
async fn shown(fixture: &Fixture) -> TestResult<String> {
    let admin = fixture.login("admin").await?;
    text(fixture.get(PAGE, &admin).await?).await
}

/// The value `page` shows beside the English `label`, none without such a row.
fn value(page: &str, label: MessageKey) -> Option<String> {
    let row = page.split(&format!(">{}</dt>", en(label))).nth(1)?;
    let cell = row.split("</dd>").next()?;
    cell.rsplit('>').next().map(str::to_owned)
}

/// The router's own page shows four brute-force counters and the state of the protection
/// against connection floods; so does this one, with the numbers the router answers.
#[tokio::test]
async fn the_page_shows_every_counter_and_the_connection_protection_state() -> TestResult {
    let fixture = Fixture::with_router(
        answering(
            json!({"active": true, "enabled": true, "max-size": 7200_u16, "time-left": 7201_u16,
                "usage": {"public-count": 7202_u16, "private-count": 7203_u16,
                    "total-count": 7204_u16}}),
        )
        .show_fixture(
            "ip/http/lockout-policy",
            json!({"current-blocked": 7101_u16, "current-quarantine": 7102_u16,
                "total-blocked": 7103_u16, "total-blocked-per-hour": 7104_u16}),
        )
        .build()?,
    )
    .await?;
    let page = shown(&fixture).await?;
    let tight: String = page.split_whitespace().collect();
    assert!(
        tight.contains("<td>7101</td><td>7104</td><td>7102</td><td>7103</td>"),
        "blocked now, per hour, tracked, in total, in that order"
    );
    for (label, expected) in [
        (
            keys::WEB_SYSTEM_SECURITY_PROTECTION,
            en(keys::WEB_SYSTEM_SECURITY_PROTECTION_ON),
        ),
        (
            keys::WEB_SYSTEM_SECURITY_STATE,
            en(keys::WEB_SYSTEM_SECURITY_STATE_ACTIVE),
        ),
        (keys::WEB_SYSTEM_SECURITY_TIME_LEFT, "7201".to_owned()),
        (keys::WEB_SYSTEM_SECURITY_PUBLIC, "7202".to_owned()),
        (keys::WEB_SYSTEM_SECURITY_PRIVATE, "7203".to_owned()),
        (keys::WEB_SYSTEM_SECURITY_TOTAL, "7204".to_owned()),
        (keys::WEB_SYSTEM_SECURITY_TABLE_SIZE, "7200".to_owned()),
    ] {
        assert_eq!(value(&page, label), Some(expected));
    }
    assert!(page.contains("id=\"security-connections\""));
    assert!(
        page.contains("href=\"/ui/r/home/system/general\""),
        "the settings are changed on the general page"
    );
    Ok(())
}

/// Protection switched off by `ip conntrack lockout disable` reads Off and Inactive, and no
/// seconds are left of a lockout that is not running, whatever `time-left` says.
#[tokio::test]
async fn protection_switched_off_reads_off_and_inactive_without_seconds_left() -> TestResult {
    let fixture = Fixture::with_router(
        answering(
            json!({"active": false, "time-left": 7301_u16, "usage": {"public-count": 7302_u16}}),
        )
        .build()?,
    )
    .await?;
    assert!(fixture.handle().configure("ip conntrack lockout disable"));
    let page = shown(&fixture).await?;
    assert_eq!(
        value(&page, keys::WEB_SYSTEM_SECURITY_PROTECTION),
        Some(en(keys::WEB_SYSTEM_SECURITY_PROTECTION_OFF))
    );
    assert_eq!(
        value(&page, keys::WEB_SYSTEM_SECURITY_STATE),
        Some(en(keys::WEB_SYSTEM_SECURITY_STATE_INACTIVE))
    );
    assert_eq!(value(&page, keys::WEB_SYSTEM_SECURITY_TIME_LEFT), None);
    assert!(!page.contains("7301"));
    assert_eq!(
        value(&page, keys::WEB_SYSTEM_SECURITY_PUBLIC),
        Some("7302".to_owned())
    );
    Ok(())
}

/// An answer without the state and the counts says they are not reported, never Off or
/// Inactive.
#[tokio::test]
async fn an_empty_answer_reads_not_reported() -> TestResult {
    let fixture = Fixture::with_router(answering(json!({})).build()?).await?;
    let page = shown(&fixture).await?;
    for label in [
        keys::WEB_SYSTEM_SECURITY_STATE,
        keys::WEB_SYSTEM_SECURITY_PUBLIC,
        keys::WEB_SYSTEM_SECURITY_PRIVATE,
        keys::WEB_SYSTEM_SECURITY_TOTAL,
        keys::WEB_SYSTEM_SECURITY_TABLE_SIZE,
    ] {
        assert_eq!(value(&page, label), Some(en(keys::WEB_KIT_NOT_REPORTED)));
    }
    assert_eq!(value(&page, keys::WEB_SYSTEM_SECURITY_TIME_LEFT), None);
    Ok(())
}

/// A failed read of the protection's state keeps the panel, which says it is unread and
/// shows no state.
#[tokio::test]
async fn a_failed_read_says_the_panel_is_unread() -> TestResult {
    let fixture = Fixture::with_router(
        answering(json!({"active": true}))
            .faults(FaultInjection::default().fail_read_matching("show/ip/conntrack/lockout", 100))
            .build()?,
    )
    .await?;
    let page = shown(&fixture).await?;
    let panel = page
        .split("id=\"security-connections-title\"")
        .nth(1)
        .and_then(|rest| rest.split("</section>").next())
        .unwrap_or_default();
    assert!(
        panel.contains(&en(keys::WEB_SYSTEM_SECURITY_UNREAD)),
        "{panel}"
    );
    for label in [
        keys::WEB_SYSTEM_SECURITY_PROTECTION,
        keys::WEB_SYSTEM_SECURITY_STATE,
    ] {
        assert_eq!(value(&page, label), None);
    }
    assert!(panel.contains("href=\"/ui/r/home/system/general\""));
    Ok(())
}
