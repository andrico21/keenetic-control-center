//! The four system pages over the answers a real router gives: schedules, KeenDNS,
//! accounts and services read from the real-shape fixtures.

use kcc_i18n::keys;
use kcc_testkit::{FakeRouter, FakeRouterBuilder, model::Profile};
use serde_json::Value;

use crate::support::{
    outcome::TestResult,
    page::{body_rows, en, facts, html as escaped, text},
    web::Fixture,
};

/// The real-shape `show schedule` fixture.
const SCHEDULE: &str =
    include_str!("../../../kcc-testkit/fixtures/KN-1811/real-5.1.10/show-schedule.json");

/// The real-shape `show rc schedule` fixture.
const RC_SCHEDULE: &str =
    include_str!("../../../kcc-testkit/fixtures/KN-1811/real-5.1.10/show-rc-schedule.json");

/// The real-shape `show ndns` fixture.
const NDNS: &str = include_str!("../../../kcc-testkit/fixtures/KN-1811/real-5.1.10/show-ndns.json");

/// The real-shape `show rc user` fixture.
const USERS: &str =
    include_str!("../../../kcc-testkit/fixtures/KN-1811/real-5.1.10/show-rc-user.json");

/// The real-shape `show rc service` fixture.
const SERVICES: &str =
    include_str!("../../../kcc-testkit/fixtures/KN-1811/real-5.1.10/show-rc-service.json");

/// The member `key` of the fixture `text`, or the whole fixture without a key.
fn parsed(text: &str, key: Option<&str>) -> TestResult<Value> {
    let whole: Value = serde_json::from_str(text)?;
    match key {
        Some(name) => whole
            .get(name)
            .cloned()
            .ok_or_else(|| format!("the fixture has no {name}").into()),
        None => Ok(whole),
    }
}

/// The page at `path` as `account` sees it over a fake router built by `change`.
async fn page<F>(change: F, path: &str, account: &str) -> TestResult<String>
where
    F: FnOnce(FakeRouterBuilder) -> FakeRouterBuilder,
{
    let fake = change(FakeRouter::builder(Profile::default()))
        .reached_directly()
        .build()?;
    let fixture = Fixture::with_router(fake).await?;
    let browser = fixture.login(account).await?;
    text(fixture.get(path, &browser).await?).await
}

/// Todo 20: the schedules page lists the captured schedule by its name; the router reports
/// neither a description nor a state for it.
#[tokio::test]
async fn the_schedules_page_lists_the_captured_schedule() -> TestResult {
    let answer = parsed(SCHEDULE, None)?;
    let html = page(
        |builder| builder.show_fixture("schedule", answer),
        "/ui/r/home/system/schedules",
        "viewer",
    )
    .await?;

    let missing = en(keys::WEB_KIT_NOT_REPORTED);
    assert_eq!(
        body_rows(&html),
        [vec![
            "schedule-1".to_owned(),
            missing.clone(),
            missing,
            en(keys::WEB_SYSTEM_SCHEDULES_NO_TIMES)
        ]]
    );
    Ok(())
}

/// Todo 20: the KeenDNS page shows the captured name with its domain and offers Release,
/// since the router's `booked` text is not empty.
#[tokio::test]
async fn the_keendns_page_shows_the_captured_name_and_domain() -> TestResult {
    let answer = parsed(NDNS, None)?;
    let html = page(
        |builder| builder.show_fixture("ndns", answer),
        "/ui/r/home/system/keendns",
        "operator",
    )
    .await?;

    let name = facts(&html)
        .into_iter()
        .find(|(term, _)| *term == en(keys::WEB_SYSTEM_KEENDNS_NAME))
        .map(|(_, value)| value);
    assert_eq!(name.as_deref(), Some("host-1.example.invalid"));
    assert!(
        html.contains("hx-post=\"/ui/r/home/system/keendns/drop\""),
        "Release is offered"
    );
    Ok(())
}

/// Todo 20: the accounts page lists every captured account by its name with its tags.
#[tokio::test]
async fn the_users_page_lists_the_captured_accounts() -> TestResult {
    let users = parsed(USERS, Some("user"))?;
    let html = page(
        |builder| builder.rc_fixture("/user", users),
        "/ui/r/home/system/users",
        "viewer",
    )
    .await?;

    let expected = [
        ("user-1", "cli, http, readonly, opt, ftp"),
        ("user-2", "http"),
        ("user-3", "vpn"),
        ("user-4", "sstp"),
        ("user-5", "cifs"),
    ]
    .map(|(name, tags)| vec![name.to_owned(), tags.to_owned()]);
    assert_eq!(body_rows(&html), expected);
    Ok(())
}

/// Todo 20: the services page shows the captured services on and a catalog service the
/// router does not list off.
#[tokio::test]
async fn the_services_page_shows_the_captured_services_on() -> TestResult {
    let configured = parsed(SERVICES, Some("service"))?;
    let html = page(
        |builder| builder.rc_fixture("/service", configured),
        "/ui/r/home/system/services",
        "viewer",
    )
    .await?;

    let rows = body_rows(&html);
    let state = |name: &str| {
        rows.iter()
            .find(|row| row.first().is_some_and(|cell| cell == name))
            .and_then(|row| row.get(1))
            .cloned()
    };
    let (on, off) = (
        en(keys::WEB_SYSTEM_SERVICES_ON),
        en(keys::WEB_SYSTEM_SERVICES_OFF),
    );
    for name in ["dhcp", "upnp", "ntp"] {
        assert_eq!(state(name).as_deref(), Some(on.as_str()), "{name}");
    }
    assert_eq!(state("iperf3").as_deref(), Some(off.as_str()));
    Ok(())
}

/// Todo 33: a service the configuration turns on and the router's catalog lacks is listed
/// on, without a switch: kcc cannot plan a change of it.
#[tokio::test]
async fn a_configured_service_the_catalog_lacks_is_listed_without_a_switch() -> TestResult {
    let html = page(
        |builder| builder.rc_fixture("/service", serde_json::json!({"dhcp": true, "nvox": true})),
        "/ui/r/home/system/services",
        "admin",
    )
    .await?;

    let rows = body_rows(&html);
    let state = |name: &str| {
        rows.iter()
            .find(|row| row.first().is_some_and(|cell| cell == name))
            .and_then(|row| row.get(1))
            .cloned()
    };
    let on = en(keys::WEB_SYSTEM_SERVICES_ON);
    assert_eq!(state("nvox").as_deref(), Some(on.as_str()));
    assert!(
        html.contains("toggle?name=dhcp"),
        "a catalog service is switchable: {html}"
    );
    assert!(
        !html.contains("toggle?name=nvox"),
        "no switch for it: {html}"
    );
    Ok(())
}

/// Todo 20: a schedule list of the previous shape, with a description and a state, still
/// renders both.
#[tokio::test]
async fn a_schedule_with_a_description_and_a_state_renders_both() -> TestResult {
    let html = page(
        |builder| {
            builder.show_fixture(
                "schedule",
                serde_json::json!([{"name": "schedule-2", "description": "quiet", "active": true}]),
            )
        },
        "/ui/r/home/system/schedules",
        "viewer",
    )
    .await?;

    assert_eq!(
        body_rows(&html),
        [vec![
            "schedule-2".to_owned(),
            "quiet".to_owned(),
            en(keys::WEB_SYSTEM_SCHEDULES_ACTIVE),
            en(keys::WEB_SYSTEM_SCHEDULES_NO_TIMES)
        ]]
    );
    Ok(())
}

/// Todo 29: the VPN server's account password dialog offers every account of the
/// real-shaped name-keyed `show rc user` answer.
#[tokio::test]
async fn the_vpn_server_password_dialog_lists_the_captured_accounts() -> TestResult {
    let answer = parsed(USERS, Some("user"))?;
    let html = page(
        |builder| builder.rc_fixture("/user", answer),
        "/ui/r/home/vpn/server/password",
        "admin",
    )
    .await?;

    for name in ["user-1", "user-2", "user-3", "user-4", "user-5"] {
        let option = format!("<option value=\"{name}\"");
        assert!(html.contains(&option), "{option}: {html}");
    }
    Ok(())
}

/// Todo 29: the Wi-Fi schedule dialog offers the schedule of the real-shaped name-keyed
/// `show schedule` answer.
#[tokio::test]
async fn the_wifi_schedule_dialog_lists_the_captured_schedule() -> TestResult {
    let answer = parsed(SCHEDULE, None)?;
    let html = page(
        |builder| builder.show_fixture("schedule", answer),
        "/ui/r/home/wifi/edit/schedule?name=WifiMaster1%2FAccessPoint0",
        "operator",
    )
    .await?;

    assert!(
        html.contains("<option value=\"schedule-1\">schedule-1</option>"),
        "{html}"
    );
    Ok(())
}

/// Todo 23 D23r-3: the schedules page shows the description the router keeps in `show rc
/// schedule` next to the schedule of `show schedule`.
#[tokio::test]
async fn the_schedules_page_shows_the_configured_description() -> TestResult {
    let (shown, configured) = (
        parsed(SCHEDULE, None)?,
        parsed(RC_SCHEDULE, Some("schedule"))?,
    );
    let html = page(
        |builder| {
            builder
                .show_fixture("schedule", shown)
                .rc_fixture("/schedule", configured)
        },
        "/ui/r/home/system/schedules",
        "viewer",
    )
    .await?;

    assert_eq!(
        body_rows(&html),
        [vec![
            "schedule-1".to_owned(),
            "Weekday hours".to_owned(),
            en(keys::WEB_KIT_NOT_REPORTED),
            "start 7:00 1,2,3,4,5\n              stop 22:30 1,2,3,4,5".to_owned()
        ]]
    );
    Ok(())
}

/// Todo 23 D23r-3: a configured description is shown as text, never as markup.
#[tokio::test]
async fn a_configured_description_is_escaped() -> TestResult {
    let markup = "<script>alert(1)</script>";
    let html = page(
        |builder| {
            builder
                .show_fixture(
                    "schedule",
                    serde_json::json!({"schedule-1": {"action": []}}),
                )
                .rc_fixture(
                    "/schedule",
                    serde_json::json!({"schedule-1": {"description": markup}}),
                )
        },
        "/ui/r/home/system/schedules",
        "viewer",
    )
    .await?;

    let rows = body_rows(&html);
    assert_eq!(
        rows.first().and_then(|row| row.get(1)).cloned(),
        Some(escaped(markup))
    );
    assert!(!html.contains(markup), "never raw markup");
    Ok(())
}
