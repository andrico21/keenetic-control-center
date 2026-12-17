//! The Wi-Fi page's Wireless ISP table: the stations, connecting one from its dialog, forgetting
//! its connection after its name was typed, and the WPS exchange.

use std::process;

use axum::http::StatusCode;
use kcc_i18n::{bundle::tr_named, keys, locale::Locale};
use kcc_testkit::{FakeRouter, FaultInjection, RequestRecord, model::Profile};

use crate::support::{
    outcome::TestResult,
    page::{en, form, text},
    web::Fixture,
};

/// The page under test.
const PAGE: &str = "/ui/r/home/wifi";

/// The station every test connects.
const STATION: &str = "WifiMaster0/WifiStation0";

/// A password no page, router answer or log carries unless it leaked.
fn password() -> String {
    format!("planted-password-{}", process::id())
}

/// Every command the router received after its first `before` requests, a secret-bearing line
/// shown as a marker.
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

/// A fixture whose router holds the fixture stations.
async fn fixture() -> TestResult<Fixture> {
    Fixture::with_router(FakeRouter::builder(Profile::default()).build()?).await
}

#[tokio::test]
async fn each_role_sees_the_stations_and_only_the_controls_it_may_use() -> TestResult {
    let fixture = fixture().await?;
    let connect = "hx-get=\"/ui/r/home/wifi/uplink-connect\"";
    let status = "hx-get=\"/ui/r/home/wifi/uplink-wps-status?name=WifiMaster0%2FWifiStation0\"";
    for (account, changes) in [("viewer", false), ("operator", true), ("admin", true)] {
        let browser = fixture.login(account).await?;
        let response = fixture.get(PAGE, &browser).await?;
        assert_eq!(response.status(), StatusCode::OK, "{account}");
        let page = text(response).await?;
        assert!(page.contains(&en(keys::WEB_WIFI_UPLINKS)), "{account}");
        assert!(page.contains(STATION), "{account}");
        assert!(page.contains(status), "{account}: the status read");
        assert_eq!(
            page.contains(connect),
            changes,
            "{account}: the Connect button"
        );
        assert_eq!(
            page.contains("uplink-wps?name="),
            changes,
            "{account}: the WPS button"
        );
    }
    let viewer = fixture.login("viewer").await?;
    let before = fixture.handle().request_log().len();
    for path in [
        "uplink-connect",
        "uplink-forget",
        "uplink-wps?name=WifiMaster0%2FWifiStation0",
    ] {
        let refused = fixture
            .post(
                &format!("{PAGE}/{path}"),
                &viewer,
                &form(&[
                    ("object", STATION),
                    ("confirm", "yes"),
                    ("confirm_name", STATION),
                ]),
            )
            .await?;
        assert_eq!(refused.status(), StatusCode::FORBIDDEN, "{path}");
    }
    assert_eq!(commands_since(&fixture, before), Vec::<String>::new());
    Ok(())
}

#[tokio::test]
async fn a_station_is_connected_from_its_dialog_and_the_password_stays_off_every_page() -> TestResult
{
    let secret = password();
    let fixture = fixture().await?;
    let operator = fixture.login("operator").await?;
    let dialog = text(
        fixture
            .get(&format!("{PAGE}/uplink-connect"), &operator)
            .await?,
    )
    .await?;
    for shown in [
        "name=\"station\"",
        "name=\"ssid\"",
        "name=\"secret\"",
        "name=\"secret_again\"",
        "name=\"provider\"",
        "<option value=\"WifiMaster1/WifiStation0\">",
        "<option value=\"owe\">",
    ] {
        assert!(dialog.contains(shown), "{shown}: {dialog}");
    }
    let before = fixture.handle().request_log().len();
    let values = [
        ("station", STATION),
        ("ssid", "ssid-5"),
        ("security", "wpa2"),
        ("secret", secret.as_str()),
        ("secret_again", secret.as_str()),
        ("provider", "provider-5"),
    ];
    let asked = fixture
        .post_form(&format!("{PAGE}/uplink-connect"), &operator, &values)
        .await?;
    assert_eq!(asked.status(), StatusCode::OK);
    let asking = text(asked).await?;
    assert!(
        !asking.contains(&secret),
        "the confirmation shows no password"
    );
    assert_eq!(
        commands_since(&fixture, before),
        Vec::<String>::new(),
        "a station that may carry kcc asks first and sends nothing"
    );
    let mut confirmed = values.to_vec();
    confirmed.extend([("confirm", "yes"), ("confirm_name", "home")]);
    let added = fixture
        .post_form(&format!("{PAGE}/uplink-connect"), &operator, &confirmed)
        .await?;
    assert_eq!(added.status(), StatusCode::OK);
    let answer = text(added).await?;
    assert!(answer.contains("ssid-5") && !answer.contains(&secret));
    let lines = commands_since(&fixture, before);
    let joined = lines.join("\n");
    assert!(
        joined.contains(&format!("interface {STATION} ssid \"ssid-5\"")),
        "{lines:?}"
    );
    assert!(
        joined.contains(&format!("interface {STATION} up")),
        "{lines:?}"
    );
    assert!(
        !fixture.handle().running_config_text().contains(&secret),
        "the router stores the password encoded"
    );
    let page = text(fixture.get(PAGE, &operator).await?).await?;
    assert!(
        !page.contains(&secret),
        "the page shows only set or not set"
    );
    Ok(())
}

#[tokio::test]
async fn values_the_domain_refuses_are_refused_in_the_dialog_before_anything_is_sent() -> TestResult
{
    let secret = password();
    let fixture = fixture().await?;
    let operator = fixture.login("operator").await?;
    let before = fixture.handle().request_log().len();
    let bad = fixture
        .post_form(
            &format!("{PAGE}/uplink-connect"),
            &operator,
            &[
                ("station", "wifimaster0/wifistation0"),
                ("ssid", ""),
                ("security", "wep"),
                ("secret", "short"),
                ("secret_again", "short"),
                ("provider", ""),
            ],
        )
        .await?;
    assert_eq!(bad.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let refusal = text(bad).await?;
    for rule in [
        keys::WEB_WIFI_UPLINK_STATION_ERROR,
        keys::WEB_WIFI_SECURITY_ERROR,
    ] {
        assert!(refusal.contains(&en(rule)), "{rule:?}: {refusal}");
    }
    assert_eq!(commands_since(&fixture, before), Vec::<String>::new());
    let unused = fixture
        .post_form(
            &format!("{PAGE}/uplink-connect"),
            &operator,
            &[
                ("station", STATION),
                ("ssid", "ssid-5"),
                ("security", "open"),
                ("secret", &secret),
                ("secret_again", &secret),
                ("provider", ""),
            ],
        )
        .await?;
    assert_eq!(unused.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(commands_since(&fixture, before), Vec::<String>::new());
    Ok(())
}

#[tokio::test]
async fn a_connection_is_forgotten_only_after_the_station_name_is_typed() -> TestResult {
    let fixture = fixture().await?;
    assert!(
        fixture
            .handle()
            .configure(&format!("interface {STATION} ssid ssid-5"))
    );
    let operator = fixture.login("operator").await?;
    let confirm = text(
        fixture
            .get(
                &format!("{PAGE}/uplink-forget?name=WifiMaster0%2FWifiStation0"),
                &operator,
            )
            .await?,
    )
    .await?;
    assert!(confirm.contains(STATION));
    let after = fixture.handle().request_log().len();
    let mistyped = fixture
        .post(
            &format!("{PAGE}/uplink-forget"),
            &operator,
            &form(&[
                ("object", STATION),
                ("confirm", "yes"),
                ("confirm_name", "WifiMaster1/WifiStation0"),
            ]),
        )
        .await?;
    assert_eq!(mistyped.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(commands_since(&fixture, after), Vec::<String>::new());
    let forgotten = fixture
        .post(
            &format!("{PAGE}/uplink-forget"),
            &operator,
            &form(&[
                ("object", STATION),
                ("confirm", "yes"),
                ("confirm_name", STATION),
            ]),
        )
        .await?;
    assert_eq!(forgotten.status(), StatusCode::OK);
    assert!(
        commands_since(&fixture, after)
            .iter()
            .any(|line| line == &format!("no interface {STATION} ssid"))
    );
    assert!(
        !fixture
            .handle()
            .running_config_text()
            .contains("ssid ssid-5")
    );
    Ok(())
}

/// The page the Connect dialog answers for a connection of `STATION` to `ssid-5`.
async fn connect_page(fixture: &Fixture, secret: &str) -> TestResult<String> {
    let operator = fixture.login("operator").await?;
    let answer = fixture
        .post_form(
            &format!("{PAGE}/uplink-connect"),
            &operator,
            &[
                ("station", STATION),
                ("ssid", "ssid-5"),
                ("security", "wpa2"),
                ("secret", secret),
                ("secret_again", secret),
                ("provider", ""),
                ("confirm", "yes"),
                ("confirm_name", "home"),
            ],
        )
        .await?;
    text(answer).await
}

/// How many requests a clean connection makes before the request that sends a line holding
/// `needle`.
async fn requests_before_line(needle: &str) -> TestResult<u64> {
    let fixture = fixture().await?;
    let page = connect_page(&fixture, &password()).await?;
    let before = fixture.handle().request_log().iter().position(|record| {
        record
            .commands()
            .flatten()
            .any(|line| line.contains(needle))
    });
    assert!(page.contains("ssid-5"), "{page}");
    Ok(u64::try_from(
        before.ok_or("the clean connection sends that line")?,
    )?)
}

#[tokio::test]
async fn every_outcome_of_a_failed_connection_is_said_on_the_page() -> TestResult {
    let build = requests_before_line(" ssid ").await?;
    let enabling = requests_before_line(" up").await?;
    let refuse = |lines: &[&str]| {
        lines
            .iter()
            .fold(FaultInjection::default(), |faults, line| {
                faults.fail_parse_matching(*line, 1)
            })
    };
    for (faults, key) in [
        (
            refuse(&[" ssid", " encryption wpa2", " authentication wpa-psk"]),
            keys::DOMAINS_UPLINK_NOT_MADE,
        ),
        (
            refuse(&[" authentication wpa-psk", "no interface"]),
            keys::DOMAINS_UPLINK_NOT_REMOVED,
        ),
        (
            refuse(&["WifiStation0 up", "no interface"]),
            keys::DOMAINS_UPLINK_NOT_REMOVED_UP,
        ),
        (
            FaultInjection::default().fail_after_requests(build),
            keys::DOMAINS_UPLINK_UNREAD,
        ),
        (
            FaultInjection::default().fail_after_requests(enabling),
            keys::DOMAINS_UPLINK_UNREAD_UP,
        ),
    ] {
        let secret = password();
        let router = FakeRouter::builder(Profile::default())
            .faults(faults)
            .build()?;
        let fixture = Fixture::with_router(router).await?;

        let page = connect_page(&fixture, &secret).await?;

        let said = tr_named(Locale::En, key, STATION);
        assert!(page.contains(&said), "{said}: {page}");
        assert!(!page.contains(&secret));
    }
    Ok(())
}

#[tokio::test]
async fn a_refused_line_leaves_no_station_connected_and_the_page_says_so() -> TestResult {
    let secret = password();
    let router = FakeRouter::builder(Profile::default())
        .faults(FaultInjection::default().fail_parse_matching(" authentication wpa-psk", 1))
        .build()?;
    let fixture = Fixture::with_router(router).await?;
    let operator = fixture.login("operator").await?;

    let answer = fixture
        .post_form(
            &format!("{PAGE}/uplink-connect"),
            &operator,
            &[
                ("station", STATION),
                ("ssid", "ssid-5"),
                ("security", "wpa2"),
                ("secret", &secret),
                ("secret_again", &secret),
                ("provider", ""),
                ("confirm", "yes"),
                ("confirm_name", "home"),
            ],
        )
        .await?;
    let page = text(answer).await?;

    let said = tr_named(Locale::En, keys::DOMAINS_UPLINK_REMOVED, STATION);
    assert!(page.contains(&said), "{said}: {page}");
    assert!(!page.contains(&secret));
    assert!(
        !fixture
            .handle()
            .running_config_text()
            .contains("ssid ssid-5")
    );
    Ok(())
}
