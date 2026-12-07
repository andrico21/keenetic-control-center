//! Adding a Wi-Fi network from the Wi-Fi page.
//!
//! The values the router would refuse are refused with their field messages before any
//! command is sent, a refused line leaves no network and the page says what the router
//! holds, and the radio option routes keep their permission check.

use std::process;

use axum::http::StatusCode;
use kcc_i18n::keys;
use kcc_testkit::{FaultInjection, RequestRecord};

use crate::support::{
    outcome::TestResult,
    page::{en, en_with, form, text},
    web::Fixture,
};

/// The page under test.
const PAGE: &str = "/ui/r/home/wifi";

/// A password that passes the form's length check and is refused by the router.
const TWO_BYTE: &str = "\u{e9}";

/// A password that passes every rule, built at run time.
fn password() -> String {
    format!("planted-password-{}", process::id())
}

/// The commands the router received after its first `before` requests.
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

/// The form of a new network `id` with the name `ssid` and `password`, on `Bridge0`.
fn new_network<'value>(
    id: &'value str,
    ssid: &'value str,
    password: &'value str,
) -> [(&'static str, &'value str); 6] {
    [
        ("id", id),
        ("ssid", ssid),
        ("secret", password),
        ("secret_again", password),
        ("segment", "Bridge0"),
        ("encryption", "wpa3"),
    ]
}

/// Each of the seven lines of an addition is refused in turn: the page answers with what the
/// router holds, the network was created and removed again, and the router keeps none.
#[tokio::test]
async fn a_refused_line_of_an_added_network_leaves_none_and_the_page_says_so() -> TestResult {
    let password = password();
    for refused in [
        "mws wlan network-5",
        " ssid name",
        "wpa psk",
        " encryption wpa3",
        " bind Bridge0",
        " band all",
        "network-5 enable",
    ] {
        let fixture =
            Fixture::with_faults(FaultInjection::default().fail_parse_matching(refused, 1)).await?;
        let operator = fixture.login("operator").await?;

        let answer = fixture
            .post_form(
                &format!("{PAGE}/network-add"),
                &operator,
                &new_network("network-5", "ssid-5", &password),
            )
            .await?;
        let page = text(answer).await?;

        assert!(
            page.contains(&en_with(
                keys::DOMAINS_WIFI_NETWORK_REMOVED,
                &[("name", "network-5")]
            )),
            "{refused}: {page}"
        );
        assert!(
            !fixture.handle().running_config_text().contains("network-5"),
            "{refused}"
        );
    }
    Ok(())
}

/// A password of 40 two-byte characters is 80 bytes and not ASCII: it is refused with the
/// password rule and no command is sent.
#[tokio::test]
async fn a_password_of_two_byte_characters_is_refused_before_any_command() -> TestResult {
    let fixture = Fixture::new().await?;
    let operator = fixture.login("operator").await?;
    let before = fixture.handle().request_log().len();

    let answer = fixture
        .post_form(
            &format!("{PAGE}/network-add"),
            &operator,
            &new_network("network-5", "ssid-5", &TWO_BYTE.repeat(40)),
        )
        .await?;

    assert_eq!(answer.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert!(
        text(answer)
            .await?
            .contains(&en(keys::WEB_WIFI_NETWORK_PSK_RULE))
    );
    assert_eq!(commands_since(&fixture, before), Vec::<String>::new());
    Ok(())
}

/// The form takes the passwords the domain takes and no others: 8 to 63 printable ASCII
/// characters, or exactly 64 hexadecimal digits.
///
/// A password the domain takes reaches the router (its first command is sent); one it refuses
/// answers the form with the password rule, sends no command, and is shown nowhere in the
/// answer.
#[tokio::test]
async fn the_form_takes_the_passwords_the_domain_takes() -> TestResult {
    for (label, password, taken) in [
        ("7 characters", "a".repeat(7), false),
        ("8 characters", "a".repeat(8), true),
        ("63 characters", "a".repeat(63), true),
        ("64 hexadecimal digits", "aF09".repeat(16), true),
        (
            "64 characters that are not hexadecimal",
            "g".repeat(64),
            false,
        ),
        ("65 hexadecimal digits", "a".repeat(65), false),
    ] {
        let fixture = Fixture::new().await?;
        let operator = fixture.login("operator").await?;
        let before = fixture.handle().request_log().len();

        let answer = fixture
            .post_form(
                &format!("{PAGE}/network-add"),
                &operator,
                &new_network("network-5", "ssid-5", &password),
            )
            .await?;
        let status = answer.status();
        let page = text(answer).await?;
        let sent = commands_since(&fixture, before);

        if taken {
            assert_ne!(status, StatusCode::UNPROCESSABLE_ENTITY, "{label}");
            assert_eq!(
                sent.first().map(String::as_str),
                Some("mws wlan network-5"),
                "{label}"
            );
        } else {
            assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{label}");
            assert!(
                page.contains(&en(keys::WEB_WIFI_NETWORK_PSK_RULE)),
                "{label}: {page}"
            );
            assert!(!page.contains(&password), "{label}");
            assert_eq!(sent, Vec::<String>::new(), "{label}");
        }
    }
    Ok(())
}

/// A name of more than 32 bytes, an id with a slash, a name the router lists and an id that
/// differs from a listed one by its letter case are refused with their field messages, and no
/// command is sent.
#[tokio::test]
async fn a_name_or_an_id_the_router_would_refuse_is_refused_before_any_command() -> TestResult {
    let fixture = Fixture::new().await?;
    for line in [
        "mws wlan network-1",
        "mws wlan network-1 ssid name ssid-1",
        "mws wlan network-1 enable",
    ] {
        assert!(fixture.handle().configure(line), "{line}");
    }
    let operator = fixture.login("operator").await?;
    let before = fixture.handle().request_log().len();
    let password = password();
    for (id, ssid, rule) in [
        ("network-5", "s".repeat(33), keys::WEB_WIFI_SSID_ERROR),
        (
            "network-5",
            "\u{1f600}".repeat(9),
            keys::WEB_WIFI_SSID_ERROR,
        ),
        (
            "net/5",
            "ssid-5".to_owned(),
            keys::WEB_WIFI_NETWORK_ID_ERROR,
        ),
        (
            "network-5",
            "ssid-1".to_owned(),
            keys::WEB_WIFI_NETWORK_SSID_EXISTS,
        ),
        (
            "NETWORK-1",
            "ssid-5".to_owned(),
            keys::WEB_WIFI_NETWORK_ID_EXISTS,
        ),
    ] {
        let answer = fixture
            .post_form(
                &format!("{PAGE}/network-add"),
                &operator,
                &new_network(id, &ssid, &password),
            )
            .await?;
        assert_eq!(answer.status(), StatusCode::UNPROCESSABLE_ENTITY, "{id}");
        let page = text(answer).await?;
        assert!(page.contains(&en(rule)), "{id} {ssid}: {page}");
    }
    assert_eq!(commands_since(&fixture, before), Vec::<String>::new());
    Ok(())
}

/// A viewer can neither open nor submit the radio option and the standard dialogs: the routes
/// answer 403 and nothing reaches the router.
#[tokio::test]
async fn a_viewer_cannot_open_or_submit_the_radio_option_and_standard_dialogs() -> TestResult {
    let fixture = Fixture::new().await?;
    let viewer = fixture.login("viewer").await?;
    let before = fixture.handle().request_log().len();
    let option = format!("{PAGE}/radio-option?name=WifiMaster0&option=tx-burst");
    let standard = format!("{PAGE}/standard?name=WifiMaster0");

    for (path, value) in [(&option, "on"), (&standard, "N")] {
        let dialog = fixture.get(path, &viewer).await?;
        assert_eq!(dialog.status(), StatusCode::FORBIDDEN, "GET {path}");
        let submitted = fixture
            .post(path, &viewer, &form(&[("value", value)]))
            .await?;
        assert_eq!(submitted.status(), StatusCode::FORBIDDEN, "POST {path}");
    }

    assert_eq!(commands_since(&fixture, before), Vec::<String>::new());
    let requests_after = fixture.handle().request_log().len();
    assert_eq!(requests_after, before, "refused before any request");
    Ok(())
}
