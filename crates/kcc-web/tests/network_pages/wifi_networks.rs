//! The Wi-Fi page's networks and radio options.
//!
//! The table, the settings dialogs, the option, mobility domain and standard dialogs, the
//! write-only 802.11r key, adding a network and deleting one after its id was typed.

use std::{fs, process};

use axum::http::StatusCode;
use kcc_i18n::keys;
use kcc_testkit::{FakeRouter, RequestRecord, model::Profile};

use crate::support::{
    outcome::TestResult,
    page::{en, en_with, form, text},
    web::Fixture,
};

/// The page under test.
const PAGE: &str = "/ui/r/home/wifi";

/// Every command the router received after its first `before` requests, a secret-bearing
/// line shown as a marker, in the order received.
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

/// Asserts that the router received no command after its first `before` requests.
fn assert_quiet(fixture: &Fixture, before: usize) {
    assert_eq!(commands_since(fixture, before), Vec::<String>::new());
}

/// The router's running configuration text.
fn running(fixture: &Fixture) -> String {
    fixture.handle().running_config_text()
}

/// A marker that no page, router answer or log carries unless it was planted.
fn marker(kind: &str) -> String {
    format!("planted-{kind}-{}", process::id())
}

/// A fixture whose router holds two networks, the second bound to another segment, each with
/// an 802.11r key and a password built from `key` and `password`.
async fn fixture_with_networks(key: &str, password: &str) -> TestResult<Fixture> {
    let fixture = Fixture::with_router(FakeRouter::builder(Profile::default()).build()?).await?;
    for (number, segment) in [(1_u8, "Bridge0"), (2, "Bridge1")] {
        for tail in [
            String::new(),
            format!(" ssid name ssid-{number}"),
            format!(" wpa psk {password}"),
            " encryption wpa2".to_owned(),
            format!(" bind {segment}"),
            " band all".to_owned(),
            " enable".to_owned(),
            " ft enable".to_owned(),
            format!(" ft iapp key {key}"),
        ] {
            let line = format!("mws wlan network-{number}{tail}");
            assert!(fixture.handle().configure(&line), "{line}");
        }
    }
    Ok(fixture)
}

/// The dialog or settings route of `action` for the network `name`.
fn route(action: &str, name: &str, extra: &str) -> String {
    format!("{PAGE}/{action}?name={name}{extra}")
}

#[tokio::test]
async fn each_role_sees_the_networks_and_only_the_controls_it_may_use() -> TestResult {
    let (key, password) = (marker("key"), marker("password"));
    let fixture = fixture_with_networks(&key, &password).await?;
    let settings = "hx-get=\"/ui/r/home/wifi/network?name=network-1\"";
    let add = "hx-get=\"/ui/r/home/wifi/network-add\"";
    let remove = "hx-get=\"/ui/r/home/wifi/network-remove?name=network-1\"";
    for (account, changes) in [("viewer", false), ("operator", true), ("admin", true)] {
        let browser = fixture.login(account).await?;
        let response = fixture.get(PAGE, &browser).await?;
        assert_eq!(response.status(), StatusCode::OK, "{account}");
        let page = text(response).await?;
        for shown in [
            en(keys::WEB_WIFI_NETWORKS),
            "ssid-1".to_owned(),
            "ssid-2".to_owned(),
            "Bridge1".to_owned(),
        ] {
            assert!(page.contains(&shown), "{account} misses {shown}");
        }
        assert!(page.contains(settings), "{account}: Settings opens");
        assert_eq!(page.contains(add), changes, "{account}: the Add button");
        assert_eq!(page.contains(remove), changes, "{account}: Delete");
        assert!(
            !page.contains(&key) && !page.contains(&password),
            "{account}: a secret on the page"
        );
    }
    let viewer = fixture.login("viewer").await?;
    let before = fixture.handle().request_log().len();
    for refused in [
        fixture
            .post(
                &route("network-option", "network-1", "&option=client-isolation"),
                &viewer,
                &form(&[("value", "on")]),
            )
            .await?,
        fixture
            .post(
                &format!("{PAGE}/network-remove"),
                &viewer,
                &form(&[
                    ("object", "network-1"),
                    ("confirm", "yes"),
                    ("confirm_name", "network-1"),
                ]),
            )
            .await?,
        fixture
            .post(
                &format!("{PAGE}/network-add"),
                &viewer,
                &form(&[("id", "network-3")]),
            )
            .await?,
    ] {
        assert_eq!(refused.status(), StatusCode::FORBIDDEN, "the routes check");
    }
    assert_quiet(&fixture, before);
    Ok(())
}

#[tokio::test]
async fn a_router_that_keeps_no_group_shows_the_empty_state_and_the_add_button() -> TestResult {
    let fixture = Fixture::new().await?;
    let operator = fixture.login("operator").await?;
    let page = text(fixture.get(PAGE, &operator).await?).await?;
    assert!(page.contains(&en(keys::WEB_WIFI_NETWORKS_NONE)), "{page}");
    assert!(page.contains("hx-get=\"/ui/r/home/wifi/network-add\""));
    Ok(())
}

#[tokio::test]
async fn a_networks_settings_list_its_options_and_never_a_secret() -> TestResult {
    let (key, password) = (marker("key"), marker("password"));
    let fixture = fixture_with_networks(&key, &password).await?;
    let viewer = fixture.login("viewer").await?;
    let read_only = text(
        fixture
            .get(&route("network", "network-1", ""), &viewer)
            .await?,
    )
    .await?;
    for shown in [
        "ssid-1",
        "Bridge0",
        &en(keys::WEB_INTERNET_SET),
        &en(keys::WEB_WIFI_NETWORK_FAST_TRANSITION),
    ] {
        assert!(read_only.contains(shown), "{shown}: {read_only}");
    }
    assert!(
        !read_only.contains("wifi/network-option"),
        "viewer: no Edit"
    );
    let operator = fixture.login("operator").await?;
    let editable = text(
        fixture
            .get(&route("network", "network-1", ""), &operator)
            .await?,
    )
    .await?;
    for control in [
        "wifi/network-option?name=network-1&#38;option=band-steering",
        "wifi/network-option?name=network-1&#38;option=client-isolation",
        "wifi/network-option?name=network-1&#38;option=protected-setup",
        "wifi/network-mdid?name=network-1",
        "wifi/network-ft-key?name=network-1",
        "wifi/network-ft-key/clear?name=network-1",
    ] {
        assert!(
            editable.contains(control),
            "operator misses {control}: {editable}"
        );
    }
    let missing = fixture
        .get(&route("network", "network-9", ""), &operator)
        .await?;
    assert_eq!(missing.status(), StatusCode::NOT_FOUND);
    assert!(!editable.contains(&key) && !editable.contains(&password));
    Ok(())
}

#[tokio::test]
async fn a_network_option_is_chosen_applied_and_read_back_under_its_own_id() -> TestResult {
    let fixture = fixture_with_networks(&marker("key"), &marker("password")).await?;
    let operator = fixture.login("operator").await?;
    let dialog = text(
        fixture
            .get(
                &route("network-option", "network-1", "&option=client-isolation"),
                &operator,
            )
            .await?,
    )
    .await?;
    assert!(
        dialog.contains("<option value=\"on\">") && dialog.contains("<option value=\"off\">"),
        "{dialog}"
    );
    let before = fixture.handle().request_log().len();
    let response = fixture
        .post(
            &route("network-option", "network-1", "&option=client-isolation"),
            &operator,
            &form(&[("value", "on")]),
        )
        .await?;
    assert_eq!(response.status(), StatusCode::OK);
    let answer = text(response).await?;
    assert_eq!(
        commands_since(&fixture, before),
        ["mws wlan network-1 peer-isolation"]
    );
    assert!(running(&fixture).contains("peer-isolation"));
    assert!(
        answer.contains("id=\"net-region\"") && answer.contains("id=\"network-1\""),
        "the region is read back: {answer}"
    );
    let invalid = fixture
        .post(
            &route("network-option", "network-1", "&option=client-isolation"),
            &operator,
            &form(&[("value", "maybe")]),
        )
        .await?;
    assert_eq!(invalid.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let after = fixture.handle().request_log().len();
    let off = fixture
        .post(
            &route("network-option", "network-1", "&option=client-isolation"),
            &operator,
            &form(&[("value", "off")]),
        )
        .await?;
    assert_eq!(off.status(), StatusCode::OK);
    assert_eq!(
        commands_since(&fixture, after),
        ["no mws wlan network-1 peer-isolation"]
    );
    Ok(())
}

#[tokio::test]
async fn an_option_of_a_network_or_radio_the_router_lacks_is_a_404_that_sends_nothing() -> TestResult
{
    let fixture = fixture_with_networks(&marker("key"), &marker("password")).await?;
    let operator = fixture.login("operator").await?;
    let before = fixture.handle().request_log().len();
    for path in [
        route("network-option", "network-9", "&option=client-isolation"),
        route("network-option", "network-1", "&option=no-such-option"),
        route("radio-option", "WifiMaster9", "&option=tx-burst"),
        route(
            "radio-option",
            "WifiMaster0/AccessPoint0",
            "&option=tx-burst",
        ),
        route("network-mdid", "network-9", ""),
        route("standard", "Bridge0", ""),
    ] {
        assert_eq!(
            fixture.get(&path, &operator).await?.status(),
            StatusCode::NOT_FOUND,
            "GET {path}"
        );
        let posted = fixture
            .post(&path, &operator, &form(&[("value", "on")]))
            .await?;
        assert_eq!(posted.status(), StatusCode::NOT_FOUND, "POST {path}");
    }
    assert_quiet(&fixture, before);
    Ok(())
}

#[tokio::test]
async fn the_mobility_domain_is_four_hex_digits_and_empty_removes_it() -> TestResult {
    let fixture = fixture_with_networks(&marker("key"), &marker("password")).await?;
    let operator = fixture.login("operator").await?;
    let path = route("network-mdid", "network-1", "");
    let before = fixture.handle().request_log().len();
    for bad in ["12", "12345", "zz11"] {
        let refused = fixture
            .post(&path, &operator, &form(&[("value", bad)]))
            .await?;
        assert_eq!(refused.status(), StatusCode::UNPROCESSABLE_ENTITY, "{bad}");
        assert!(
            text(refused)
                .await?
                .contains(&en(keys::WEB_WIFI_MDID_ERROR))
        );
    }
    assert_quiet(&fixture, before);
    let set = fixture
        .post(&path, &operator, &form(&[("value", " 1a2B ")]))
        .await?;
    assert_eq!(set.status(), StatusCode::OK);
    assert!(
        running(&fixture).contains("ft mdid 1a2B"),
        "{}",
        running(&fixture)
    );
    let cleared = fixture
        .post(&path, &operator, &form(&[("value", "")]))
        .await?;
    assert_eq!(cleared.status(), StatusCode::OK);
    assert!(!running(&fixture).contains("ft mdid"));
    Ok(())
}

#[tokio::test]
async fn the_ft_key_is_write_only_and_reaches_only_the_router() -> TestResult {
    let (old, new) = (marker("old-key"), marker("new-key"));
    let fixture = fixture_with_networks(&old, &marker("password")).await?;
    let operator = fixture.login("operator").await?;
    let path = route("network-ft-key", "network-1", "");
    let dialog = text(fixture.get(&path, &operator).await?).await?;
    assert!(
        !dialog.contains(&old),
        "the dialog never holds the stored key"
    );
    let mismatch = fixture
        .post_form(
            &path,
            &operator,
            &[("secret", &new), ("secret_again", "different-12")],
        )
        .await?;
    assert_eq!(mismatch.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let short = fixture
        .post_form(
            &path,
            &operator,
            &[("secret", "short"), ("secret_again", "short")],
        )
        .await?;
    assert_eq!(short.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert!(
        text(short)
            .await?
            .contains(&en_with(keys::WEB_SECRET_FT_RULE, &[]))
    );
    let before = fixture.handle().request_log().len();
    let response = fixture
        .post_form(
            &path,
            &operator,
            &[("secret", &new), ("secret_again", &new)],
        )
        .await?;
    assert_eq!(response.status(), StatusCode::OK);
    let answer = text(response).await?;
    assert!(
        !answer.contains(&new) && !answer.contains(&old),
        "no key in the answer"
    );
    assert_eq!(commands_since(&fixture, before), ["<secret-bearing line>"]);
    assert!(running(&fixture).contains(&new));
    let audit = fs::read_to_string(fixture.state_dir().join("audit.log")).unwrap_or_default();
    assert!(
        !audit.contains(&new) && !audit.contains(&old),
        "the audit entry names no key"
    );
    let cleared = fixture
        .post(
            &format!("{PAGE}/network-ft-key/clear?name=network-1"),
            &operator,
            "",
        )
        .await?;
    assert_eq!(cleared.status(), StatusCode::OK);
    assert!(!running(&fixture).contains(&new));
    assert!(
        running(&fixture).contains(&old),
        "the other network keeps its key"
    );
    Ok(())
}

#[tokio::test]
async fn a_network_is_added_from_its_dialog_and_deleted_after_its_id_is_typed() -> TestResult {
    let password = marker("new-password");
    let fixture = fixture_with_networks(&marker("key"), &marker("password")).await?;
    let operator = fixture.login("operator").await?;
    let dialog = text(
        fixture
            .get(&format!("{PAGE}/network-add"), &operator)
            .await?,
    )
    .await?;
    for shown in [
        "name=\"id\"",
        "name=\"ssid\"",
        "name=\"secret\"",
        "name=\"secret_again\"",
        "<option value=\"Bridge0\">Bridge0</option>",
        "<option value=\"wpa3\">",
    ] {
        assert!(dialog.contains(shown), "{shown}: {dialog}");
    }
    let before = fixture.handle().request_log().len();
    let bad = fixture
        .post_form(
            &format!("{PAGE}/network-add"),
            &operator,
            &[
                ("id", "network-1"),
                ("ssid", ""),
                ("secret", "short"),
                ("secret_again", "short"),
                ("segment", "Bridge9"),
                ("encryption", "wep"),
            ],
        )
        .await?;
    assert_eq!(bad.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let refusal = text(bad).await?;
    for rule in [
        keys::WEB_WIFI_NETWORK_ID_EXISTS,
        keys::WEB_WIFI_SSID_ERROR,
        keys::WEB_WIFI_NETWORK_PSK_RULE,
        keys::WEB_WIFI_NETWORK_SEGMENT_ERROR,
        keys::WEB_WIFI_SECURITY_ERROR,
    ] {
        assert!(refusal.contains(&en(rule)), "{rule:?}: {refusal}");
    }
    assert_quiet(&fixture, before);
    let added = fixture
        .post_form(
            &format!("{PAGE}/network-add"),
            &operator,
            &[
                ("id", "network-3"),
                ("ssid", "ssid-3"),
                ("secret", &password),
                ("secret_again", &password),
                ("segment", "Bridge0"),
                ("encryption", "wpa3"),
            ],
        )
        .await?;
    assert_eq!(added.status(), StatusCode::OK);
    let answer = text(added).await?;
    assert!(answer.contains("ssid-3") && !answer.contains(&password));
    let lines = commands_since(&fixture, before);
    assert_eq!(lines.len(), 7, "{lines:?}");
    assert_eq!(
        lines.first().map(String::as_str),
        Some("mws wlan network-3")
    );
    assert!(
        !running(&fixture).contains(&password),
        "the router stores the password encoded"
    );
    Ok(())
}

#[tokio::test]
async fn a_network_is_deleted_only_after_its_id_is_typed() -> TestResult {
    let fixture = fixture_with_networks(&marker("key"), &marker("password")).await?;
    let operator = fixture.login("operator").await?;
    let confirm = text(
        fixture
            .get(&route("network-remove", "network-2", ""), &operator)
            .await?,
    )
    .await?;
    assert!(confirm.contains("network-2"));
    let after = fixture.handle().request_log().len();
    let mistyped = fixture
        .post(
            &format!("{PAGE}/network-remove"),
            &operator,
            &form(&[
                ("object", "network-2"),
                ("confirm", "yes"),
                ("confirm_name", "network-1"),
            ]),
        )
        .await?;
    assert_eq!(mistyped.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert_quiet(&fixture, after);
    let removed = fixture
        .post(
            &format!("{PAGE}/network-remove"),
            &operator,
            &form(&[
                ("object", "network-2"),
                ("confirm", "yes"),
                ("confirm_name", "network-2"),
            ]),
        )
        .await?;
    assert_eq!(removed.status(), StatusCode::OK);
    assert_eq!(
        commands_since(&fixture, after),
        [
            "system configuration fail-safe timer reboot 300",
            "no mws wlan network-2",
            "no system configuration fail-safe timer",
        ],
        "network-2 is bound to a segment the router does not list: a management change"
    );
    let config = running(&fixture);
    assert!(!config.contains("network-2") && config.contains("network-1"));
    Ok(())
}

#[tokio::test]
async fn radio_options_are_listed_and_changed_from_the_radio_dialog() -> TestResult {
    let fixture = Fixture::new().await?;
    let viewer = fixture.login("viewer").await?;
    let read_only = text(
        fixture
            .get(&route("settings", "WifiMaster0", ""), &viewer)
            .await?,
    )
    .await?;
    for shown in [
        en(keys::WEB_WIFI_OPTION_TX_BURST),
        en(keys::WEB_WIFI_OPTION_QAM256),
        en(keys::WEB_WIFI_OPTION_DEFAULT),
    ] {
        assert!(read_only.contains(&shown), "{shown}: {read_only}");
    }
    assert!(!read_only.contains("wifi/radio-option"), "viewer: no Edit");
    let operator = fixture.login("operator").await?;
    let editable = text(
        fixture
            .get(&route("settings", "WifiMaster0", ""), &operator)
            .await?,
    )
    .await?;
    for control in [
        "wifi/radio-option?name=WifiMaster0&#38;option=tx-burst",
        "wifi/radio-option?name=WifiMaster0&#38;option=target-wake-time",
        "wifi/standard?name=WifiMaster0",
    ] {
        assert!(editable.contains(control), "operator misses {control}");
    }
    assert!(!editable.contains("option=qam256"), "256-QAM is shown only");
    let before = fixture.handle().request_log().len();
    let applied = fixture
        .post(
            &route("radio-option", "WifiMaster0", "&option=tx-burst"),
            &operator,
            &form(&[("value", "on")]),
        )
        .await?;
    assert_eq!(applied.status(), StatusCode::OK);
    assert_eq!(
        commands_since(&fixture, before),
        ["interface WifiMaster0 tx-burst"]
    );
    let standard = text(
        fixture
            .get(&route("standard", "WifiMaster0", ""), &operator)
            .await?,
    )
    .await?;
    assert!(
        standard.contains("<option value=\"N\">N</option>"),
        "{standard}"
    );
    let refused = fixture
        .post(
            &route("standard", "WifiMaster0", ""),
            &operator,
            &form(&[("value", "ac")]),
        )
        .await?;
    assert_eq!(refused.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let after = fixture.handle().request_log().len();
    let set = fixture
        .post(
            &route("standard", "WifiMaster0", ""),
            &operator,
            &form(&[("value", "B")]),
        )
        .await?;
    assert_eq!(set.status(), StatusCode::OK);
    assert_eq!(
        commands_since(&fixture, after),
        ["interface WifiMaster0 compatibility B"]
    );
    Ok(())
}
