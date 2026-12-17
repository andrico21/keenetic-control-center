//! Connecting a station: built down and read back, then brought up, with every field checked
//! before anything is sent.

#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    clippy::tests_outside_test_module,
    reason = "integration tests use assertions and a boxed error result"
)]

mod support;
#[path = "uplink_support/helpers.rs"]
#[expect(
    dead_code,
    reason = "each integration crate uses only the helpers it needs"
)]
mod uplink_support;

use kcc_domain::{
    DomainError,
    wifi::uplink::{
        self,
        add::UplinkAddError,
        spec::{UplinkSecurity, UplinkSpec},
    },
};
use kcc_rci::ObjectName;
use kcc_testkit::model::Firmware;
use secrecy::SecretString;

use crate::{
    support::{Fixture, PROFILES, TestResult},
    uplink_support::{
        OTHER, STATION, complete, connect, holds, lines_received, requests, row, wpa2,
    },
};

/// A station is built down by one change, read back, and brought up by a second one.
#[tokio::test]
async fn a_station_is_built_down_and_verified_before_it_is_brought_up() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn(firmware).await?;

        let outcome = connect(&fixture, &complete(STATION)?).await?;
        let sent = requests(&fixture);
        let made = row(&fixture, STATION).await?;
        let neighbour = row(&fixture, OTHER).await?;
        fixture.shutdown().await?;

        assert!(outcome.is_ok(), "{firmware:?}: {outcome:?}");
        let [build, enable] = sent.as_slice() else {
            return Err(format!("{firmware:?}: two changes, not {sent:?}").into());
        };
        assert_eq!(build.len(), 4, "{build:?}");
        assert!(
            build
                .first()
                .is_some_and(|line| line == &format!("interface {STATION} ssid \"ssid-5\"")),
            "{build:?}"
        );
        assert!(build.iter().all(|line| !line.ends_with(" up")), "{build:?}");
        assert_eq!(enable, &[format!("interface {STATION} up")]);
        assert!(made.up && made.password_set, "{made:?}");
        assert_eq!(made.ssid.as_deref(), Some("ssid-5"));
        assert_eq!(made.security, ["wpa2"]);
        assert_eq!(made.description.as_deref(), Some("provider-5"));
        assert!(!neighbour.is_configured(), "{neighbour:?}");
    }
    Ok(())
}

/// An open network sends neither a security nor a password line.
#[tokio::test]
async fn an_open_network_sends_no_security_and_no_password_line() -> TestResult {
    let fixture = Fixture::spawn(Firmware::V5_1).await?;
    let name: ObjectName = STATION.parse()?;
    let spec = UplinkSpec::new(name, "ssid-5".to_owned(), UplinkSecurity::Open);

    let outcome = connect(&fixture, &spec).await?;
    let sent = requests(&fixture);
    let made = row(&fixture, STATION).await?;
    fixture.shutdown().await?;

    assert!(outcome.is_ok(), "{outcome:?}");
    let [build, _enable] = sent.as_slice() else {
        return Err(format!("two changes, not {sent:?}").into());
    };
    assert_eq!(build.len(), 1, "{build:?}");
    assert!(
        made.up && !made.password_set && made.security.is_empty(),
        "{made:?}"
    );
    Ok(())
}

/// The station must be listed with the router's exact spelling: a case variant, a number or a
/// station the router lacks sends nothing.
#[tokio::test]
async fn a_station_the_router_does_not_list_exactly_is_refused_before_a_request() -> TestResult {
    for typed in [
        "wifimaster0/wifistation0",
        "WifiMaster0/wifistation0",
        "WifiMaster0/WifiStation1",
        "WifiStation0",
        "0",
        "Bridge0",
    ] {
        let fixture = Fixture::spawn(Firmware::V5_1).await?;
        let before = lines_received(&fixture);
        let name: ObjectName = typed.parse()?;
        let mut spec = wpa2(STATION)?;
        spec.station = name;

        let outcome = connect(&fixture, &spec).await?;
        let plan = uplink::plan_connect(fixture.context(), &spec).await;
        let sent = lines_received(&fixture);
        fixture.shutdown().await?;

        assert!(
            matches!(
                outcome,
                Err(UplinkAddError::Domain(DomainError::ItemAbsent))
            ),
            "{typed}: {outcome:?}"
        );
        assert!(matches!(plan, Err(DomainError::ItemAbsent)), "{typed}");
        assert_eq!(sent, before, "{typed}");
    }
    Ok(())
}

/// A station that already holds a connection is refused: the build would overwrite it.
#[tokio::test]
async fn a_station_that_already_holds_a_connection_is_refused() -> TestResult {
    for held in [
        "ssid foreign-5",
        "up",
        "encryption wpa2",
        "authentication wpa-psk ns3 AAAAAAAAAAAAAAAA",
    ] {
        let fixture = Fixture::spawn(Firmware::V5_1).await?;
        assert!(
            fixture
                .handle()
                .configure(&format!("interface {STATION} {held}"))
        );
        let before = lines_received(&fixture);

        let outcome = connect(&fixture, &wpa2(STATION)?).await?;
        let sent = lines_received(&fixture);
        fixture.shutdown().await?;

        assert!(
            matches!(
                outcome,
                Err(UplinkAddError::Domain(DomainError::ItemExists))
            ),
            "{held}: {outcome:?}"
        );
        assert_eq!(sent, before, "{held}");
    }
    Ok(())
}

/// An edit of a valid connection that breaks one rule.
type Edit = Box<dyn Fn(&mut UplinkSpec)>;

/// A rule of a field is checked in the planner, so the Web, the command line and the tools
/// share it, and nothing is sent for a field that breaks one.
#[tokio::test]
async fn a_field_that_breaks_a_rule_is_refused_before_a_request() -> TestResult {
    let long = "x".repeat(33);
    let short = "short";
    let many = "p".repeat(64);
    let cases: Vec<(&str, Edit)> = vec![
        ("empty ssid", Box::new(|spec| spec.ssid = String::new())),
        ("long ssid", Box::new(move |spec| spec.ssid = long.clone())),
        (
            "control ssid",
            Box::new(|spec| spec.ssid = "a\nb".to_owned()),
        ),
        (
            "short password",
            Box::new(move |spec| spec.password = Some(SecretString::from(short))),
        ),
        (
            "non-hex long password",
            Box::new(move |spec| spec.password = Some(SecretString::from(many.clone()))),
        ),
        ("missing password", Box::new(|spec| spec.password = None)),
        (
            "empty description",
            Box::new(|spec| spec.description = Some(String::new())),
        ),
        (
            "control description",
            Box::new(|spec| spec.description = Some("a\u{7}b".to_owned())),
        ),
        (
            "password on an open network",
            Box::new(|spec| spec.security = UplinkSecurity::Open),
        ),
    ];
    for (what, edit) in cases {
        let fixture = Fixture::spawn(Firmware::V5_1).await?;
        let before = lines_received(&fixture);
        let mut spec = wpa2(STATION)?;
        edit(&mut spec);

        let outcome = connect(&fixture, &spec).await?;
        let sent = lines_received(&fixture);
        fixture.shutdown().await?;

        assert!(
            matches!(
                outcome,
                Err(UplinkAddError::Domain(DomainError::Validation {
                    issues: _
                }))
            ),
            "{what}: {outcome:?}"
        );
        assert_eq!(sent, before, "{what}");
    }
    Ok(())
}

/// A name or description that looks like a second command stays data: the router receives
/// the station's lines only, and the quotes of the value are escaped.
#[tokio::test]
async fn a_hostile_name_never_becomes_a_second_command() -> TestResult {
    let fixture = Fixture::spawn(Firmware::V5_1).await?;
    let mut spec = wpa2(STATION)?;
    spec.ssid = "a\" ; no interface Bridge0".to_owned();
    spec.description = Some("b\" ; no interface Bridge0".to_owned());

    let outcome = connect(&fixture, &spec).await?;
    let sent = lines_received(&fixture);
    let bridge = holds(&fixture, "interface Bridge0")?;
    fixture.shutdown().await?;

    assert!(outcome.is_ok(), "{outcome:?}");
    assert!(bridge, "the neighbour interface stays");
    assert!(
        sent.iter().all(|line| {
            line.starts_with(&format!("interface {STATION} ")) || line == "<secret-bearing line>"
        }),
        "{sent:?}"
    );
    Ok(())
}

/// A router that acknowledges the lines and keeps its old state fails the read-back: the
/// connection is not reported as made.
#[tokio::test]
async fn a_router_that_acknowledges_the_lines_and_keeps_its_state_fails_the_read_back() -> TestResult
{
    let faults = kcc_testkit::FaultInjection::default().silent_noop_path("parse");
    let fixture = Fixture::spawn_with_faults(Firmware::V5_1, faults).await?;

    let outcome = connect(&fixture, &complete(STATION)?).await?;
    let made = row(&fixture, STATION).await?;
    fixture.shutdown().await?;

    assert!(outcome.is_err(), "{outcome:?}");
    assert!(!made.is_configured(), "{made:?}");
    Ok(())
}
