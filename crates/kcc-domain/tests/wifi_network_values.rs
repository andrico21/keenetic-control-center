//! The values of a new Wi-Fi network the router would refuse are refused by its plan before any
//! request is sent.

#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    clippy::tests_outside_test_module,
    reason = "integration tests use assertions and a boxed error result"
)]

mod support;

use std::process;

use kcc_catalog::ValidationIssue;
use kcc_domain::{
    DomainError,
    wifi::{
        network_plan::plan_network_add,
        network_spec::{NetworkEncryption, NetworkSpec},
    },
};
use kcc_rci::ObjectName;
use kcc_testkit::{RequestRecord, model::Firmware};
use secrecy::SecretString;

use crate::support::{Fixture, TestResult};

/// A marker that no router or kcc text carries unless it was planted.
fn marker(kind: &str) -> String {
    format!("planted-{kind}-{}", process::id())
}

/// The spec of the network `id`, named `ssid`, with `password`, on `Bridge0`.
fn spec(id: &str, ssid: &str, password: &str) -> TestResult<NetworkSpec> {
    Ok(NetworkSpec::new(
        ObjectName::try_from(id.to_owned())?,
        ssid.to_owned(),
        SecretString::from(password.to_owned()),
        ObjectName::try_from("Bridge0".to_owned())?,
        NetworkEncryption::Wpa3,
    ))
}

/// The spec of the network `network-5` the tests add.
fn network_five(password: &str) -> TestResult<NetworkSpec> {
    spec("network-5", "ssid-5", password)
}

/// The requests the router received, and the parser lines among them.
fn counts(fixture: &Fixture) -> (usize, usize) {
    let log = fixture.handle().request_log();
    (
        log.len(),
        log.iter().flat_map(RequestRecord::commands).count(),
    )
}

/// What the plan refuses for `spec`: the fields of its validation findings, and the requests
/// and parser lines the router received while planning.
async fn refusal(
    fixture: &Fixture,
    spec: &NetworkSpec,
) -> TestResult<(Vec<String>, (usize, usize))> {
    let (requests_before, lines_before) = counts(fixture);
    let planned = plan_network_add(fixture.context(), spec).await;
    let (requests_after, lines_after) = counts(fixture);
    let fields = match planned {
        Err(DomainError::Validation { issues }) => issues
            .into_iter()
            .map(|issue| {
                if let ValidationIssue::InvalidValue { field } = &issue {
                    Ok(field.clone())
                } else {
                    Err(format!("{issue:?}"))
                }
            })
            .collect::<Result<Vec<_>, _>>()?,
        other => return Err(format!("refused as invalid, not {other:?}").into()),
    };
    Ok((
        fields,
        (
            requests_after.saturating_sub(requests_before),
            lines_after.saturating_sub(lines_before),
        ),
    ))
}

/// A password the router refuses is refused before any request.
///
/// The router takes 8 to 63 printable ASCII characters or exactly 64 hexadecimal digits. A
/// password of 64 characters that are not hexadecimal, of 65 characters, of 40 two-byte
/// characters (80 bytes) or with a control character, and one shorter than 8, would be sent
/// as it is and refused by the router.
#[tokio::test]
async fn a_password_the_router_would_refuse_is_refused_before_any_request() -> TestResult {
    let fixture = Fixture::spawn(Firmware::V5_1).await?;
    let base = marker("password");
    for (label, password) in [
        ("7 characters", "a".repeat(7)),
        ("64 characters that are not hexadecimal", "g".repeat(64)),
        ("65 hexadecimal digits", "a".repeat(65)),
        ("40 two-byte characters", "\u{e9}".repeat(40)),
        ("a control character", format!("{base}\t")),
        ("a character above ASCII", format!("{base}\u{e9}")),
    ] {
        let (fields, sent) = refusal(&fixture, &network_five(&password)?).await?;
        assert_eq!((fields, sent), (vec!["psk".to_owned()], (0, 0)), "{label}");
    }
    for (label, password) in [
        ("8 characters", "a".repeat(8)),
        ("63 characters", "a b".repeat(21)),
        ("64 hexadecimal digits", "aF09".repeat(16)),
    ] {
        let planned = plan_network_add(fixture.context(), &network_five(&password)?).await;
        assert!(planned.is_ok(), "{label}: {planned:?}");
    }
    fixture.shutdown().await?;
    Ok(())
}

/// A name or an id the router would refuse is refused before any request.
///
/// A name is 1 to 32 bytes: 33 bytes, nine four-byte characters (36 bytes), an empty name
/// and one with a control character are refused. An id keeps to letters, digits, `-` and
/// `_`, as the Web page takes it, and to 32 bytes, whichever surface it came from.
#[tokio::test]
async fn a_name_or_an_id_the_router_would_refuse_is_refused_before_any_request() -> TestResult {
    let fixture = Fixture::spawn(Firmware::V5_1).await?;
    let password = marker("password");
    for (label, ssid) in [
        ("33 bytes", "s".repeat(33)),
        ("nine four-byte characters", "\u{1f600}".repeat(9)),
        ("empty", String::new()),
        ("a control character", "ssid\n5".to_owned()),
    ] {
        let (fields, sent) = refusal(&fixture, &spec("network-5", &ssid, &password)?).await?;
        assert_eq!((fields, sent), (vec!["ssid".to_owned()], (0, 0)), "{label}");
    }
    for id in ["a/b", "a:b", "a.b", &"n".repeat(33)] {
        let (fields, sent) = refusal(&fixture, &spec(id, "ssid-5", &password)?).await?;
        assert_eq!((fields, sent), (vec!["id".to_owned()], (0, 0)), "{id}");
    }
    for (label, ssid) in [
        ("32 bytes", "s".repeat(32)),
        ("eight four-byte characters", "\u{1f600}".repeat(8)),
    ] {
        let planned =
            plan_network_add(fixture.context(), &spec("network-5", &ssid, &password)?).await;
        assert!(planned.is_ok(), "{label}: {planned:?}");
    }
    fixture.shutdown().await?;
    Ok(())
}

/// An id that differs from a listed one only by letter case or leading zeros, and a name the
/// router lists already, are refused: a router that folds them would overwrite the network.
#[tokio::test]
async fn an_id_or_a_name_that_clashes_with_a_listed_network_is_refused() -> TestResult {
    let fixture = Fixture::spawn(Firmware::V5_1).await?;
    for line in [
        "mws wlan network-1",
        "mws wlan network-1 ssid name host-1",
        "mws wlan 7",
        "mws wlan 7 ssid name host-7",
    ] {
        assert!(fixture.handle().configure(line), "{line}");
    }
    let password = marker("password");
    for (id, ssid) in [
        ("network-1", "ssid-5"),
        ("NETWORK-1", "ssid-5"),
        ("Network-01", "ssid-5"),
        ("7", "ssid-5"),
        ("07", "ssid-5"),
        ("0007", "ssid-5"),
    ] {
        let (fields, (_requests, lines)) = refusal(&fixture, &spec(id, ssid, &password)?).await?;
        assert_eq!((fields, lines), (vec!["id".to_owned()], 0), "{id}");
    }
    let (fields, (_requests, lines)) =
        refusal(&fixture, &spec("network-5", "host-7", &password)?).await?;
    assert_eq!((fields, lines), (vec!["ssid".to_owned()], 0));
    for id in ["network-10", "network-2", "70", "17"] {
        let planned = plan_network_add(fixture.context(), &spec(id, "ssid-5", &password)?).await;
        assert!(planned.is_ok(), "{id}: {planned:?}");
    }
    fixture.shutdown().await?;
    Ok(())
}
