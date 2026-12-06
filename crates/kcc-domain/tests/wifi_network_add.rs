//! Adding a Wi-Fi network never leaves a half-made one.
//!
//! The network is built and verified before it is enabled, and a change that fails is
//! followed by the removal of the network.

#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    clippy::tests_outside_test_module,
    reason = "integration tests use assertions and a boxed error result"
)]

mod support;

use std::process;

use kcc_app::workflow::WorkflowError;
use kcc_config::config_text::{flatten, parse};
use kcc_domain::{
    DomainError,
    wifi::{
        self,
        network_add::NetworkAddError,
        network_plan::apply_network_add,
        network_spec::{NetworkEncryption, NetworkSpec},
    },
};
use kcc_rci::ObjectName;
use kcc_testkit::{FaultInjection, model::Firmware};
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

/// The parser lines of each request that sent any, in order; a secret-bearing line is shown
/// as a placeholder.
fn requests(fixture: &Fixture) -> Vec<Vec<String>> {
    fixture
        .handle()
        .request_log()
        .iter()
        .map(|record| {
            record
                .commands()
                .map(|line| line.unwrap_or("<secret-bearing line>").to_owned())
                .collect::<Vec<_>>()
        })
        .filter(|lines| !lines.is_empty())
        .collect()
}

/// Whether the router's running configuration holds a line that starts with `prefix`.
fn holds(fixture: &Fixture, prefix: &str) -> TestResult<bool> {
    let ast = parse(&fixture.handle().running_config_text())?;
    Ok(flatten(&ast)
        .iter()
        .any(|line| line.to_string().starts_with(prefix)))
}

/// The router's networks that carry `id`.
async fn networks_of(fixture: &Fixture, id: &str) -> TestResult<Vec<wifi::Network>> {
    Ok(wifi::networks::read(fixture.context())
        .await?
        .into_iter()
        .filter(|network| network.id == id)
        .collect())
}

/// Adds `spec` on `fixture` with a fresh change set.
async fn add(fixture: &Fixture, spec: &NetworkSpec) -> TestResult<Result<(), NetworkAddError>> {
    let mut changes = fixture.changes().await?;
    let outcome = apply_network_add(&mut changes, fixture.context(), spec).await;
    drop(changes);
    Ok(outcome.map(drop))
}

/// A network is built by one change, read back, and enabled by a second one.
#[tokio::test]
async fn a_network_is_built_and_verified_before_it_is_enabled() -> TestResult {
    let fixture = Fixture::spawn(Firmware::V5_1).await?;
    let password = marker("password");

    let outcome = add(&fixture, &network_five(&password)?).await?;
    let sent = requests(&fixture);
    let networks = networks_of(&fixture, "network-5").await?;
    fixture.shutdown().await?;

    assert!(outcome.is_ok(), "{outcome:?}");
    let [build, enable] = sent.as_slice() else {
        return Err(format!("two changes, not {sent:?}").into());
    };
    assert_eq!(build.len(), 6, "{build:?}");
    assert_eq!(
        build.first().map(String::as_str),
        Some("mws wlan network-5")
    );
    assert!(
        build.iter().all(|line| !line.ends_with(" enable")),
        "{build:?}"
    );
    assert_eq!(enable, &["mws wlan network-5 enable".to_owned()]);
    let [network] = networks.as_slice() else {
        return Err("one network".into());
    };
    assert_eq!(network.enabled, Some(true));
    assert!(network.password_set);
    Ok(())
}

/// A refusal of any line of the addition leaves no network on the router.
///
/// Each of the seven lines is refused in turn. The router runs the rest of a batch, so the
/// network is half made when the failure arrives: it is removed again, and the error says so.
#[tokio::test]
async fn a_refused_line_of_an_added_network_leaves_no_network_behind() -> TestResult {
    for refused in [
        "mws wlan network-5",
        " ssid name",
        "wpa psk",
        " encryption wpa3",
        " bind Bridge0",
        " band all",
        "network-5 enable",
    ] {
        let faults = FaultInjection::default().fail_parse_matching(refused, 1);
        let fixture = Fixture::spawn_with_faults(Firmware::V5_1, faults).await?;

        let outcome = add(&fixture, &network_five(&marker("password"))?).await?;
        let left = networks_of(&fixture, "network-5").await?;
        let residue = holds(&fixture, "mws wlan network-5")?;
        fixture.shutdown().await?;

        assert!(
            matches!(outcome, Err(NetworkAddError::Removed { source: _ })),
            "{refused}: {outcome:?}"
        );
        assert!(left.is_empty() && !residue, "{refused}: {left:?}");
    }
    Ok(())
}

/// A network the router fails to remove again is reported and, never enabled, stays disabled.
#[tokio::test]
async fn a_network_that_cannot_be_removed_after_a_failure_is_reported_and_stays_disabled()
-> TestResult {
    let faults = FaultInjection::default()
        .fail_parse_matching("wpa psk", 1)
        .fail_parse_matching("no mws wlan network-5", 1);
    let fixture = Fixture::spawn_with_faults(Firmware::V5_1, faults).await?;

    let outcome = add(&fixture, &network_five(&marker("password"))?).await?;
    let left = networks_of(&fixture, "network-5").await?;
    fixture.shutdown().await?;

    assert!(
        matches!(
            outcome,
            Err(NetworkAddError::NotRemoved {
                source: _,
                removal: _
            })
        ),
        "{outcome:?}"
    );
    let [network] = left.as_slice() else {
        return Err("the network stays".into());
    };
    assert_ne!(network.enabled, Some(true));
    assert!(!network.password_set);
    Ok(())
}

/// A refused enabling and a refused removal leave a complete network that is disabled.
#[tokio::test]
async fn a_refused_enabling_and_a_refused_removal_leave_a_disabled_network() -> TestResult {
    let faults = FaultInjection::default()
        .fail_parse_matching("network-5 enable", 1)
        .fail_parse_matching("no mws wlan network-5", 1);
    let fixture = Fixture::spawn_with_faults(Firmware::V5_1, faults).await?;

    let outcome = add(&fixture, &network_five(&marker("password"))?).await?;
    let left = networks_of(&fixture, "network-5").await?;
    fixture.shutdown().await?;

    assert!(
        matches!(
            outcome,
            Err(NetworkAddError::NotRemoved {
                source: _,
                removal: _
            })
        ),
        "{outcome:?}"
    );
    let [network] = left.as_slice() else {
        return Err("the network stays".into());
    };
    assert_ne!(network.enabled, Some(true));
    assert!(network.password_set);
    Ok(())
}

/// A change set that meets a foreign change sends nothing and creates nothing.
#[tokio::test]
async fn an_add_that_meets_a_foreign_change_sends_nothing_and_creates_nothing() -> TestResult {
    let fixture = Fixture::spawn(Firmware::V5_1).await?;
    let mut changes = fixture.changes().await?;
    assert!(
        fixture
            .handle()
            .configure("interface Bridge0 description foreign")
    );

    let outcome = apply_network_add(
        &mut changes,
        fixture.context(),
        &network_five(&marker("password"))?,
    )
    .await;
    drop(changes);
    let sent = requests(&fixture);
    let left = networks_of(&fixture, "network-5").await?;
    fixture.shutdown().await?;

    assert!(
        matches!(
            &outcome,
            Err(NetworkAddError::NotCreated { source })
                if matches!(**source, WorkflowError::Conflict { agent: _ })
        ),
        "{outcome:?}"
    );
    assert_eq!(sent, Vec::<Vec<String>>::new());
    assert_eq!(left, Vec::<wifi::Network>::new());
    Ok(())
}

/// An add that loses the race for its id sends nothing and leaves the winner's network alone.
#[tokio::test]
async fn an_add_that_loses_the_race_for_an_id_leaves_the_winners_network_alone() -> TestResult {
    let fixture = Fixture::spawn(Firmware::V5_1).await?;
    let mut changes = fixture.changes().await?;
    let winner = [
        "mws wlan network-5",
        "mws wlan network-5 ssid name winner-5",
        "mws wlan network-5 bind Bridge0",
        "mws wlan network-5 enable",
    ];
    for line in winner {
        assert!(fixture.handle().configure(line), "{line}");
    }

    let outcome = apply_network_add(
        &mut changes,
        fixture.context(),
        &network_five(&marker("password"))?,
    )
    .await;
    drop(changes);
    let sent = requests(&fixture);
    let kept = winner
        .iter()
        .map(|line| holds(&fixture, line))
        .collect::<TestResult<Vec<_>>>()?;
    fixture.shutdown().await?;

    assert!(
        matches!(
            outcome,
            Err(NetworkAddError::Domain(DomainError::Validation {
                issues: _
            }))
        ),
        "{outcome:?}"
    );
    assert_eq!(sent, Vec::<Vec<String>>::new());
    assert_eq!(kept, [true; 4]);
    Ok(())
}
