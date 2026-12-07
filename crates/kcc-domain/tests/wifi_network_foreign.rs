//! The compensation of a failed Wi-Fi network addition removes only a network the addition
//! made.
//!
//! Somebody else may create a network of the same id, or change the one the addition built,
//! while the addition prepares (the startup configuration is backed up first) or between its
//! two changes. An addition whose own preparation is refused as a conflict sent nothing, and
//! a network that is not the one the addition built is left alone.

#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    clippy::tests_outside_test_module,
    reason = "integration tests use assertions and a boxed error result"
)]

mod support;

use core::time::Duration;
use std::process;

use kcc_app::workflow::WorkflowError;
use kcc_config::config_text::{flatten, parse};
use kcc_domain::wifi::{
    self,
    network_add::NetworkAddError,
    network_plan::apply_network_add,
    network_spec::{NetworkEncryption, NetworkSpec},
};
use kcc_i18n::keys;
use kcc_rci::ObjectName;
use kcc_testkit::{FaultInjection, RequestRecord, model::Firmware};
use secrecy::SecretString;
use tokio::time::timeout;

use crate::support::{Fixture, TestResult};

/// How long a test waits for the request that lets somebody else act.
const WAIT: Duration = Duration::from_secs(20);

/// The latency of every router answer: somebody else's change lands while the request that
/// triggered it waits to be answered.
const LATENCY: Duration = Duration::from_millis(60);

/// The lines of a network somebody else creates under the id the addition wants.
const FOREIGN: [&str; 4] = [
    "mws wlan network-5",
    "mws wlan network-5 ssid name foreign-5",
    "mws wlan network-5 bind Bridge0",
    "mws wlan network-5 enable",
];

/// The `nth` request of `method` to `path` that the router logs after the ones it has logged
/// already.
#[derive(Clone, Copy)]
struct Moment {
    /// The HTTP method.
    method: &'static str,
    /// The path.
    path: &'static str,
    /// Which of the later requests, from 1.
    nth: usize,
}

/// The read of `show last-change`, which every conflict check makes.
const fn last_change(nth: usize) -> Moment {
    Moment {
        method: "GET",
        path: "/rci/show/last-change",
        nth,
    }
}

/// The spec of the network `network-5` the tests add, on `Bridge0`.
fn network_five() -> TestResult<NetworkSpec> {
    Ok(NetworkSpec::new(
        ObjectName::try_from("network-5".to_owned())?,
        "ssid-5".to_owned(),
        SecretString::from(format!("planted-password-{}", process::id())),
        ObjectName::try_from("Bridge0".to_owned())?,
        NetworkEncryption::Wpa3,
    ))
}

/// How many requests of `moment`'s kind the router has logged.
fn logged(fixture: &Fixture, moment: Moment) -> usize {
    fixture
        .handle()
        .request_log()
        .iter()
        .filter(|record| record.method().as_str() == moment.method && record.path() == moment.path)
        .count()
}

/// Every parser line the router received, in order.
fn lines_received(fixture: &Fixture) -> Vec<String> {
    fixture
        .handle()
        .request_log()
        .iter()
        .flat_map(RequestRecord::commands)
        .map(|line| line.unwrap_or("<secret-bearing line>").to_owned())
        .collect()
}

/// Whether the router's running configuration holds a line that starts with `prefix`.
fn holds(fixture: &Fixture, prefix: &str) -> TestResult<bool> {
    let ast = parse(&fixture.handle().running_config_text())?;
    Ok(flatten(&ast)
        .iter()
        .any(|line| line.to_string().starts_with(prefix)))
}

/// Adds `network-5` while somebody else makes `lines` on the router at `moment`.
async fn add_while(
    fixture: &Fixture,
    moment: Moment,
    lines: &[&str],
) -> TestResult<Result<(), NetworkAddError>> {
    let mut changes = fixture.changes().await?;
    let handle = fixture.handle();
    let awaited = logged(fixture, moment).saturating_add(moment.nth);
    let spec = network_five()?;
    let meddling = async {
        timeout(
            WAIT,
            handle.wait_for_requests(moment.method, moment.path, awaited),
        )
        .await?;
        for line in lines {
            assert!(handle.configure(line), "{line}");
        }
        TestResult::Ok(())
    };
    let (outcome, meddled) = tokio::join!(
        apply_network_add(&mut changes, fixture.context(), &spec),
        meddling
    );
    drop(changes);
    meddled?;
    Ok(outcome.map(drop))
}

/// A router that is slow to answer.
async fn slow_router() -> TestResult<Fixture> {
    Fixture::spawn_with_faults(Firmware::V5_1, FaultInjection::default().latency(LATENCY)).await
}

/// A network that somebody else creates under the id while the addition prepares is left
/// alone, and the addition sends nothing.
///
/// The addition reads the networks, checks that nobody changed the router, backs up the
/// startup configuration and checks again before it sends its first line. Whoever creates the
/// network meanwhile makes a conflict, which is raised before the addition sent anything: no
/// network of the addition exists, so none is removed.
#[tokio::test]
async fn a_network_created_by_somebody_else_while_the_add_prepares_is_left_alone() -> TestResult {
    for (when, moment) in [
        ("before the first conflict check", last_change(1)),
        (
            "while the startup configuration is backed up",
            Moment {
                method: "GET",
                path: "/ci/startup-config.txt",
                nth: 1,
            },
        ),
        ("before the second conflict check", last_change(2)),
    ] {
        let fixture = slow_router().await?;

        let outcome = add_while(&fixture, moment, &FOREIGN).await?;
        let received = lines_received(&fixture);
        let kept = FOREIGN
            .iter()
            .map(|line| holds(&fixture, line))
            .collect::<TestResult<Vec<_>>>()?;
        fixture.shutdown().await?;

        assert!(
            matches!(
                &outcome,
                Err(NetworkAddError::NotCreated { source })
                    if matches!(**source, WorkflowError::Conflict { agent: _ })
            ),
            "{when}: {outcome:?}"
        );
        assert_eq!(received, Vec::<String>::new(), "{when}");
        assert_eq!(kept, [true; 4], "{when}");
    }
    Ok(())
}

/// A network that somebody else changed after the addition built it is left alone.
///
/// The enabling is refused as a conflict. The router then lists the id with a name, segment or
/// security the addition did not set: it is not the network the addition built, so the
/// removal is not sent, and the outcome says so.
#[tokio::test]
async fn a_network_somebody_else_changed_after_it_was_built_is_left_alone() -> TestResult {
    for edit in [
        "mws wlan network-5 ssid name foreign-edit",
        "mws wlan network-5 encryption wpa2",
        "mws wlan network-5 bind Bridge1",
    ] {
        let fixture = slow_router().await?;

        let outcome = add_while(&fixture, last_change(4), &[edit]).await?;
        let received = lines_received(&fixture);
        let kept = holds(&fixture, edit)?;
        fixture.shutdown().await?;

        assert!(
            matches!(
                &outcome,
                Err(NetworkAddError::NotOurs { source })
                    if matches!(**source, WorkflowError::Conflict { agent: _ })
            ),
            "{edit}: {outcome:?}"
        );
        assert_eq!(
            outcome.as_ref().err().and_then(NetworkAddError::left),
            Some(keys::DOMAINS_WIFI_NETWORK_NOT_OURS),
            "{edit}"
        );
        assert!(
            received.iter().all(|line| !line.starts_with("no mws wlan")),
            "{edit}: {received:?}"
        );
        assert!(kept, "{edit}");
    }
    Ok(())
}

/// A change between the two changes that leaves the name, segment and security the addition
/// set alone does not leave the network the addition built behind: it is removed again.
///
/// Somebody else's change of another setting is not what the addition built, so the check
/// that spares a network others changed does not see it: the change of an option the addition
/// did not set (client isolation) is lost with the network, which is the limit of that check.
#[tokio::test]
async fn a_foreign_change_that_spares_what_the_build_set_still_removes_the_built_network()
-> TestResult {
    for (when, line, survives) in [
        (
            "another interface",
            "interface Bridge0 description foreign",
            true,
        ),
        (
            "an option the addition did not set",
            "mws wlan network-5 peer-isolation",
            false,
        ),
    ] {
        let fixture = slow_router().await?;

        let outcome = add_while(&fixture, last_change(4), &[line]).await?;
        let networks = wifi::networks::read(fixture.context()).await?;
        let kept = holds(&fixture, line)?;
        fixture.shutdown().await?;

        assert!(
            matches!(
                &outcome,
                Err(NetworkAddError::Removed { source })
                    if matches!(**source, WorkflowError::Conflict { agent: _ })
            ),
            "{when}: {outcome:?}"
        );
        assert_eq!(networks, Vec::<wifi::Network>::new(), "{when}");
        assert_eq!(kept, survives, "{when}");
    }
    Ok(())
}
