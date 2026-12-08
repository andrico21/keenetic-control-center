//! What a failed Wi-Fi network addition leaves on the router and says it left.
//!
//! The removal that follows a failure runs only for a network that holds what the addition set. A network
//! the router fails to remove, or a router that cannot be read after the failure, is reported
//! with what is known about it.

#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    clippy::tests_outside_test_module,
    reason = "integration tests use assertions and a boxed error result"
)]

mod support;

use std::process;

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

use crate::support::{Fixture, TestResult};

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

/// The router's networks that carry the id `network-5`.
async fn network_five_on(fixture: &Fixture) -> TestResult<Vec<wifi::Network>> {
    Ok(wifi::networks::read(fixture.context())
        .await?
        .into_iter()
        .filter(|network| network.id == "network-5")
        .collect())
}

/// Adds `network-5` on `fixture` with a fresh change set.
async fn add(fixture: &Fixture) -> TestResult<Result<(), NetworkAddError>> {
    let mut changes = fixture.changes().await?;
    let outcome = apply_network_add(&mut changes, fixture.context(), &network_five()?).await;
    drop(changes);
    Ok(outcome.map(drop))
}

/// How many requests a clean addition makes before its `nth` change, counting from 0: the
/// requests that carry parser lines are the changes.
async fn requests_before_change(nth: usize) -> TestResult<u64> {
    let fixture = Fixture::spawn(Firmware::V5_1).await?;
    let outcome = add(&fixture).await?;
    let before = fixture
        .handle()
        .request_log()
        .iter()
        .enumerate()
        .filter(|(_, record)| record.commands().next().is_some())
        .nth(nth)
        .map(|(index, _record)| index);
    fixture.shutdown().await?;
    assert!(outcome.is_ok(), "{outcome:?}");
    Ok(u64::try_from(
        before.ok_or("the clean addition has that change")?,
    )?)
}

/// A network the router fails to remove again is reported and, never enabled, stays disabled.
#[tokio::test]
async fn a_network_that_cannot_be_removed_after_a_failure_is_reported_and_stays_disabled()
-> TestResult {
    let faults = FaultInjection::default()
        .fail_parse_matching("wpa psk", 1)
        .fail_parse_matching("no mws wlan network-5", 1);
    let fixture = Fixture::spawn_with_faults(Firmware::V5_1, faults).await?;

    let outcome = add(&fixture).await?;
    let left = network_five_on(&fixture).await?;
    fixture.shutdown().await?;

    assert!(
        matches!(
            outcome,
            Err(NetworkAddError::NotRemoved {
                source: _,
                removal: _,
                may_be_enabled: false
            })
        ),
        "{outcome:?}"
    );
    assert_eq!(
        outcome.as_ref().err().and_then(NetworkAddError::left),
        Some(keys::DOMAINS_WIFI_NETWORK_NOT_REMOVED)
    );
    let [network] = left.as_slice() else {
        return Err("the network stays".into());
    };
    assert_ne!(network.enabled, Some(true));
    assert!(!network.password_set);
    Ok(())
}

/// A refused enabling and a refused removal leave a complete network that may be enabled.
///
/// The outcome says the network may be enabled because the enabling line was sent; the
/// router here refused it, so the network is disabled.
#[tokio::test]
async fn a_refused_enabling_and_a_refused_removal_leave_a_complete_network_that_may_be_enabled()
-> TestResult {
    let faults = FaultInjection::default()
        .fail_parse_matching("network-5 enable", 1)
        .fail_parse_matching("no mws wlan network-5", 1);
    let fixture = Fixture::spawn_with_faults(Firmware::V5_1, faults).await?;

    let outcome = add(&fixture).await?;
    let left = network_five_on(&fixture).await?;
    fixture.shutdown().await?;

    assert!(
        matches!(
            outcome,
            Err(NetworkAddError::NotRemoved {
                source: _,
                removal: _,
                may_be_enabled: true
            })
        ),
        "{outcome:?}"
    );
    assert_eq!(
        outcome.as_ref().err().and_then(NetworkAddError::left),
        Some(keys::DOMAINS_WIFI_NETWORK_NOT_REMOVED_ENABLED)
    );
    let [network] = left.as_slice() else {
        return Err("the network stays".into());
    };
    assert_ne!(network.enabled, Some(true));
    assert!(network.password_set);
    Ok(())
}

/// A router that cannot be read after the failure keeps whatever it holds, and the outcome
/// says only what is known.
///
/// The router answers HTTP 500 from the change that fails on, so the compensation cannot read
/// the networks to see whether the network is the addition's: it removes nothing. A failure
/// of the build says the network, if there is one, was not enabled; a failure of the enabling
/// says it may be.
#[tokio::test]
async fn a_router_that_cannot_be_read_after_a_failure_is_left_as_it_is_and_the_outcome_says_so()
-> TestResult {
    for (change, enabling) in [(0, false), (1, true)] {
        let healthy_requests = requests_before_change(change).await?;
        let faults = FaultInjection::default().fail_after_requests(healthy_requests);
        let fixture = Fixture::spawn_with_faults(Firmware::V5_1, faults).await?;

        let outcome = add(&fixture).await?;
        let received = lines_received(&fixture);
        fixture.shutdown().await?;

        assert!(
            matches!(
                &outcome,
                Err(NetworkAddError::Unread { source: _, may_be_enabled }) if *may_be_enabled == enabling
            ),
            "change {change}: {outcome:?}"
        );
        assert_eq!(
            outcome.as_ref().err().and_then(NetworkAddError::left),
            Some(if enabling {
                keys::DOMAINS_WIFI_NETWORK_UNREAD_ENABLED
            } else {
                keys::DOMAINS_WIFI_NETWORK_UNREAD
            }),
            "change {change}"
        );
        assert!(
            received.iter().all(|line| !line.starts_with("no mws wlan")),
            "change {change}: {received:?}"
        );
    }
    Ok(())
}

/// A network whose id only starts with the added id is not taken for the addition's.
///
/// Every line of the build is refused, so nothing of `network-5` exists, while the router lists
/// `network-50` with other values. The compensation finds no network of the id and says so: it
/// neither removes `network-50` nor reports it as a foreign network of the id.
#[tokio::test]
async fn a_neighbour_whose_id_starts_with_the_added_id_is_not_taken_for_the_addition() -> TestResult
{
    let faults = FaultInjection::default().fail_parse_matching("mws wlan network-5", 6);
    let fixture = Fixture::spawn_with_faults(Firmware::V5_1, faults).await?;
    for line in [
        "mws wlan network-50",
        "mws wlan network-50 ssid name neighbour-50",
        "mws wlan network-50 bind Bridge1",
        "mws wlan network-50 encryption wpa2",
    ] {
        assert!(fixture.handle().configure(line), "{line}");
    }

    let outcome = add(&fixture).await?;
    let received = lines_received(&fixture);
    let networks = wifi::networks::read(fixture.context()).await?;
    fixture.shutdown().await?;

    assert!(
        matches!(outcome, Err(NetworkAddError::NotCreated { source: _ })),
        "{outcome:?}"
    );
    assert!(
        received.iter().all(|line| !line.starts_with("no mws wlan")),
        "{received:?}"
    );
    let [neighbour] = networks.as_slice() else {
        return Err("only the neighbour is listed".into());
    };
    assert_eq!(neighbour.id, "network-50");
    assert_eq!(neighbour.ssid.as_deref(), Some("neighbour-50"));
    Ok(())
}
