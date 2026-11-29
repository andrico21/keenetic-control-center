//! A polling round on a router that lacks an optional resource.
//!
//! Capability detection finds `show interface bands` (or `show interface`) absent when the
//! router refuses it with a router error, as KN-1811 on 5.1.10 refuses `show interface
//! bands` with `Mobile::Interface` code `6553609`; the round then neither asks for it nor
//! warns, while a genuine failure of any other read still warns.

use core::{error::Error, time::Duration};
use std::sync::Arc;

use kcc_app::poller::{MetricsCadence, PollIntervals, PollResult, Poller, Snapshot};
use kcc_testkit::{
    FakeRouter, FaultInjection, RequestRecord, log_capture, log_capture::Captured, model::Profile,
};
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::{sync::watch, time::timeout};

use super::{count, registry_for};

/// The refusal KN-1811 on 5.1.10 answers `show interface bands` with.
fn mobile_refusal() -> Value {
    json!({"status": [{
        "status": "error",
        "code": "6553609",
        "ident": "Mobile::Interface",
        "message": "no such resource.",
    }]})
}

/// The refusal a router answers for a node its configuration lacks.
fn configurator_refusal() -> Value {
    json!({"status": [{
        "status": "error",
        "code": "1179781",
        "ident": "Core::Configurator",
        "message": "not found.",
    }]})
}

/// Intervals long enough that a test sees exactly one round.
const fn one_round() -> PollIntervals {
    PollIntervals::new(
        Duration::from_secs(600),
        Duration::from_secs(600),
        Duration::from_secs(600),
        Duration::from_secs(600),
    )
}

/// How a test subscribes to the router.
#[derive(Clone, Copy, Debug)]
enum Subscription {
    /// A page: the default item set.
    Ui,
    /// A metrics subscription: the extended item set.
    Metrics,
}

/// The first snapshot `poller` publishes for the router through `subscription`.
///
/// # Errors
/// A round that does not finish in time or publishes an error.
// NOT cancel-safe: dropped while waiting, the poller task keeps its subscription.
async fn first_snapshot(
    poller: &Arc<Poller>,
    subscription: Subscription,
) -> Result<(Snapshot, watch::Receiver<Option<PollResult>>), Box<dyn Error>> {
    let mut results = match subscription {
        Subscription::Ui => poller.subscribe("router").await,
        Subscription::Metrics => {
            let cadence = MetricsCadence::new(Duration::from_secs(600), Duration::from_secs(600));
            poller.subscribe_metrics("router", cadence).await
        }
    };
    timeout(Duration::from_secs(10), results.changed()).await??;
    let snapshot = results.borrow_and_update().clone().ok_or("no result")??;
    Ok((snapshot, results))
}

/// The WARN lines `captured` holds.
fn warnings(captured: &Captured) -> Vec<String> {
    captured.lines_at("WARN")
}

/// Requests of `log` for `path`.
fn asked(log: &[RequestRecord], path: &str) -> usize {
    count(log, path, None)
}

/// Todo 23: refused `show interface bands` are asked for once and never warned about.
///
/// Only capability detection asks; a polling round logs no warning and still publishes
/// every other item, for a page and for a metrics subscription alike.
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    reason = "integration-test assertions and fixtures define the contract"
)]
#[tokio::test]
async fn refused_bands_are_not_polled_and_not_warned() -> Result<(), Box<dyn Error>> {
    for subscription in [Subscription::Ui, Subscription::Metrics] {
        let (captured, _guard) = log_capture::start();
        let directory = TempDir::new()?;
        let router = FakeRouter::builder(Profile::default())
            .show_fixture("interface/bands", mobile_refusal())
            .build()?;
        let (registry, handle) = registry_for(&directory, router).await?;
        let poller = Poller::with_intervals(registry, one_round());

        let (snapshot, _results) = first_snapshot(&poller, subscription).await?;

        assert_eq!(
            warnings(&captured),
            Vec::<String>::new(),
            "{subscription:?}"
        );
        let log = handle.request_log();
        assert_eq!(
            asked(&log, "/rci/show/interface/bands"),
            1,
            "{subscription:?}: only capability detection asks"
        );
        assert_eq!(snapshot.wifi_summary, Value::Null, "{subscription:?}");
        assert!(
            snapshot
                .info
                .interfaces
                .as_ref()
                .is_some_and(|inventory| inventory.bands.is_none()),
            "{subscription:?}: detection records the bands absent"
        );
        assert!(snapshot.system.is_object(), "{subscription:?}: system");
        assert!(
            snapshot.last_change.is_object(),
            "{subscription:?}: last change"
        );
        assert!(
            snapshot.interfaces_summary.get("Bridge0").is_some(),
            "{subscription:?}: interfaces"
        );
        assert!(
            snapshot.interface_stats.get("ISP").is_some(),
            "{subscription:?}: WAN counters"
        );
        handle.shutdown().await?;
    }
    Ok(())
}

/// Todo 23: a refused `show interface` is asked for once and never warned about.
///
/// Only capability detection asks; a polling round logs no warning, for a page and for a
/// metrics subscription alike.
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    reason = "integration-test assertions and fixtures define the contract"
)]
#[tokio::test]
async fn a_refused_interface_list_is_not_polled_and_not_warned() -> Result<(), Box<dyn Error>> {
    for subscription in [Subscription::Ui, Subscription::Metrics] {
        let (captured, _guard) = log_capture::start();
        let directory = TempDir::new()?;
        let router = FakeRouter::builder(Profile::default())
            .show_fixture("interface", configurator_refusal())
            .build()?;
        let (registry, handle) = registry_for(&directory, router).await?;
        let poller = Poller::with_intervals(registry, one_round());

        let (snapshot, _results) = first_snapshot(&poller, subscription).await?;

        assert_eq!(
            warnings(&captured),
            Vec::<String>::new(),
            "{subscription:?}"
        );
        assert_eq!(
            asked(&handle.request_log(), "/rci/show/interface"),
            1,
            "{subscription:?}: only capability detection asks"
        );
        assert!(snapshot.info.interfaces.is_none(), "{subscription:?}");
        assert_eq!(snapshot.interfaces_summary, Value::Null, "{subscription:?}");
        assert!(snapshot.system.is_object(), "{subscription:?}: system");
        handle.shutdown().await?;
    }
    Ok(())
}

/// Todo 23: genuine failures beside the refused bands still warn.
///
/// A router error on a resource capability detection does not know absent (`show
/// internet`) and an HTTP 500 (`show ip hotspot`) warn one line each in read order, and the
/// round is still published.
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    reason = "integration-test assertions and fixtures define the contract"
)]
#[tokio::test]
async fn genuine_failures_in_the_same_round_still_warn() -> Result<(), Box<dyn Error>> {
    let (captured, _guard) = log_capture::start();
    let directory = TempDir::new()?;
    let router = FakeRouter::builder(Profile::default())
        .show_fixture("interface/bands", mobile_refusal())
        .show_fixture("internet", configurator_refusal())
        .faults(FaultInjection::default().fail_read_matching("show/ip/hotspot", 1))
        .build()?;
    let (registry, handle) = registry_for(&directory, router).await?;
    let poller = Poller::with_intervals(registry, one_round());

    let (snapshot, _results) = first_snapshot(&poller, Subscription::Ui).await?;

    let lines = warnings(&captured);
    let failed: Vec<(bool, bool, bool)> = lines
        .iter()
        .map(|line| {
            (
                line.contains("router request failed"),
                line.contains("path=/rci/show/internet ")
                    && line.contains("cause=router_error")
                    && line.contains("ident=\"Core::Configurator\""),
                line.contains("path=/rci/show/ip/hotspot ") && line.contains("cause=http_500"),
            )
        })
        .collect();
    assert_eq!(
        failed,
        [(true, false, true), (true, true, false)],
        "{lines:?}"
    );
    assert_eq!(snapshot.internet, Value::Null, "the refused item is empty");
    assert!(snapshot.system.is_object(), "system");
    handle.shutdown().await?;
    Ok(())
}
