//! The dashboard cards' reads: `show media` and `show ndns` on the default (page) cadence.
//!
//! A page subscription reads both once per heavy round, never on the light rounds between,
//! and leaves the metrics-only items unread; a failing read publishes `Null` for that item
//! and the round still succeeds.

use core::{error::Error, time::Duration};

use kcc_app::poller::{PollIntervals, Poller};
use kcc_testkit::{FakeRouter, FaultInjection, model::Profile};
use serde_json::Value;
use tempfile::TempDir;
use tokio::time::timeout;

use super::{count, registry_for};

/// Light rounds back to back, heavy items once in the test's lifetime.
const fn fast_light_slow_heavy() -> PollIntervals {
    PollIntervals::new(
        Duration::from_millis(1),
        Duration::from_secs(600),
        Duration::from_secs(600),
        Duration::from_secs(600),
    )
}

/// Three page rounds ask `show media` and `show ndns` once (the heavy round) and publish
/// both answers in every snapshot; the metrics-only reads stay unasked.
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    reason = "integration-test assertions and fixtures define the contract"
)]
#[tokio::test]
async fn a_page_subscription_reads_the_card_items_once_per_heavy_round()
-> Result<(), Box<dyn Error>> {
    let directory = TempDir::new()?;
    let router = FakeRouter::builder(Profile::default()).build()?;
    let (registry, handle) = registry_for(&directory, router).await?;
    let poller = Poller::with_intervals(registry, fast_light_slow_heavy());
    let mut results = poller.subscribe("router").await;
    while poller.light_rounds("router").await < 3 {
        timeout(Duration::from_secs(10), results.changed()).await??;
    }
    let snapshot = results.borrow_and_update().clone().ok_or("no result")??;

    let log = handle.request_log();
    assert!(
        count(&log, "/rci/show/system", None) >= 3,
        "light rounds ran"
    );
    assert_eq!(
        count(&log, "/rci/show/media", None),
        1,
        "media per heavy round"
    );
    assert_eq!(
        count(&log, "/rci/show/ndns", None),
        1,
        "ndns per heavy round"
    );
    for metrics_only in ["/rci/show/mws/member", "/rci/show/ip/dhcp/bindings"] {
        assert_eq!(count(&log, metrics_only, None), 0, "{metrics_only}");
    }
    assert!(
        snapshot.media.get("Media0").is_some_and(Value::is_object),
        "media keyed by medium name"
    );
    assert!(snapshot.ndns.get("name").is_some(), "the KeenDNS state");
    handle.shutdown().await?;
    Ok(())
}

/// A router that fails both card reads still publishes its round, with `Null` for each.
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    reason = "integration-test assertions and fixtures define the contract"
)]
#[tokio::test]
async fn failing_card_reads_publish_null_and_keep_the_round() -> Result<(), Box<dyn Error>> {
    let directory = TempDir::new()?;
    let faults = FaultInjection::default()
        .fail_read_matching("show/media", 100)
        .fail_read_matching("show/ndns", 100);
    let router = FakeRouter::builder(Profile::default())
        .faults(faults)
        .build()?;
    let (registry, handle) = registry_for(&directory, router).await?;
    let poller = Poller::with_intervals(registry, fast_light_slow_heavy());
    let mut results = poller.subscribe("router").await;
    timeout(Duration::from_secs(10), results.changed()).await??;
    let snapshot = results.borrow_and_update().clone().ok_or("no result")??;

    assert_eq!(snapshot.media, Value::Null, "media");
    assert_eq!(snapshot.ndns, Value::Null, "ndns");
    assert!(snapshot.system.is_object(), "the rest of the round");
    handle.shutdown().await?;
    Ok(())
}
