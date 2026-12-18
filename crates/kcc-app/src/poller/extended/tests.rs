//! Unit tests of the extended items: fallback logging and the up and WAN interface sets.

extern crate alloc;

use alloc::sync::Arc;
use core::{error::Error, net::SocketAddr};

use kcc_rci::RciClient;
use kcc_testkit::{DEFAULT_PASSWORD, FakeRouter, FaultInjection, log_capture, model::Profile};
use serde_json::{Value, json};
use tempfile::TempDir;
use url::Url;

use super::{card_items, or_logged, up_interface_ids, wan_subset};
use crate::{
    permissions::{Permission, Role},
    persist::StateStore,
    poller::PollError,
    registry::{ManagedRouterProfile, RouterRegistry},
    settings::OutboundConfig,
};

/// A client for the fake router at `address`, registered as `id`.
async fn client_of(
    directory: &TempDir,
    id: &str,
    address: SocketAddr,
) -> Result<Arc<RciClient>, Box<dyn Error>> {
    let password = kcc_testkit::write_secret_file(directory.path(), "password", DEFAULT_PASSWORD)?;
    let outbound = OutboundConfig {
        allow_loopback: true,
        ..OutboundConfig::default()
    };
    let registry = Arc::new(RouterRegistry::new(
        StateStore::open(&directory.path().join("state"))?,
        &[],
        &outbound,
    )?);
    let profile = ManagedRouterProfile::new(
        id.to_owned(),
        Url::parse(&format!("http://{address}"))?,
        "admin".to_owned(),
        password,
    );
    let admin = Role::new("admin".to_owned(), Permission::ALL, vec!["*".to_owned()]);
    registry.create(&admin, profile).await?;
    Ok(registry.client(id).await?)
}

/// Todo 9: the same item failing for two different causes is logged once per cause,
/// each line naming its own cause class.
#[tokio::test]
async fn distinct_causes_of_one_item_are_each_logged() -> Result<(), Box<dyn Error>> {
    let (captured, _guard) = log_capture::start();
    let directory = TempDir::new()?;
    let (address, handle) = FakeRouter::builder(Profile::default())
        .build()?
        .serve(([127, 0, 0, 1], 0).into())
        .await?;
    let client = client_of(&directory, "cause-router", address).await?;

    for cause in ["http_500", "timeout", "http_500"] {
        let read = Err(PollError::request(cause));
        let value = or_logged(read, Value::Null, (&client, "show media"));
        assert_eq!(value, Value::Null, "the fallback is returned");
    }

    let lines: Vec<String> = captured
        .lines_at("DEBUG")
        .into_iter()
        .filter(|line| line.contains("telemetry item unavailable"))
        .collect();
    assert_eq!(lines.len(), 2, "{lines:?}");
    let causes: Vec<bool> = [("cause=http_500"), ("cause=timeout")]
        .iter()
        .zip(&lines)
        .map(|(cause, line)| line.contains(cause))
        .collect();
    assert_eq!(causes, [true, true], "{lines:?}");
    handle.shutdown().await?;
    Ok(())
}

/// Todo 9: an item that falls back to `Null` is logged at DEBUG once per router and
/// item however often it is read, and the other items stay unaffected.
#[tokio::test]
async fn a_missing_item_logs_its_cause_once_per_item() -> Result<(), Box<dyn Error>> {
    let (captured, _guard) = log_capture::start();
    let directory = TempDir::new()?;
    let fake = FakeRouter::builder(Profile::default())
        .faults(FaultInjection::default().fail_read_matching("show/media", 100))
        .build()?;
    let (address, handle) = fake.serve(([127, 0, 0, 1], 0).into()).await?;
    let client = client_of(&directory, "lab-router", address).await?;

    let first = card_items(&client).await;
    let second = card_items(&client).await;

    assert_eq!(
        (first.0, second.0),
        (Value::Null, Value::Null),
        "media falls back"
    );
    assert!(first.1.is_object(), "other items are read");
    let lines: Vec<String> = captured
        .lines_at("DEBUG")
        .into_iter()
        .filter(|line| line.contains("telemetry item unavailable"))
        .collect();
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert!(
        lines.iter().all(|line| line.contains("router=lab-router")
            && line.contains("item=show media")
            && line.contains("cause=http_500")),
        "{lines:?}"
    );
    handle.shutdown().await?;
    Ok(())
}

/// Only interfaces in state `up` get counters; the WAN subset keeps the given ids.
#[test]
fn up_interfaces_and_wan_subset() {
    let interfaces = json!({
        "ISP": {"id": "ISP", "state": "up", "global": true},
        "Port1": {"id": "Port1", "state": "down"},
        "Bridge0": {"id": "Bridge0", "state": "up"}
    });
    assert_eq!(up_interface_ids(&interfaces), ["Bridge0", "ISP"], "up only");
    let counters = json!({"ISP": {"rxbytes": 1_u8}, "Bridge0": {"rxbytes": 2_u8}});
    assert_eq!(
        wan_subset(&counters, &["ISP".to_owned(), "Gone".to_owned()]),
        json!({"ISP": {"rxbytes": 1_u8}}),
        "subset"
    );
}
