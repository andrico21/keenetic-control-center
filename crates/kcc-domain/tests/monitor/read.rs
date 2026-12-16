//! The reads: the capture rules from the running configuration, the status in the shape the
//! router answered, the self-test as rows.

use kcc_domain::monitor::read;
use kcc_testkit::model::Firmware;
use serde_json::{Value, json};

use crate::{
    helpers::configure,
    support::{Fixture, TestResult},
};

/// The real-shape status of a KN-1811 on 5.1.10, on synthetic values.
const CAPTURED: &str = include_str!(
    "../../../kcc-testkit/fixtures/KN-1811/real-5.1.10/show-monitor-capture-interface-status.json"
);

/// The captured status reads into one row per interface, with the counters and the flag.
#[tokio::test]
async fn the_captured_status_reads_into_one_row_per_interface() -> TestResult {
    let captured: Value = serde_json::from_str(CAPTURED)?;
    let fixture = Fixture::spawn_with_show(
        Firmware::V5_1,
        [("monitor/capture/interface/status", captured)],
    )
    .await?;
    let rows = read::status(fixture.context()).await?;
    assert_eq!(rows.len(), 2);
    let names: Vec<&str> = rows.iter().map(|row| row.interface.as_str()).collect();
    assert_eq!(names, ["Bridge0", "PPPoE0"]);
    assert!(rows.iter().all(|row| !row.started));
    assert!(rows.iter().all(|row| row.frames_captured == Some(0)));
    fixture.shutdown().await?;
    Ok(())
}

/// A status row that does not carry the `started` flag reads as no capture running, so a start
/// is not refused for a capture that is not there.
#[tokio::test]
async fn a_status_row_without_the_started_flag_reads_as_stopped() -> TestResult {
    let fixture = Fixture::spawn_with_show(
        Firmware::V5_1,
        [(
            "monitor/capture/interface/status",
            json!({"monitor": {"capture": {"interface": {"Bridge0": {"statistics": {"frames-captured": 3_u8}}}}}}),
        )],
    )
    .await?;
    let rows = read::status(fixture.context()).await?;
    assert_eq!(rows.len(), 1);
    assert!(rows.iter().all(|row| !row.started));
    assert_eq!(rows.first().and_then(|row| row.frames_captured), Some(3));
    fixture.shutdown().await?;
    Ok(())
}

/// The rules read from the running configuration: every field, the flags, a quoted filter as
/// one value, and a field the domain does not know is ignored.
#[tokio::test]
async fn the_rules_read_from_the_running_configuration() -> TestResult {
    let fixture = Fixture::spawn(Firmware::V5_1).await?;
    configure(
        &fixture,
        &[
            "monitor capture interface Bridge0 timeout 60000",
            "monitor capture interface Bridge0 filter \"tcp port 443\"",
            "monitor capture interface Bridge0 promisc-mode",
            "monitor capture interface ISP capture-size 64",
            "monitor capture interface ISP enable",
        ],
    );
    let rules = read::rules(fixture.context()).await?;
    assert_eq!(rules.len(), 2);
    let bridge = rules
        .iter()
        .find(|rule| rule.interface == "Bridge0")
        .ok_or("no rule")?;
    assert_eq!(bridge.timeout_ms, Some(60_000));
    assert_eq!(bridge.filter.as_deref(), Some("tcp port 443"));
    assert!(bridge.promiscuous && !bridge.enabled && bridge.is_bounded());
    let isp = rules
        .iter()
        .find(|rule| rule.interface == "ISP")
        .ok_or("no rule")?;
    assert!(isp.enabled && isp.is_bounded());
    fixture.shutdown().await?;
    Ok(())
}

/// A router with no capture rule reads as none; the self-test keeps what it answered, bounded
/// in rows and depth.
#[tokio::test]
async fn an_empty_router_has_no_rules_and_the_self_test_is_bounded() -> TestResult {
    let many: Vec<Value> = (0_u32..300).map(|index| json!({"check": index})).collect();
    let fixture = Fixture::spawn_with_show(
        Firmware::V5_1,
        [(
            "self-test",
            json!({"result": many, "deep": {"a": {"b": {"c": {"d": 1_u8}}}}}),
        )],
    )
    .await?;
    assert_eq!(read::rules(fixture.context()).await?, Vec::new());
    assert_eq!(read::status(fixture.context()).await?, Vec::new());
    let rows = read::self_test(fixture.context()).await?;
    assert_eq!(rows.len(), 128);
    assert!(rows.iter().all(|row| row.key.starts_with("result.")));
    fixture.shutdown().await?;
    Ok(())
}
