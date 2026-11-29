//! The record shape KN-1811 5.1.10 writes: a syslog `timestamp` member without a year and
//! the process in `ident`, read by the parser and by the collector.

use core::error::Error;

use kcc_app::settings::Config;
use kcc_telemetry::{
    logs::{parser::parse_records, readers::LogFeed, runtime::Service as LogService},
    metrics::instrumentation::SelfMetrics,
};
use kcc_testkit::entware_install::captured_record;
use prometheus::{Registry, TextEncoder};
use serde_json::{Value, json};
use tracing::{Level, subscriber::set_default};

use super::{
    TestResult, at, client,
    collection::{received, router_with},
    pipeline::Capture,
};

/// The committed real-shape fixture of the captured one-shot log answer.
const REAL_LOG: &str =
    include_str!("../../../kcc-testkit/fixtures/KN-1811/real-5.1.10/show-log.json");

/// A secret-shaped text built at run time: a synthetic MAC and a base64-like blob.
fn planted() -> String {
    format!("02:00:00:00:5e:c7 {}", "QUJD".repeat(6))
}

/// The fixture's records with their ids, in id order.
fn fixture_records() -> Result<Vec<(u64, Value)>, Box<dyn Error>> {
    let answer: Value = serde_json::from_str(REAL_LOG)?;
    let records = answer
        .get("log")
        .and_then(Value::as_object)
        .ok_or("fixture log")?;
    let mut numbered = records
        .iter()
        .map(|(id, record)| Ok((id.parse()?, record.clone())))
        .collect::<Result<Vec<(u64, Value)>, Box<dyn Error>>>()?;
    numbered.sort_by_key(|(id, _record)| *id);
    Ok(numbered)
}

/// Todo 21: a captured-shape record parses: its time comes from the 3-part `timestamp`
/// member, its process from `ident`, its level and label from `message`.
#[test]
fn a_captured_record_parses_with_its_timestamp_and_ident() -> TestResult {
    let now = at(2026, 6, 1, 12, 0, 0)?;
    let response = json!({"log": {
        "9": captured_record(9, "ndm", "I", "Core::Server: started."),
        "10": {"id": 10_u64, "ident": "kernel", "timestamp": "Jan  2 03:04:05",
               "message": {"label": "E", "level": "Error", "message": "usb 1-1: read error.", "repeated": 2_u64}},
    }});

    let parsed = parse_records("home", &response, now)?;

    let [(9, Some(first)), (10, Some(second))] = parsed.entries.as_slice() else {
        return Err(format!("expected two records: {:?}", parsed.entries).into());
    };
    assert_eq!(first.ts, at(2025, 11, 19, 12, 0, 5)?);
    assert_eq!(first.process.as_deref(), Some("ndm"));
    assert_eq!(first.pid, None);
    assert_eq!(first.component.as_deref(), Some("Core::Server"));
    assert_eq!(first.message, "started.");
    assert_eq!(first.level, "info");
    assert_eq!(first.label.as_deref(), Some("I"));
    assert_eq!(second.ts, at(2026, 1, 2, 3, 4, 5)?);
    assert_eq!(second.process.as_deref(), Some("kernel"));
    assert_eq!(second.message, "usb 1-1: read error.");
    assert_eq!(second.level, "error");
    Ok(())
}

/// Todo 21: the 3-part `timestamp` member has no year: like the bracket prefix, it is this
/// year unless that is more than a day ahead of now, then the year before.
#[test]
fn a_captured_timestamp_takes_the_year_of_now_or_the_one_before() -> TestResult {
    let now = at(2026, 1, 1, 0, 0, 30)?;
    let response = json!({"log": {
        "1": {"id": 1_u64, "ident": "ndm", "timestamp": "Dec 31 23:59:59",
              "message": {"label": "I", "level": "Info", "message": "late"}},
        "2": {"id": 2_u64, "ident": "ndm", "timestamp": "Jan 1 00:00:10",
              "message": {"label": "I", "level": "Info", "message": "early"}},
    }});

    let parsed = parse_records("home", &response, now)?;

    let [(1, Some(late)), (2, Some(early))] = parsed.entries.as_slice() else {
        return Err(format!("expected two records: {:?}", parsed.entries).into());
    };
    assert_eq!(late.ts, at(2025, 12, 31, 23, 59, 59)?);
    assert_eq!(early.ts, at(2026, 1, 1, 0, 0, 10)?);
    Ok(())
}

/// Todo 21: a `name[pid]:` message prefix still names the process before `ident` does.
#[test]
fn a_process_prefix_wins_over_ident() -> TestResult {
    let now = at(2026, 6, 1, 12, 0, 0)?;
    let response =
        json!({"log": {"4": captured_record(4, "ndm", "I", "dropbear[12]: Child connection")}});

    let parsed = parse_records("home", &response, now)?;

    let [(4, Some(record))] = parsed.entries.as_slice() else {
        return Err(format!("expected one record: {:?}", parsed.entries).into());
    };
    assert_eq!(record.process.as_deref(), Some("dropbear"));
    assert_eq!(record.pid, Some(12));
    assert_eq!(record.message, "Child connection");
    Ok(())
}

/// Todo 21: a record with both an RFC 3339 `time` member and a syslog `timestamp` member
/// takes its time from `time`.
#[test]
fn a_time_member_wins_over_a_timestamp_member() -> TestResult {
    let now = at(2026, 6, 1, 12, 0, 0)?;
    let response = json!({"log": {
        "3": {"id": 3_u64, "ident": "ndm", "time": "2026-03-04T05:06:07+00:00",
              "timestamp": "Jan  2 03:04:05",
              "message": {"label": "I", "level": "Info", "message": "both"}},
    }});

    let parsed = parse_records("home", &response, now)?;

    let [(3, Some(record))] = parsed.entries.as_slice() else {
        return Err(format!("expected one record: {:?}", parsed.entries).into());
    };
    assert_eq!(record.ts, at(2026, 3, 4, 5, 6, 7)?);
    Ok(())
}

/// Todo 21: a captured-shape record with a malformed `timestamp` is skipped, and neither
/// the parser's error nor any log line carries the record's text.
#[test]
fn a_malformed_captured_record_is_skipped_without_its_text() -> TestResult {
    let secret = planted();
    let capture = Capture::default();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(Level::TRACE)
        .with_ansi(false)
        .with_writer(capture.clone())
        .finish();
    let _guard = set_default(subscriber);
    let now = at(2026, 6, 1, 12, 0, 0)?;
    let response = json!({"log": {
        "5": {"id": 5_u64, "ident": secret, "timestamp": format!("Smarch 1 {secret}"),
              "message": {"label": "I", "level": "Info", "message": secret}},
        "6": captured_record(6, "ndm", "I", "kept"),
    }});

    let parsed = parse_records("home", &response, now)?;
    let refused = parse_records("home", &json!({"log": secret}), now)
        .err()
        .ok_or("a log without records parsed")?;

    assert!(
        matches!(parsed.entries.as_slice(), [(5, None), (6, Some(_))]),
        "{:?}",
        parsed.entries
    );
    for text in [refused.to_string(), format!("{refused:?}"), capture.text()] {
        assert!(!text.contains(&secret), "{text}");
        assert!(!text.contains("02:00:00:00:5e:c7"), "{text}");
    }
    Ok(())
}

/// Todo 21: the collector emits every record of a stream chunk in the fixture's captured
/// shape, each with its `ident` as process, and counts none malformed.
#[tokio::test]
async fn the_collector_emits_captured_records_and_counts_none_malformed() -> TestResult {
    let records = fixture_records()?;
    let idents: Vec<String> = records
        .iter()
        .filter_map(|(_id, record)| record.get("ident").and_then(Value::as_str))
        .map(str::to_owned)
        .collect();
    let (router, handle) = router_with(records).await?;
    let config = Config::from_toml_str("[logs]\nenabled = true\nmode = \"stream\"\n")?;
    config.validate()?;
    let metrics = SelfMetrics::new("captured-test")?;
    let registry = Registry::new();
    metrics.register(&registry)?;
    let runtime = LogService::start(
        vec![("fake".to_owned(), client(&router).await?)],
        &config.logs,
        metrics,
    )
    .await?;
    let mut page = runtime.subscribe("fake").ok_or("collector")?;

    let ids = received(&mut page, idents.len()).await?;
    let recent = runtime.feeds().get("fake").map_or_default(LogFeed::recent);
    runtime.shutdown().await;

    assert_eq!(ids, [9, 10, 11]);
    let processes: Vec<String> = recent
        .iter()
        .filter_map(|record| record.process.clone())
        .collect();
    assert_eq!(processes, idents);
    let exposition = TextEncoder::new().encode_to_string(&registry.gather())?;
    assert!(!exposition.contains("reason=\"parse\""), "{exposition}");
    handle.shutdown().await?;
    Ok(())
}
