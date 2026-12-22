//! The xDSL line statistics of KeeneticOS 5.2 (`show interface <name> dsl stats`): read only,
//! asked for a listed DSL interface only, and a router without the read is "not available".

#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    clippy::tests_outside_test_module,
    reason = "integration tests use assertions and a boxed error result"
)]

extern crate alloc;

mod support;

use alloc::sync::Arc;

use kcc_catalog::Catalog;
use kcc_domain::{
    DomainError, RouterCtx,
    interfaces::dsl::{self, Outcome},
};
use kcc_testkit::model::Firmware;
use serde_json::{Value, json};

use crate::support::{Fixture, PROFILES, TestResult};

/// The interfaces of a router with one DSL line, one Ethernet port and one bridge.
fn interfaces() -> Value {
    json!({
        "Dsl0": {"id": "Dsl0", "type": "Dsl", "state": "up", "link": "up"},
        "GigabitEthernet0/1": {"id": "GigabitEthernet0/1", "type": "GigabitEthernet"},
        "Bridge0": {"id": "Bridge0", "type": "Bridge"},
    })
}

/// The counters of the DSL line `Dsl0`, a number or its decimal text.
fn counters() -> Value {
    json!({"Dsl0": {
        "ds": {"fec": 11, "crc": "12", "hec": 13, "es": 14, "ses": 15, "uas": 16, "extra": {"deep": [1, 2]}},
        "us": {"fec": 21, "crc": 22, "hec": 23, "es": 24, "ses": 25, "uas": 26},
    }})
}

/// The context of `fixture` with the 5.2 command catalog: the fake router speaks 5.1, which has
/// no `show interface dsl stats`.
fn on_5_2(fixture: &Fixture) -> TestResult<RouterCtx> {
    let catalog = Catalog::for_firmware_and_model("5.2.2".parse()?, Some("KN-1811"))?;
    Ok(RouterCtx::new(
        Arc::clone(&fixture.context().client),
        catalog,
    ))
}

/// A listed DSL interface reads both directions' six counters, a number or its text.
#[tokio::test]
async fn a_listed_dsl_interface_reads_its_error_counters() -> TestResult {
    let fixture = Fixture::spawn_with_show(
        Firmware::V5_1,
        [
            ("interface", interfaces()),
            ("interface/dsl/stats", counters()),
        ],
    )
    .await?;
    let read = dsl::read_stats(&on_5_2(&fixture)?, "Dsl0").await?;
    let Outcome::Available(stats) = read else {
        return Err(format!("not available: {read:?}").into());
    };
    let seen = |side: &dsl::Counters| {
        [side.fec, side.crc, side.hec, side.es, side.ses, side.uas]
            .map(|counter| counter.unwrap_or(0))
    };
    assert_eq!(seen(&stats.downstream), [11, 12, 13, 14, 15, 16]);
    assert_eq!(seen(&stats.upstream), [21, 22, 23, 24, 25, 26]);
    fixture.shutdown().await?;
    Ok(())
}

/// The interface type of a DSL line is matched in any letter case and for the ADSL and VDSL
/// spellings.
#[tokio::test]
async fn a_dsl_type_is_matched_in_any_letter_case() -> TestResult {
    let mut rows = interfaces();
    if let Some(members) = rows.as_object_mut() {
        drop(members.insert("Dsl1".to_owned(), json!({"id": "Dsl1", "type": "VDSL"})));
        drop(members.insert("Dsl2".to_owned(), json!({"id": "Dsl2", "type": "adsl"})));
    }
    let fixture = Fixture::spawn_with_show(
        Firmware::V5_1,
        [
            ("interface", rows),
            (
                "interface/dsl/stats",
                json!({"Dsl1": {"ds": {"crc": 1_u8}}, "Dsl2": {"us": {"crc": 2_u8}}}),
            ),
        ],
    )
    .await?;
    let context = on_5_2(&fixture)?;
    for name in ["Dsl1", "Dsl2"] {
        let read = dsl::read_stats(&context, name).await?;
        assert!(matches!(read, Outcome::Available(_)), "{name}: {read:?}");
    }
    fixture.shutdown().await?;
    Ok(())
}

/// Only a listed DSL interface in the router's own spelling is asked: another letter case, an
/// unknown name, an Ethernet port and a bridge are refused and nothing is sent.
#[tokio::test]
async fn only_a_listed_dsl_interface_is_asked() -> TestResult {
    let fixture = Fixture::spawn_with_show(
        Firmware::V5_1,
        [
            ("interface", interfaces()),
            ("interface/dsl/stats", counters()),
        ],
    )
    .await?;
    let context = on_5_2(&fixture)?;
    for (typed, absent) in [
        ("dsl0", true),
        ("Dsl9", true),
        ("GigabitEthernet0/1", false),
        ("Bridge0", false),
    ] {
        let outcome = dsl::read_stats(&context, typed).await;
        if absent {
            assert!(
                matches!(outcome, Err(DomainError::ItemAbsent)),
                "{typed}: {outcome:?}"
            );
        } else {
            assert!(
                matches!(outcome, Err(DomainError::Validation { issues: _ })),
                "{typed}: {outcome:?}"
            );
        }
    }
    let asked = fixture
        .handle()
        .request_log()
        .iter()
        .flat_map(|entry| {
            entry
                .show_arguments()
                .map(|(words, _)| words.to_owned())
                .collect::<Vec<_>>()
        })
        .filter(|words| words.contains("dsl"))
        .count();
    assert_eq!(asked, 0, "no statistics read was sent");
    fixture.shutdown().await?;
    Ok(())
}

/// A firmware line whose catalog has no such read is "not available", whatever the fake
/// serves, and nothing is sent for it.
#[tokio::test]
async fn a_firmware_without_the_read_is_not_available() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn_with_show(
            firmware,
            [
                ("interface", interfaces()),
                ("interface/dsl/stats", counters()),
            ],
        )
        .await?;
        let read = dsl::read_stats(fixture.context(), "Dsl0").await?;
        assert_eq!(read, Outcome::NotAvailable, "{firmware:?}");
        fixture.shutdown().await?;
    }
    Ok(())
}

/// A router that answers the read with an error status (no DSL port, no such statistics) is
/// "not available", not a failure.
#[tokio::test]
async fn a_router_answering_an_error_is_not_available() -> TestResult {
    let fixture = Fixture::spawn_with_show(
        Firmware::V5_1,
        [
            ("interface", interfaces()),
            (
                "interface/dsl/stats",
                json!({"status": [{"status": "error", "code": "7208961", "ident": "Command::Base", "message": "no such statistics"}]}),
            ),
        ],
    )
    .await?;
    let read = dsl::read_stats(&on_5_2(&fixture)?, "Dsl0").await?;
    assert_eq!(read, Outcome::NotAvailable);
    fixture.shutdown().await?;
    Ok(())
}

/// A reply with other fields, other kinds or no counters keeps only the six counters a side
/// names; what is missing reads as not reported.
#[tokio::test]
async fn unknown_members_are_dropped_and_missing_counters_are_not_reported() -> TestResult {
    let fixture = Fixture::spawn_with_show(
        Firmware::V5_1,
        [
            ("interface", interfaces()),
            (
                "interface/dsl/stats",
                json!({"Dsl0": {"ds": {"crc": 5_u8, "note": "x"}, "us": {}, "other": 1_u8}}),
            ),
        ],
    )
    .await?;
    let read = dsl::read_stats(&on_5_2(&fixture)?, "Dsl0").await?;
    let Outcome::Available(stats) = read else {
        return Err(format!("not available: {read:?}").into());
    };
    assert_eq!(stats.downstream.crc, Some(5));
    assert_eq!(stats.downstream.fec, None);
    assert_eq!(stats.upstream, dsl::Counters::default());
    fixture.shutdown().await?;
    Ok(())
}
