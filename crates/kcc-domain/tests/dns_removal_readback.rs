//! The read-back of a plain DNS server's removal over `show rc ip name-server`.
//!
//! The removal is verified when the collection the router returns has no row that is the
//! removed one. A collection kcc cannot decode, a row that is not an object, or a row
//! without the server's address cannot show that the row is gone: each fails the
//! read-back on a router that ignored the removal, and never reports a success.

#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    clippy::tests_outside_test_module,
    reason = "integration tests use assertions and a boxed error result"
)]

mod support;

use kcc_app::workflow::WorkflowError;
use kcc_domain::dns::{self, DnsChange};
use kcc_testkit::{FaultInjection, model::Firmware};
use serde_json::{Value, json};

use crate::support::{Fixture, PROFILES, TestResult};

/// The plain server of the tests.
const ADDRESS: &str = "192.0.2.53";

/// The removal of the plain server [`ADDRESS`].
fn removal() -> DnsChange {
    DnsChange::RemoveNameServer {
        address: ADDRESS.to_owned(),
        domain: None,
        interface: None,
    }
}

/// Removes the plain server on a router holding it that answers `show rc` with `value`
/// at `pointer`; `applies` is whether the router applies the removal.
async fn removed_with(
    firmware: Firmware,
    applies: bool,
    pointer: &str,
    value: Value,
) -> TestResult<Result<(), WorkflowError>> {
    let mut faults = FaultInjection::default().rc_override(pointer, value);
    if !applies {
        faults = faults.silent_noop_path("parse");
    }
    let fixture = Fixture::spawn_with_faults(firmware, faults).await?;
    assert!(
        fixture
            .handle()
            .configure(&format!("ip name-server {ADDRESS}")),
        "the fake router holds the plain server"
    );
    let request = dns::change_request(&dns::plan_change(fixture.context(), &removal())?)?;
    let mut changes = fixture.changes().await?;
    let outcome = changes.apply_cli(request).await.map(drop);
    drop(changes);
    fixture.shutdown().await?;
    Ok(outcome)
}

/// Checks that the removal fails on `show/rc/ip/name-server` on a router that ignores it
/// and answers each `(pointer, value)`.
async fn each_fails(answers: &[(&str, Value)]) -> TestResult {
    for firmware in PROFILES {
        for (pointer, value) in answers {
            let outcome = removed_with(firmware, false, pointer, value.clone()).await?;
            match outcome {
                Err(WorkflowError::VerificationFailed { field }) => {
                    assert_eq!(field, "show/rc/ip/name-server", "{firmware:?} {value}");
                }
                other => {
                    return Err(format!(
                        "{firmware:?} {pointer}={value}: expected a failure, got {other:?}"
                    )
                    .into());
                }
            }
        }
    }
    Ok(())
}

/// Todo 25: a row the read-back cannot decode never counts as another server.
///
/// The router kept the server as an address alone, as an object under another key, or
/// with its address nested; the removal it ignored fails.
#[tokio::test]
async fn a_removal_beside_rows_it_cannot_decode_fails() -> TestResult {
    each_fails(&[
        ("/ip/name-server", json!([ADDRESS])),
        ("/ip/name-server", json!([{ "server": ADDRESS }])),
        (
            "/ip/name-server",
            json!([{ "address": { "value": ADDRESS } }]),
        ),
        (
            "/ip/name-server",
            json!([{ "address": "198.51.100.54" }, ADDRESS]),
        ),
    ])
    .await
}

/// Todo 25: a collection that is not a list, or not there under an object, is unread.
///
/// The server as one object, `null` in place of the list, `null` in place of `ip`, and a
/// `null` answer each fail the removal the router ignored.
#[tokio::test]
async fn a_removal_over_an_answer_that_is_not_a_collection_fails() -> TestResult {
    each_fails(&[
        ("/ip/name-server", json!({ "address": ADDRESS })),
        ("/ip/name-server", Value::Null),
        ("/ip", Value::Null),
        ("", Value::Null),
    ])
    .await
}

/// Todo 25: a removal the router applies is verified when the collection is empty or
/// missing from the `ip` object it returns, or holds only other servers' rows.
#[tokio::test]
async fn a_removal_over_an_empty_or_missing_collection_is_verified() -> TestResult {
    for firmware in PROFILES {
        for (pointer, value) in [
            ("/ip/name-server", json!([])),
            ("/ip", json!({})),
            (
                "/ip/name-server",
                json!([{ "address": ADDRESS, "domain": "", "interface": "ISP" }]),
            ),
        ] {
            let outcome = removed_with(firmware, true, pointer, value.clone()).await?;
            assert!(
                outcome.is_ok(),
                "{firmware:?} {pointer}={value}: {outcome:?}"
            );
        }
    }
    Ok(())
}
