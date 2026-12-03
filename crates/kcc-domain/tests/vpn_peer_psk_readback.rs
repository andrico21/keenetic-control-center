//! The read-back of a WireGuard peer's preshared key: the peer's row in the router's
//! `interface` configuration, found by its whole public key, checked for presence only.
//!
//! A real 5.1.10 router keeps the key only in the row `wireguard.peer[]` of `show rc
//! interface`, as a string whose value kcc never reads. The fake also answers an older flat
//! shape that a real router does not have, which is why these routers serve the rows by
//! fault injection: the row decides, whatever the flat answer says.

#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    clippy::tests_outside_test_module,
    reason = "integration tests use assertions and a boxed error result"
)]

mod support;

use base64::{Engine as _, engine::general_purpose::STANDARD};
use kcc_app::{audit::AUDIT_FILE_NAME, workflow::WorkflowError};
use kcc_domain::vpn_clients;
use kcc_testkit::{FaultInjection, model::Firmware};
use secrecy::SecretString;
use serde_json::{Value, json};
use tokio::fs;

use crate::support::{Fixture, PROFILES, TestResult, TraceCapture};

/// The connection the tests configure.
const TUNNEL: &str = "Wireguard9";

/// The peer's whole public key, made at run time.
fn key() -> String {
    STANDARD.encode([5_u8; 32])
}

/// Another peer's key, which the rows may list.
fn other() -> String {
    STANDARD.encode([6_u8; 32])
}

/// A fixture whose router lists `rows` as the peers of [`TUNNEL`], and whose `parse` is
/// acknowledged and ignored when `ignoring` is set.
async fn served(firmware: Firmware, rows: Value, ignoring: bool) -> TestResult<Fixture> {
    let mut faults =
        FaultInjection::default().rc_override(format!("/interface/{TUNNEL}/wireguard/peer"), rows);
    if ignoring {
        faults = faults.silent_noop_path("parse");
    }
    let fixture = Fixture::spawn_with_faults(firmware, faults).await?;
    for line in [
        format!("interface {TUNNEL}"),
        format!("interface {TUNNEL} wireguard peer {}", key()),
    ] {
        assert!(fixture.handle().configure(&line), "{line}");
    }
    Ok(fixture)
}

/// The outcome of setting the peer's preshared key `psk` on the router of `fixture`.
async fn set(fixture: &Fixture, psk: &str) -> TestResult<Result<(), WorkflowError>> {
    let plan = vpn_clients::plan_wireguard_peer_psk(
        fixture.context(),
        TUNNEL,
        &key(),
        SecretString::from(psk.to_owned()),
    )?;
    let mut changes = fixture.changes().await?;
    let outcome = changes
        .apply_cli(vpn_clients::change_request(&plan)?)
        .await
        .map(drop);
    drop(changes);
    Ok(outcome)
}

/// Whether `outcome` is the read-back's refusal.
const fn not_done(outcome: &Result<(), WorkflowError>) -> bool {
    matches!(outcome, Err(WorkflowError::VerificationFailed { field: _ }))
}

/// Todo 37: a key the router shows on the peer's own row is done, in either spelling of
/// "set", though the router answers no flat `peers` member for it.
///
/// The router acknowledges the write and keeps nothing the flat shape could show; the row of
/// the peer's key, among another peer's, lists a key as a string or a true marker.
#[tokio::test]
async fn a_key_on_the_peers_own_row_is_done() -> TestResult {
    let value = format!("row-value-{}", other());
    for firmware in PROFILES {
        for shown in [json!(value.as_str()), json!(true)] {
            let rows = json!([{"key": other()}, {"key": key(), "preshared-key": shown}]);
            let fixture = served(firmware, rows, true).await?;

            let outcome = set(&fixture, &STANDARD.encode([36_u8; 32])).await?;

            assert!(outcome.is_ok(), "{firmware:?}: {shown}: {outcome:?}");
            fixture.shutdown().await?;
        }
    }
    Ok(())
}

/// Todo 37: a key the router does not show on the peer's own row is not done, whatever else
/// it lists, and a row that cannot be read fails closed.
///
/// The router stores the line, so the older flat answer would show the key; the rows are the
/// authority. Another peer's key, an empty or false member, a row of another shape, and
/// rows that are not a list of objects are each a failed read-back.
#[tokio::test]
async fn a_key_the_peers_row_does_not_show_is_not_done() -> TestResult {
    let unreadable = [
        json!([{"key": key()}]),
        json!([{"key": other(), "preshared-key": "listed"}, {"key": key()}]),
        json!([{"key": key(), "preshared-key": null}]),
        json!([{"key": key(), "preshared-key": ""}]),
        json!([{"key": key(), "preshared-key": false}]),
        json!([]),
        json!(null),
        json!("rows"),
        json!(3_u8),
        json!({"key": key(), "preshared-key": "listed"}),
        json!([key()]),
        json!([{"public-key": key(), "preshared-key": "listed"}]),
        json!([{"key": {"value": key()}, "preshared-key": "listed"}]),
    ];
    for firmware in PROFILES {
        for rows in &unreadable {
            let fixture = served(firmware, rows.clone(), false).await?;

            let outcome = set(&fixture, &STANDARD.encode([36_u8; 32])).await?;

            assert!(not_done(&outcome), "{firmware:?}: {rows}: {outcome:?}");
            assert!(
                fixture
                    .handle()
                    .running_config_text()
                    .contains("preshared-key ns3"),
                "{firmware:?}: the router did store the line: {rows}"
            );
            fixture.shutdown().await?;
        }
    }
    Ok(())
}

/// Todo 37: neither the typed key nor the value the router lists on the row is in the
/// outcome, a log line, the audit log or the request log, done or not.
#[tokio::test]
async fn no_key_value_is_in_any_outcome_log_or_audit() -> TestResult {
    let trace = TraceCapture::install();
    let typed = STANDARD.encode([37_u8; 32]);
    let listed = format!("row-value-{}", STANDARD.encode([38_u8; 32]));
    let mut outputs = Vec::new();
    for (rows, ignoring) in [
        (json!([{"key": key(), "preshared-key": listed}]), true),
        (json!([{"key": key(), "psk": listed}]), false),
    ] {
        let fixture = served(Firmware::V5_1, rows, ignoring).await?;
        let outcome = set(&fixture, &typed).await?;
        outputs.push(format!("{outcome:?}"));
        outputs.push(format!("{:?}", fixture.handle().request_log()));
        outputs.push(String::from_utf8(
            fs::read(fixture.state_dir().join(AUDIT_FILE_NAME)).await?,
        )?);
        fixture.shutdown().await?;
    }
    outputs.push(trace.text()?);

    for output in &outputs {
        for secret in [&typed, &listed] {
            assert!(!output.contains(secret.as_str()), "a key value escaped");
        }
    }
    Ok(())
}

/// Todo 37: the import's preshared key is read back from the peer's row too.
///
/// The router stores the whole import, so the older flat answer shows every part of it; only
/// the peer's row decides, and it holds the peer, its endpoint, its address and its keepalive
/// in both runs. With a key on the row the import is done, without one it is not.
#[tokio::test]
async fn an_imported_peers_key_is_read_back_from_its_row() -> TestResult {
    let (public, preshared) = (STANDARD.encode([43_u8; 32]), STANDARD.encode([42_u8; 32]));
    let config = vpn_clients::parse_wireguard_config(&format!(
        "[Interface]\nPrivateKey = {}\n[Peer]\nPublicKey = {public}\nPresharedKey = {preshared}\n\
         Endpoint = 198.51.100.7:51820\nAllowedIPs = 192.0.2.0/24\nPersistentKeepalive = 25\n",
        STANDARD.encode([41_u8; 32])
    ))?;
    for firmware in PROFILES {
        let mut outcomes = Vec::new();
        for shown in [Some("listed"), None] {
            let mut row = json!({"key": public, "endpoint": {"address": "198.51.100.7:51820"},
                "allow-ips": [{"address": "192.0.2.0", "mask": "255.255.255.0"}],
                "keepalive-interval": {"interval": 25_u8}});
            if let (Some(value), Some(members)) = (shown, row.as_object_mut()) {
                drop(members.insert("preshared-key".to_owned(), json!(value)));
            }
            let faults = FaultInjection::default()
                .rc_override("/interface/Wireguard7/wireguard/peer", json!([row]));
            let fixture = Fixture::spawn_with_faults(firmware, faults).await?;
            let plan = vpn_clients::plan_wireguard_import(fixture.context(), "Wireguard7", &config)
                .await?;
            let mut changes = fixture.changes().await?;
            let outcome = changes.apply_cli(vpn_clients::change_request(&plan)?).await;
            outcomes.push(outcome.map(drop));
            drop(changes);
            fixture.shutdown().await?;
        }
        let [with, without] = outcomes.as_slice() else {
            return Err("two outcomes".into());
        };
        assert!(with.is_ok(), "{firmware:?}: {with:?}");
        assert!(not_done(without), "{firmware:?}: {without:?}");
    }
    Ok(())
}
