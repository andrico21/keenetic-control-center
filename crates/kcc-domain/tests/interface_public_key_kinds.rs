//! The member `public-key` of `show interface`: only a string is shown.
//!
//! A WireGuard public key is not a secret, so its member is the one that reads whole. A
//! `public-key` member of any other kind (an object, a list, a number, a flag, nothing) is
//! not a key, so nothing below it can be told apart from a secret and it reads as the
//! redaction marker, at every depth the answer holds it.

#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    clippy::tests_outside_test_module,
    reason = "integration tests use assertions and a boxed error result"
)]

mod support;

use kcc_domain::interfaces;
use serde_json::{Value, json};

use crate::support::{Fixture, PROFILES, TestResult};

/// Where the answer below holds the member `public-key`.
const POINTERS: [&str; 4] = [
    "/public-key",
    "/wireguard/public-key",
    "/wireguard/peer/0/public-key",
    "/peers/peer-1/public-key",
];

/// A `show interface` answer holding `member` as every `public-key`.
fn answer(member: &Value) -> Value {
    json!({
        "Wireguard0": {
            "id": "Wireguard0", "type": "Wireguard", "public-key": member,
            "wireguard": {"public-key": member, "peer": [{"public-key": member}]},
            "peers": {"peer-1": {"public-key": member}}
        }
    })
}

/// The interface `Wireguard0` as kcc reads it from routers that answer with `member` as
/// every `public-key`, on each firmware profile, as JSON.
async fn read(member: &Value) -> TestResult<Vec<Value>> {
    let mut read = Vec::new();
    for firmware in PROFILES {
        let fixture = Fixture::spawn_with_show(firmware, [("interface", answer(member))]).await?;
        let all = interfaces::read_interfaces(fixture.context()).await?;
        read.push(serde_json::to_value(
            all.get("Wireguard0").ok_or("Wireguard0")?,
        )?);
        fixture.shutdown().await?;
    }
    Ok(read)
}

/// Stack review N1: a `public-key` that is not a string reads as the marker, whatever it
/// holds.
///
/// Members below an object under that name, secret-named or not, are not shown either, so
/// the marker is the whole member.
#[tokio::test]
async fn a_public_key_that_is_not_a_string_reads_as_the_marker() -> TestResult {
    let planted = format!("PLANTED-{}", ["private", "preshared"].join("-"));
    for member in [
        json!({"value": "plain", "private-key": planted, "x": {"preshared-key": planted}}),
        json!([planted, {"secret": planted}]),
        json!(3_u8),
        json!(true),
        json!(null),
    ] {
        for tunnel in read(&member).await? {
            for pointer in POINTERS {
                assert_eq!(
                    tunnel.pointer(pointer),
                    Some(&json!("<redacted>")),
                    "{pointer}: {member}: {tunnel}"
                );
            }
            let printed = format!("{tunnel}{tunnel:?}");
            assert!(!printed.contains(&planted), "{member}: {printed}");
        }
    }
    Ok(())
}

/// Stack review N1: a `public-key` that is a string still reads whole at every depth.
#[tokio::test]
async fn a_public_key_that_is_a_string_reads_whole() -> TestResult {
    let key = format!("{}=", "+pk9".repeat(10));
    for tunnel in read(&json!(key)).await? {
        for pointer in POINTERS {
            assert_eq!(tunnel.pointer(pointer), Some(&json!(key)), "{pointer}");
        }
    }
    Ok(())
}
