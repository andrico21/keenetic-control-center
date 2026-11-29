//! Answers kcc cannot read: a row it cannot place refuses the read, and the error names
//! the row's place, never a value.

use kcc_domain::{DomainError, firewall::read};
use kcc_testkit::{log_capture, model::Firmware};
use serde_json::{Value, json};

use crate::{
    over,
    support::{PROFILES, TestResult},
};

/// The outcome of `configured_list("acl-1")` over the rows `rows` on `firmware`, with
/// the log text of the read.
async fn listed_over(
    firmware: Firmware,
    rows: Value,
) -> TestResult<(kcc_domain::Result<usize>, String)> {
    let (captured, _guard) = log_capture::start();
    let fixture = over(firmware, |builder| builder.rc_fixture("/access-list", rows)).await?;
    let outcome = read::configured_list(fixture.context(), "acl-1")
        .await
        .map(|rules| rules.len());
    fixture.shutdown().await?;
    Ok((outcome, captured.text()))
}

/// Todo 23 D23r-1: a row kcc cannot place refuses the read instead of shifting positions.
///
/// An unknown member, a row that is neither a rule nor `auto-delete`, and a port without
/// its operator refuse it; another list's rows do not matter.
#[tokio::test]
async fn a_row_kcc_cannot_place_refuses_the_read() -> TestResult {
    let rule = json!({"acl": "acl-1", "index": "00000000000000000000000000000c01", "action": "permit",
        "protocol": "tcp", "source": "0.0.0.0", "source-mask": "0.0.0.0",
        "destination": "192.0.2.10", "destination-mask": "255.255.255.255"});
    let with = |key: &str, value: Value| {
        let mut row = rule.clone();
        if let Some(fields) = row.as_object_mut() {
            drop(fields.insert(key.to_owned(), value));
        }
        row
    };
    for firmware in PROFILES {
        let (unknown, _) = listed_over(firmware, json!([with("log", json!(true))])).await?;
        assert!(
            matches!(unknown, Err(DomainError::UnreadableAnswer(_))),
            "{unknown:?}"
        );
        let (stray, _) = listed_over(
            firmware,
            json!([rule.clone(), {"acl": "acl-1", "disable": true}]),
        )
        .await?;
        assert!(
            matches!(stray, Err(DomainError::InvalidResponse)),
            "{stray:?}"
        );
        let (half, _) =
            listed_over(firmware, json!([with("destination-port", json!("443"))])).await?;
        assert!(
            matches!(half, Err(DomainError::InvalidResponse)),
            "{half:?}"
        );
        let other = json!({"acl": "acl-2", "unknown": true});
        let (mine, _) = listed_over(firmware, json!([other, rule.clone()])).await?;
        assert_eq!(mine.ok(), Some(1));
    }
    Ok(())
}

/// Todo 23 D23r-1: a row that does not decode is named by its place: neither the error's
/// text nor its debug form nor the log carries the rule's description.
#[tokio::test]
async fn a_decode_error_carries_no_description() -> TestResult {
    let planted = "planted-description-7";
    let row = json!({"acl": "acl-1", "action": "permit", "protocol": "tcp", "source": "0.0.0.0",
        "source-mask": "0.0.0.0", "destination": "192.0.2.10", "destination-mask": "255.255.255.255",
        "description": planted, "disable": planted});
    let described = json!({"acl": "acl-1", "action": "permit", "description": {"text": planted}});
    for firmware in PROFILES {
        for rows in [json!([row.clone()]), json!([described.clone()])] {
            let (outcome, log) = listed_over(firmware, rows).await?;
            let error = outcome.err().ok_or("the read must fail")?;
            assert!(
                matches!(error, DomainError::UnreadableAnswer(_)),
                "{error:?}"
            );
            assert!(error.to_string().contains("$[0]."), "{error}");
            for text in [error.to_string(), format!("{error:?}"), log] {
                assert!(!text.contains(planted), "{text}");
            }
        }
    }
    Ok(())
}
