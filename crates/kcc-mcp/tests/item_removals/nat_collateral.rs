//! A port forward that another forward extends names no one row: its removal is
//! `validation_failed` and sends nothing, and the longer forward is removed alone.

use kcc_testkit::{FakeRouter, model::Profile};
use serde_json::json;

use crate::lab::{Lab, TestResult, admin};

/// The parser lines the router of `lab` was sent, reads excluded.
fn written(lab: &Lab) -> TestResult<Vec<String>> {
    Ok(lab
        .router("lab-1")?
        .request_log()
        .iter()
        .flat_map(|record| {
            record
                .commands()
                .flatten()
                .map(str::to_owned)
                .collect::<Vec<_>>()
        })
        .filter(|line| !line.starts_with("show "))
        .collect())
}

/// Todo 36 (NAT-1): `kcc_nat_write` removing a forward that another forward extends is refused.
///
/// The answer is `validation_failed` with nothing sent; removing the longer one is sent alone.
#[tokio::test]
async fn a_forward_that_a_longer_row_extends_is_validation_failed_and_nothing_is_sent() -> TestResult
{
    let fake = FakeRouter::builder(Profile::default()).build()?;
    let lab = Lab::start(vec![("lab-1", fake)], admin()).await?;
    for line in [
        "ip static tcp ISP 8080 192.0.2.5",
        "ip static tcp ISP 8080 192.0.2.5 80",
    ] {
        assert!(lab.router("lab-1")?.configure(line), "{line}");
    }
    let shorter = json!({"host":"lab-1","op":"forward","protocol":"tcp","interface":"ISP","port":8080_u16,"address":"192.0.2.5","remove":true});
    let longer = json!({"host":"lab-1","op":"forward","protocol":"tcp","interface":"ISP","port":8080_u16,"address":"192.0.2.5","to_port":80_u16,"remove":true});

    let refused = lab.call("kcc_nat_write", shorter, false).await?;

    assert_eq!(refused.error(), Some("validation_failed"), "{refused:?}");
    assert_eq!(written(&lab)?, Vec::<String>::new(), "nothing sent");
    let removed = lab.call("kcc_nat_write", longer, false).await?;
    assert_eq!(removed.error(), None, "{removed:?}");
    assert_eq!(written(&lab)?, ["no ip static tcp ISP 8080 192.0.2.5 80"]);
    lab.stop().await
}
