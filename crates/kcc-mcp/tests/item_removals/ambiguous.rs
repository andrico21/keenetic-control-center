//! A key that two rows of the router carry names no row: the removal is `validation_failed` and
//! sends nothing.

use kcc_testkit::{FakeRouter, FaultInjection, model::Profile};
use serde_json::json;

use crate::lab::{Lab, TestResult, admin};

/// The MAC address of the lease of the test.
const MAC: &str = "02:00:00:00:36:01";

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

/// Todo 36: a lease or an action row listed twice is `validation_failed`; nothing is sent.
///
/// The removal of a lease listed once is sent: the router lists it from its planted rows, so
/// the read-back is not what this test is about.
#[tokio::test]
async fn a_lease_and_an_action_listed_twice_are_validation_failed_and_nothing_is_sent() -> TestResult
{
    let stop = json!({"action": "stop", "min": "30", "hour": "6", "dow": "1,2,3,4,5"});
    let faults = FaultInjection::default()
        .rc_override(
            "/ip/dhcp/host",
            json!([
                {"mac": MAC, "ip": "192.0.2.50"},
                {"mac": MAC, "ip": "192.0.2.51"},
                {"mac": "02:00:00:00:36:02", "ip": "192.0.2.52"},
            ]),
        )
        .rc_override("/schedule", json!({"night": {"action": [stop, stop]}}));
    let fake = FakeRouter::builder(Profile::default())
        .faults(faults)
        .build()?;
    let lab = Lab::start(vec![("lab-1", fake)], admin()).await?;

    for (tool, call) in [
        (
            "kcc_dhcp_write",
            json!({"host":"lab-1","op":"static_lease","mac":MAC,"remove":true}),
        ),
        (
            "kcc_schedules_write",
            json!({"host":"lab-1","op":"action","name":"night","value":"stop","at":[30_u8,6_u8],"days":"1,2,3,4,5","remove":true}),
        ),
    ] {
        let reply = lab.call(tool, call.clone(), false).await?;
        assert_eq!(
            reply.error(),
            Some("validation_failed"),
            "{call}: {reply:?}"
        );
        assert_eq!(written(&lab)?, Vec::<String>::new(), "{call}");
    }
    let once = json!({"host":"lab-1","op":"static_lease","mac":"02:00:00:00:36:02","remove":true});
    let reply = lab.call("kcc_dhcp_write", once, false).await?;
    assert_ne!(reply.error(), Some("validation_failed"), "{reply:?}");
    assert!(
        written(&lab)?
            .iter()
            .any(|line| line == "no ip dhcp host 02:00:00:00:36:02"),
        "the removal of the lease listed once is sent"
    );
    lab.stop().await
}
