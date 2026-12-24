//! A key that two rows of the router carry names no row: the removal exits 4 and sends nothing.

use core::error::Error;

use kcc_testkit::{FaultInjection, Handle};
use serde_json::json;

use super::lab::Lab;

/// The MAC address of the lease of the test.
const MAC: &str = "02:00:00:00:36:01";

/// The parser lines `router` was sent, reads excluded.
fn written(router: &Handle) -> Vec<String> {
    router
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
        .collect()
}

/// Todo 36: a lease or an action row listed twice is exit 4; nothing is sent.
///
/// The removal of a lease listed once is sent: the router lists it from its planted rows, so
/// the read-back is not what this test is about.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_lease_and_an_action_listed_twice_exit_four_and_send_nothing()
-> Result<(), Box<dyn Error>> {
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
    let lab = Lab::with_faults("", faults).await?;

    for args in [
        vec!["dhcp", "remove-static-lease", "--mac", MAC],
        vec![
            "schedules",
            "remove-action",
            "night",
            "stop",
            "--minute",
            "30",
            "--hour",
            "6",
            "--days",
            "1,2,3,4,5",
        ],
    ] {
        let run = lab.run(&args)?;
        assert_eq!(run.code, 4_i32, "kcc {args:?}: {run:?}");
        assert_eq!(written(&lab.fake), Vec::<String>::new(), "{args:?}");
    }
    let once = lab.run(&["dhcp", "remove-static-lease", "--mac", "02:00:00:00:36:02"])?;
    assert_ne!(once.code, 4_i32, "{once:?}");
    assert!(
        written(&lab.fake)
            .iter()
            .any(|line| line == "no ip dhcp host 02:00:00:00:36:02"),
        "the removal of the lease listed once is sent"
    );
    lab.shutdown().await
}
