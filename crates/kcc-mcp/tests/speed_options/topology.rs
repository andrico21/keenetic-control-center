//! The speed limits over MCP on the topology of a real router, and what a failed IPv6 subnet
//! addition says it left behind.
//!
//! The port rows of `show interface` are keyed by number and the bridge that carries kcc's
//! connection lists only VLAN interfaces, so nothing places a port: a segment limit is for a
//! bridge, one on the connection's bridge needs `confirm` and the recovery timer, and the limit
//! of every unregistered client is a management change to set.

use kcc_testkit::{FakeRouter, FaultInjection, model::Profile, vlan_ports};
use serde_json::{Value, json};

use crate::{
    lab::{Lab, TestResult, admin},
    tests::{call, running, written},
};

/// A lab whose router has its ports behind VLANs, keyed by number, with `lines` configured and
/// `faults` injected.
async fn vlan_lab(lines: &[&str], faults: FaultInjection) -> TestResult<Lab> {
    let fake = FakeRouter::builder(Profile::default())
        .show_fixture("interface", vlan_ports::listing())
        .faults(faults)
        .build()?;
    let lab = Lab::start(vec![("lab-1", fake)], admin()).await?;
    for line in lines {
        assert!(lab.router("lab-1")?.configure(line), "{line}");
    }
    Ok(lab)
}

/// How many lines of the recovery timer the router was sent.
fn timer_lines(lab: &Lab) -> TestResult<usize> {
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
        .filter(|line| line.contains("fail-safe timer"))
        .count())
}

/// Whether the router was sent a line of the recovery timer.
fn timed(lab: &Lab) -> TestResult<bool> {
    Ok(timer_lines(lab)? > 0)
}

/// The arguments of a call of `op` without `confirm`.
fn unconfirmed(op: &str, arguments: Value) -> Value {
    let mut confirmed = call(op, arguments);
    if let Value::Object(object) = &mut confirmed {
        drop(object.remove("confirm"));
    }
    confirmed
}

/// Lesson 5: a segment limit on a port is `validation_failed`, whichever way the port is
/// named, and nothing is sent.
#[tokio::test]
async fn a_segment_limit_on_a_port_is_refused_by_either_spelling() -> TestResult {
    let lab = vlan_lab(&[], vlan_ports::faults()).await?;
    let before = written(&lab)?.len();

    for interface in ["GigabitEthernet0/2", "2"] {
        let reply = lab
            .call(
                "kcc_segments_write",
                call(
                    "speed_limit",
                    json!({"interface": interface, "rate": 1_u32}),
                ),
                false,
            )
            .await?;
        assert_eq!(
            reply.error(),
            Some("validation_failed"),
            "{interface}: {reply:?}"
        );
    }

    assert_eq!(written(&lab)?.len(), before, "nothing was sent");
    assert!(!timed(&lab)?);
    lab.stop().await
}

/// Lesson 5: the bridge that carries kcc's connection takes `confirm` and the recovery timer
/// though the topology lists no port in it.
#[tokio::test]
async fn the_bridge_of_a_vlan_only_topology_needs_confirm_and_the_timer() -> TestResult {
    let lab = vlan_lab(&[], vlan_ports::faults()).await?;

    let refused = lab
        .call(
            "kcc_segments_write",
            unconfirmed(
                "speed_limit",
                json!({"interface": "Bridge0", "rate": 6000_u32}),
            ),
            false,
        )
        .await?;
    assert_eq!(refused.error(), Some("confirm_required"), "{refused:?}");
    assert_eq!(written(&lab)?, Vec::<String>::new());
    assert!(!timed(&lab)?);

    let applied = lab
        .call(
            "kcc_segments_write",
            call(
                "speed_limit",
                json!({"interface": "Bridge0", "rate": 6000_u32}),
            ),
            false,
        )
        .await?;
    assert_eq!(
        applied.value()?.get("applied"),
        Some(&json!(true)),
        "{applied:?}"
    );
    assert_eq!(running(&lab, "traffic-shape")?, ["traffic-shape rate 6000"]);
    assert!(timed(&lab)?, "the change ran under the recovery timer");
    lab.stop().await
}

/// A limit left on a port is removed under the port's id and as a management change.
#[tokio::test]
async fn a_limit_left_on_a_port_is_removed_only_when_confirmed() -> TestResult {
    let lab = vlan_lab(
        &["interface GigabitEthernet0/5 traffic-shape rate 4000"],
        vlan_ports::faults(),
    )
    .await?;

    let refused = lab
        .call(
            "kcc_segments_write",
            unconfirmed("speed_limit", json!({"interface": "5", "remove": true})),
            false,
        )
        .await?;
    assert_eq!(refused.error(), Some("confirm_required"), "{refused:?}");
    assert_eq!(running(&lab, "traffic-shape")?, ["traffic-shape rate 4000"]);

    let removed = lab
        .call(
            "kcc_segments_write",
            call("speed_limit", json!({"interface": "5", "remove": true})),
            false,
        )
        .await?;
    assert_eq!(
        removed.value()?.get("applied"),
        Some(&json!(true)),
        "{removed:?}"
    );
    assert_eq!(running(&lab, "traffic-shape")?, Vec::<String>::new());
    lab.stop().await
}

/// Owner question 1: setting the limit of every unregistered client needs `confirm` and runs
/// under the recovery timer; removing it needs neither.
#[tokio::test]
async fn the_unregistered_limit_needs_confirm_to_set_and_not_to_remove() -> TestResult {
    let lab = vlan_lab(&[], vlan_ports::faults()).await?;

    let refused = lab
        .call(
            "kcc_clients_write",
            unconfirmed("unregistered_speed_limit", json!({"rate": 2000_u32})),
            false,
        )
        .await?;
    assert_eq!(refused.error(), Some("confirm_required"), "{refused:?}");
    assert_eq!(written(&lab)?, Vec::<String>::new());

    let set = lab
        .call(
            "kcc_clients_write",
            call("unregistered_speed_limit", json!({"rate": 2000_u32})),
            false,
        )
        .await?;
    assert_eq!(set.value()?.get("applied"), Some(&json!(true)), "{set:?}");
    assert!(timed(&lab)?, "the set ran under the recovery timer");

    let before = timer_lines(&lab)?;
    let removed = lab
        .call(
            "kcc_clients_write",
            unconfirmed("unregistered_speed_limit", json!({"remove": true})),
            false,
        )
        .await?;
    assert_eq!(
        removed.value()?.get("applied"),
        Some(&json!(true)),
        "{removed:?}"
    );
    let after = timer_lines(&lab)?;
    assert_eq!(before, after, "the removal armed no timer");
    lab.stop().await
}

/// Lessons 1 and 7: a refused line of the subnet addition is undone and the answer says what
/// the router holds now; the call is audited as failed.
#[tokio::test]
async fn a_failed_subnet_addition_says_it_was_removed_again() -> TestResult {
    let faults = vlan_ports::faults().fail_parse_matching("ipv6 subnet Home mode", 1);
    let lab = vlan_lab(&[], faults).await?;

    let reply = lab
        .call(
            "kcc_segments_write",
            call(
                "ipv6_subnet",
                json!({"name": "Home", "interface": "Bridge0", "mode": "slaac", "prefix_length": 64_u32}),
            ),
            false,
        )
        .await?;

    assert_eq!(reply.error(), Some("router_rejected"), "{reply:?}");
    let message = reply
        .failure()
        .and_then(|failure| failure.get("message"))
        .and_then(Value::as_str)
        .ok_or("the failure carries no message")?;
    assert!(
        message.contains("Home") && message.contains("removed again"),
        "{message}"
    );
    assert_eq!(running(&lab, "ipv6")?, Vec::<String>::new());
    assert!(
        lab.audit()?
            .iter()
            .any(|entry| entry.action == "mcp.kcc_segments_write" && entry.outcome == "failed"),
        "{:?}",
        lab.audit()?
    );
    lab.stop().await
}

/// Lessons 1 and 7: when the removal is refused too, the answer says the subnet could not be
/// removed and must be removed by hand.
#[tokio::test]
async fn a_subnet_that_cannot_be_removed_says_to_remove_it_by_hand() -> TestResult {
    let faults = vlan_ports::faults()
        .fail_parse_matching("ipv6 subnet Home bind", 1)
        .fail_parse_matching("no ipv6 subnet Home", 1);
    let lab = vlan_lab(&[], faults).await?;

    let reply = lab
        .call(
            "kcc_segments_write",
            call(
                "ipv6_subnet",
                json!({"name": "Home", "interface": "Bridge0", "mode": "slaac"}),
            ),
            false,
        )
        .await?;

    let message = reply
        .failure()
        .and_then(|failure| failure.get("message"))
        .and_then(Value::as_str)
        .ok_or("the failure carries no message")?;
    assert!(
        message.contains("Home") && message.contains("could not be removed"),
        "{message}"
    );
    lab.stop().await
}
