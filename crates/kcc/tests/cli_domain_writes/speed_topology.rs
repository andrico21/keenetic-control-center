//! The speed limits on the command line on the topology of a real router, and what a failed
//! IPv6 subnet addition says it left behind.
//!
//! The port rows of `show interface` are keyed by number and the bridge that carries kcc's
//! connection lists only VLAN interfaces, so nothing places a port: a segment limit is for a
//! bridge, one on the connection's bridge needs `--yes` and runs inside the recovery timer, and
//! the limit of every unregistered client is a management change to set.

use core::error::Error;

use kcc_testkit::{FakeRouter, FaultInjection, model::Profile, vlan_ports};

use super::{
    lab::Lab,
    speed_options::{lines, run, written},
};

/// A CLI fixture whose router has its ports behind VLANs, keyed by number, refusing the lines
/// `faults` names.
async fn vlan_lab_refusing(faults: FaultInjection) -> Result<Lab, Box<dyn Error>> {
    Lab::with_builder(
        "",
        FakeRouter::builder(Profile::default())
            .show_fixture("interface", vlan_ports::listing())
            .faults(faults),
    )
    .await
}

/// Lesson 5: a segment limit on a port is refused, whichever way the port is named, even with
/// `--yes`, and nothing is sent.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_segment_limit_on_a_port_is_refused_by_either_spelling() -> Result<(), Box<dyn Error>> {
    let lab = Lab::behind_vlans().await?;

    for interface in ["GigabitEthernet0/2", "2"] {
        assert_eq!(
            run(
                &lab,
                &[
                    "--yes",
                    "segments",
                    "speed-limit",
                    "--interface",
                    interface,
                    "--rate",
                    "1"
                ]
            )?,
            4_i32,
            "{interface}"
        );
    }

    assert_eq!(written(&lab.fake), Vec::<String>::new());
    lab.shutdown().await
}

/// Lesson 5: the bridge that carries kcc's connection needs `--yes` and the recovery timer.
///
/// With it the change is three request lines, the timer armed before and disarmed after,
/// though the topology lists no port in the bridge.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_bridge_of_a_vlan_only_topology_needs_yes_and_runs_in_the_timer()
-> Result<(), Box<dyn Error>> {
    let lab = Lab::behind_vlans().await?;
    let command = [
        "segments",
        "speed-limit",
        "--interface",
        "Bridge0",
        "--rate",
        "6000",
    ];

    assert_eq!(run(&lab, &command)?, 10_i32, "the unconfirmed set");
    assert_eq!(written(&lab.fake), Vec::<String>::new());

    let mut confirmed = vec!["--yes"];
    confirmed.extend_from_slice(&command);
    assert_eq!(run(&lab, &confirmed)?, 0_i32);

    let sent = written(&lab.fake);
    let [arm, line, disarm] = sent.as_slice() else {
        return Err(format!("three lines were sent: {sent:?}").into());
    };
    assert!(arm.contains("fail-safe timer"), "{sent:?}");
    assert_eq!(line, "interface Bridge0 traffic-shape rate 6000");
    assert!(disarm.contains("fail-safe timer"), "{sent:?}");
    lab.shutdown().await
}

/// A limit left on a port is removed under the port's id as a management change: `--yes` and
/// the timer.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_limit_left_on_a_port_is_removed_only_with_yes() -> Result<(), Box<dyn Error>> {
    let lab = Lab::behind_vlans().await?;
    assert!(
        lab.fake
            .configure("interface GigabitEthernet0/5 traffic-shape rate 4000")
    );
    let remove = ["segments", "remove-speed-limit", "--interface", "5"];

    assert_eq!(run(&lab, &remove)?, 10_i32);
    assert_eq!(
        lines(&lab.fake, "traffic-shape"),
        ["traffic-shape rate 4000"]
    );

    let mut confirmed = vec!["--yes"];
    confirmed.extend_from_slice(&remove);
    assert_eq!(run(&lab, &confirmed)?, 0_i32);

    assert_eq!(lines(&lab.fake, "traffic-shape"), Vec::<String>::new());
    let sent = written(&lab.fake);
    assert!(
        sent.iter()
            .any(|line| line == "no interface GigabitEthernet0/5 traffic-shape"),
        "{sent:?}"
    );
    lab.shutdown().await
}

/// Owner question 1: setting the limit of every unregistered client needs `--yes` and runs in
/// the timer; removing it needs neither.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_unregistered_limit_needs_yes_to_set_and_not_to_remove() -> Result<(), Box<dyn Error>> {
    let lab = Lab::behind_vlans().await?;
    let command = ["clients", "speed-limit-unregistered", "--rate", "2000"];

    assert_eq!(run(&lab, &command)?, 10_i32, "the unconfirmed set");
    assert_eq!(written(&lab.fake), Vec::<String>::new());

    let mut confirmed = vec!["--yes"];
    confirmed.extend_from_slice(&command);
    assert_eq!(run(&lab, &confirmed)?, 0_i32);
    let sent = written(&lab.fake);
    let [arm, line, disarm] = sent.as_slice() else {
        return Err(format!("three lines were sent: {sent:?}").into());
    };
    assert!(arm.contains("fail-safe timer"), "{sent:?}");
    assert_eq!(line, "ip traffic-shape unknown-host rate 2000");
    assert!(disarm.contains("fail-safe timer"), "{sent:?}");

    assert_eq!(
        run(&lab, &["clients", "remove-speed-limit-unregistered"])?,
        0_i32
    );
    let after = written(&lab.fake);
    assert_eq!(
        after.get(3..),
        Some(["no ip traffic-shape unknown-host rate".to_owned()].as_slice()),
        "the removal is one line and no timer: {after:?}"
    );
    lab.shutdown().await
}

/// Lessons 1 and 7: a refused line of the subnet addition is undone and the command says what
/// the router holds now, exiting 6; the attempt is audited as failed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failed_subnet_addition_says_it_was_removed_again() -> Result<(), Box<dyn Error>> {
    let lab =
        vlan_lab_refusing(vlan_ports::faults().fail_parse_matching("ipv6 subnet Home mode", 1))
            .await?;

    let run = lab.run(&[
        "--router",
        "lab-1",
        "segments",
        "ipv6-subnet",
        "Home",
        "--interface",
        "Bridge0",
        "--mode",
        "slaac",
        "--prefix-length",
        "64",
    ])?;

    assert_eq!(run.code, 6_i32, "{run:?}");
    assert!(
        run.stderr.contains("Home") && run.stderr.contains("removed again"),
        "{run:?}"
    );
    assert_eq!(lines(&lab.fake, "ipv6"), Vec::<String>::new());
    let audit = lab.audit_text()?;
    let attempt = audit
        .split("action: \"cli.change\"")
        .nth(1)
        .ok_or("the attempt is audited")?;
    assert!(
        attempt
            .split("outcome: ")
            .nth(1)
            .is_some_and(|rest| rest.starts_with("\"failed\"")),
        "{audit}"
    );
    assert!(
        !audit.contains("ipv6 subnet bind"),
        "the bind was never sent: {audit}"
    );
    lab.shutdown().await
}

/// Lessons 1 and 7: when the removal is refused too the command says to remove the subnet by
/// hand.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_subnet_that_cannot_be_removed_says_to_remove_it_by_hand() -> Result<(), Box<dyn Error>> {
    let lab = vlan_lab_refusing(
        vlan_ports::faults()
            .fail_parse_matching("ipv6 subnet Home bind", 1)
            .fail_parse_matching("no ipv6 subnet Home", 1),
    )
    .await?;

    let run = lab.run(&[
        "--router",
        "lab-1",
        "segments",
        "ipv6-subnet",
        "Home",
        "--interface",
        "Bridge0",
        "--mode",
        "slaac",
    ])?;

    assert_eq!(run.code, 6_i32, "{run:?}");
    assert!(
        run.stderr.contains("Home") && run.stderr.contains("could not be removed"),
        "{run:?}"
    );
    lab.shutdown().await
}
