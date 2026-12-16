//! Packet capture and cable test command acceptance.

use core::error::Error;

use kcc_i18n::{bundle::tr, keys, locale::Locale};

use super::lab::Lab;

/// Every capture and cable-test write, as a role without the permission would try it.
const WRITES: &[&[&str]] = &[
    &[
        "--confirm-destructive",
        "lab-1",
        "monitor",
        "set",
        "Bridge0",
        "--timeout-ms",
        "1000",
    ],
    &[
        "--confirm-destructive",
        "lab-1",
        "monitor",
        "start",
        "Bridge0",
    ],
    &[
        "--confirm-destructive",
        "lab-1",
        "monitor",
        "reset",
        "Bridge0",
    ],
    &["--yes", "monitor", "cable-test", "GigabitEthernet0/1"],
];

/// Every CLI line the fake router was sent since `skip` requests.
fn sent(lab: &Lab, skip: u64) -> Result<Vec<String>, Box<dyn Error>> {
    Ok(lab
        .fake
        .request_log()
        .iter()
        .skip(usize::try_from(skip)?)
        .flat_map(|record| record.commands().flatten().map(str::to_owned))
        .collect())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_rule_is_set_started_read_and_reset() -> Result<(), Box<dyn Error>> {
    let lab = Lab::spawn("").await?;

    let set = lab.run(&[
        "--router",
        "lab-1",
        "--confirm-destructive",
        "lab-1",
        "monitor",
        "set",
        "Bridge0",
        "--timeout-ms",
        "60000",
        "--filter",
        "tcp port 443",
    ])?;
    assert_eq!(set.code, 0_i32, "{set:?}");
    let configuration = lab.fake.running_config_text();
    assert!(configuration.contains("monitor capture interface Bridge0 timeout 60000"));
    assert!(
        !configuration.contains("Bridge0 enable"),
        "setting a rule never starts it"
    );

    let start = lab.run(&[
        "--router",
        "lab-1",
        "--confirm-destructive",
        "lab-1",
        "monitor",
        "start",
        "Bridge0",
    ])?;
    assert_eq!(start.code, 0_i32, "{start:?}");
    let status = lab.json(&["--router", "lab-1", "monitor", "status"])?;
    assert!(status.to_string().contains("\"started\":true"), "{status}");

    let reset = lab.run(&[
        "--router",
        "lab-1",
        "--confirm-destructive",
        "lab-1",
        "monitor",
        "reset",
        "Bridge0",
    ])?;
    assert_eq!(reset.code, 0_i32, "{reset:?}");
    assert!(!lab.fake.running_config_text().contains("monitor capture"));
    lab.shutdown().await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_start_of_an_unbounded_rule_and_a_hostile_value_are_refused_unsent()
-> Result<(), Box<dyn Error>> {
    let lab = Lab::spawn("").await?;
    let set = lab.run(&[
        "--router",
        "lab-1",
        "--confirm-destructive",
        "lab-1",
        "monitor",
        "set",
        "Bridge0",
        "--max-frame",
        "1500",
    ])?;
    assert_eq!(set.code, 0_i32, "{set:?}");
    let before = lab.fake.request_count();

    let start = lab.run(&[
        "--router",
        "lab-1",
        "--confirm-destructive",
        "lab-1",
        "monitor",
        "start",
        "Bridge0",
    ])?;
    let hostile = lab.run(&[
        "--router",
        "lab-1",
        "--confirm-destructive",
        "lab-1",
        "monitor",
        "set",
        "Bridge0",
        "--filter",
        "tcp; reset",
    ])?;
    let case = lab.run(&[
        "--router",
        "lab-1",
        "--confirm-destructive",
        "lab-1",
        "monitor",
        "set",
        "bridge0",
        "--timeout-ms",
        "10",
    ])?;

    for refused in [&start, &hostile, &case] {
        assert_ne!(refused.code, 0_i32, "{refused:?}");
    }
    assert!(
        sent(&lab, before)?
            .iter()
            .all(|line| !line.starts_with("monitor")),
        "nothing was sent"
    );
    lab.shutdown().await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_cable_test_names_only_a_listed_port() -> Result<(), Box<dyn Error>> {
    let lab = Lab::spawn("").await?;
    let before = lab.fake.request_count();

    let bridge = lab.run(&[
        "--router",
        "lab-1",
        "--yes",
        "monitor",
        "cable-test",
        "Bridge0",
    ])?;
    assert_ne!(bridge.code, 0_i32, "{bridge:?}");
    assert_eq!(sent(&lab, before)?, Vec::<String>::new());

    let port = lab.run(&[
        "--router",
        "lab-1",
        "--yes",
        "monitor",
        "cable-test",
        "GigabitEthernet0/1",
    ])?;
    assert_eq!(port.code, 0_i32, "{port:?}");
    assert!(
        sent(&lab, before)?.contains(&"interface GigabitEthernet0/1 cable-diagnostics".to_owned())
    );
    lab.shutdown().await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_viewer_cannot_change_a_capture_or_test_a_cable() -> Result<(), Box<dyn Error>> {
    let lab = Lab::spawn("role = \"viewer\"").await?;
    for args in WRITES {
        let run = lab.run(args)?;
        assert_eq!(run.code, 10_i32, "kcc {args:?}: {run:?}");
        assert!(
            run.stderr
                .contains(&tr(Locale::En, keys::CLI_ERROR_POLICY, None)),
            "{}",
            run.stderr
        );
    }
    assert_eq!(lab.fake.request_count(), 0, "{:?}", lab.fake.request_log());
    lab.shutdown().await?;
    Ok(())
}

/// An operator holds `Write` but not the destructive permission: the capture changes are
/// refused unsent, and the cable test, a write, goes through.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_operator_may_test_a_cable_but_not_change_a_capture() -> Result<(), Box<dyn Error>> {
    let lab = Lab::spawn("role = \"operator\"").await?;
    for args in WRITES.iter().take(3) {
        let run = lab.run(args)?;
        assert_eq!(run.code, 10_i32, "kcc {args:?}: {run:?}");
    }
    assert!(!lab.fake.running_config_text().contains("monitor capture"));
    let cable = lab.run(&[
        "--router",
        "lab-1",
        "--yes",
        "monitor",
        "cable-test",
        "GigabitEthernet0/1",
    ])?;
    assert_eq!(cable.code, 0_i32, "{cable:?}");
    lab.shutdown().await?;
    Ok(())
}
