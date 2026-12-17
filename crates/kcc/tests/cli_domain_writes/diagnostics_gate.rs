//! The `Diagnostics` permission on the CLI: a diagnostic job, a capture change and the cable
//! test exit 10 before any request for a role without it, whatever else the role holds.

use core::error::Error;

use kcc_app::permissions::Permission;
use serde_json::Value;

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

/// Starting a diagnostic needs `Diagnostics`.
///
/// A viewer and a custom role that holds `Write` without it exit 10 before any request, and
/// `Read` plus `Diagnostics` runs the job.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_diagnostic_needs_the_diagnostics_permission() -> Result<(), Box<dyn Error>> {
    for (role, permissions) in [
        ("viewer", None),
        ("writer", Some([Permission::Read, Permission::Write])),
    ] {
        let lab = Lab::spawn(&format!("role = \"{role}\"")).await?;
        if let Some(held) = permissions {
            lab.add_role(role, held)?;
        }
        for args in [
            ["diagnostics", "ping", "192.0.2.1"],
            ["diagnostics", "traceroute", "192.0.2.1"],
        ] {
            let run = lab.run(&args)?;
            assert_eq!(run.code, 10_i32, "{role} kcc {args:?}: {run:?}");
        }
        assert_eq!(lab.fake.request_count(), 0, "{:?}", lab.fake.request_log());
        lab.shutdown().await?;
    }
    let lab = Lab::spawn("role = \"diagnostician\"").await?;
    lab.add_role("diagnostician", [Permission::Read, Permission::Diagnostics])?;
    let done = lab.json(&["diagnostics", "ping", "192.0.2.1", "--count", "3"])?;
    assert_eq!(
        done.get("status"),
        Some(&Value::from("completed")),
        "{done}"
    );
    lab.shutdown().await
}

/// The cable test and every capture change need `Diagnostics`.
///
/// A custom role that holds `Write` and `Destructive` without it is refused unsent, and
/// `Diagnostics` without `Destructive` runs the cable test but not a capture change.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_diagnostics_permission_gates_the_cable_test_and_the_capture()
-> Result<(), Box<dyn Error>> {
    let lab = Lab::spawn("role = \"writer\"").await?;
    lab.add_role(
        "writer",
        [Permission::Read, Permission::Write, Permission::Destructive],
    )?;
    for args in WRITES {
        let run = lab.run(args)?;
        assert_eq!(run.code, 10_i32, "writer kcc {args:?}: {run:?}");
    }
    assert_eq!(lab.fake.request_count(), 0, "{:?}", lab.fake.request_log());
    lab.shutdown().await?;

    let held = Lab::spawn("role = \"diagnostician\"").await?;
    held.add_role("diagnostician", [Permission::Read, Permission::Diagnostics])?;
    for args in WRITES.iter().take(3) {
        let run = held.run(args)?;
        assert_eq!(run.code, 10_i32, "diagnostician kcc {args:?}: {run:?}");
    }
    assert!(!held.fake.running_config_text().contains("monitor capture"));
    let cable = held.run(&[
        "--router",
        "lab-1",
        "--yes",
        "monitor",
        "cable-test",
        "GigabitEthernet0/1",
    ])?;
    assert_eq!(cable.code, 0_i32, "{cable:?}");
    held.shutdown().await?;
    Ok(())
}

/// The capture and cable-test reads stay `Read`.
///
/// A viewer, which holds neither `Diagnostics` nor `Destructive`, is not refused by the gate
/// and its reads reach the router.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_viewer_reads_the_capture_and_the_cable_result() -> Result<(), Box<dyn Error>> {
    let lab = Lab::spawn("role = \"viewer\"").await?;
    for args in [
        &["monitor", "rules"][..],
        &["monitor", "status"],
        &["monitor", "self-test"],
        &["monitor", "cable-result", "GigabitEthernet0/1"],
    ] {
        let before = lab.fake.request_count();
        let run = lab.run(args)?;
        assert_ne!(run.code, 10_i32, "viewer kcc {args:?}: {run:?}");
        assert!(lab.fake.request_count() > before, "viewer kcc {args:?}");
    }
    lab.shutdown().await
}
