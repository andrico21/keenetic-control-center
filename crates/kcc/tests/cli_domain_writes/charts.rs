//! The monitoring reads of the command line change nothing.
//!
//! They are `kcc wifi channels|utilization|spectrum` and `kcc clients
//! traffic-summary|traffic-chart|traffic-series`; a radio, client or attribute the domain
//! refuses is refused before a request is sent.

use kcc_app::permissions::Permission;
use serde_json::Value;

use super::{lab::Lab, support::TestResult};

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_channels_and_the_traffic_reads_answer_and_change_nothing() -> TestResult {
    let lab = Lab::spawn("").await?;
    let before = lab.fake.running_config_text();

    let channels = lab.json(&["wifi", "channels", "--radio", "WifiMaster1"])?;
    let summary = lab.json(&[
        "clients",
        "traffic-summary",
        "--attribute",
        "rxbytes",
        "--count",
        "3",
    ])?;
    let series = lab.json(&[
        "clients",
        "traffic-series",
        "--mac",
        "02:00:00:00:10:03",
        "--attribute",
        "rxspeed",
    ])?;
    let chart = lab.json(&["clients", "traffic-chart"])?;

    assert_eq!(
        channels.get("total"),
        Some(&Value::from(6_u8)),
        "{channels}"
    );
    assert_eq!(summary.get("total"), Some(&Value::from(6_u8)), "{summary}");
    assert_eq!(series.get("total"), Some(&Value::from(24_u8)), "{series}");
    assert_eq!(chart.get("total"), Some(&Value::from(6_u8)), "{chart}");
    assert_eq!(lab.fake.running_config_text(), before);
    lab.shutdown().await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unlisted_radio_or_client_or_a_hostile_attribute_is_refused() -> TestResult {
    let lab = Lab::spawn("").await?;

    for args in [
        &["wifi", "channels", "--radio", "wifimaster1"][..],
        &["wifi", "channels", "--radio", "Bridge0"],
        &[
            "wifi",
            "utilization",
            "--radio",
            "WifiMaster0",
            "--attribute",
            "load",
        ],
        &[
            "clients",
            "traffic-series",
            "--mac",
            "02:00:00:00:99:99",
            "--attribute",
            "rxbytes",
        ],
        &[
            "clients",
            "traffic-summary",
            "--attribute",
            "rxbytes; reboot",
        ],
        &[
            "clients",
            "traffic-summary",
            "--attribute",
            "rxbytes",
            "--detail",
            "99",
        ],
    ] {
        let refused = lab.run(args)?;
        assert_ne!(refused.code, 0_i32, "{args:?}: {refused:?}");
    }
    lab.shutdown().await
}

/// One monitoring read of each command, with what it needs to be well formed.
const READS: &[&[&str]] = &[
    &["wifi", "channels", "--radio", "WifiMaster1"],
    &[
        "wifi",
        "utilization",
        "--radio",
        "WifiMaster1",
        "--attribute",
        "load",
    ],
    &[
        "wifi",
        "spectrum",
        "--radio",
        "WifiMaster1",
        "--channel",
        "36",
        "--attribute",
        "load",
    ],
    &["clients", "traffic-summary", "--attribute", "rxbytes"],
    &["clients", "traffic-chart"],
    &[
        "clients",
        "traffic-series",
        "--mac",
        "02:00:00:00:10:03",
        "--attribute",
        "rxspeed",
    ],
];

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_viewer_may_run_every_monitoring_read() -> TestResult {
    let lab = Lab::spawn("role = \"viewer\"").await?;
    for args in READS {
        let run = lab.run(args)?;
        assert_ne!(run.code, 10_i32, "kcc {args:?}: {run:?}");
    }
    for args in READS
        .iter()
        .filter(|args| matches!(args.get(1), Some(&("channels" | "traffic-chart"))))
    {
        let run = lab.run(args)?;
        assert_eq!(run.code, 0_i32, "kcc {args:?}: {run:?}");
    }
    lab.shutdown().await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_role_without_read_is_refused_every_monitoring_read_unsent() -> TestResult {
    let lab = Lab::spawn("role = \"writer\"").await?;
    lab.add_role("writer", [Permission::Write])?;
    for args in READS {
        let run = lab.run(args)?;
        assert_eq!(run.code, 10_i32, "kcc {args:?}: {run:?}");
        assert_eq!(
            lab.fake.request_count(),
            0,
            "kcc {args:?}: {:?}",
            lab.fake.request_log()
        );
    }
    lab.shutdown().await
}
