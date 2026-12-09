//! The permission gate of every `kcc ntce` change: a viewer is refused before any router request
//! and the refusal is audited, so no command can be lowered to a read unnoticed.

use kcc_app::audit::read_entries;
use kcc_i18n::{bundle::tr, keys, locale::Locale};

use super::{lab::Lab, support::TestResult};

/// Every change command of `kcc ntce`, as a viewer would try it.
const CHANGES: &[&[&str]] = &[
    &["ntce", "qos", "off"],
    &["ntce", "qos-priority", "surfing", "--priority", "2"],
    &["ntce", "qos-priority", "surfing", "--reset"],
    &["ntce", "analyser", "debug", "on"],
    &[
        "ntce",
        "upstream-limit",
        "--interface",
        "ISP",
        "--direction",
        "input",
        "--rate",
        "100",
    ],
    &[
        "ntce",
        "upstream-limit",
        "--interface",
        "ISP",
        "--direction",
        "output",
        "--auto",
    ],
    &[
        "ntce",
        "remove-upstream-limit",
        "--interface",
        "ISP",
        "--direction",
        "input",
    ],
    &["ntce", "profile", "add", "profile-1", "--kind", "deny"],
    &["ntce", "profile", "edit", "profile-1", "enable"],
    &["ntce", "profile", "remove", "profile-1"],
    &[
        "ntce",
        "assign",
        "host",
        "--mac",
        "02:00:00:00:56:01",
        "--profile",
        "profile-1",
    ],
    &[
        "ntce",
        "assign",
        "remove-host",
        "--mac",
        "02:00:00:00:56:01",
    ],
    &[
        "ntce",
        "assign",
        "interface",
        "--interface",
        "Bridge0",
        "--profile",
        "profile-1",
    ],
    &[
        "ntce",
        "assign",
        "remove-interface",
        "--interface",
        "Bridge0",
    ],
];

/// A viewer's change is refused with exit 10 before any router request, and audited.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_viewer_is_refused_every_ntce_change_before_any_request() -> TestResult {
    let lab = Lab::spawn("role = \"viewer\"").await?;
    for args in CHANGES {
        let run = lab.run(args)?;
        assert_eq!(run.code, 10_i32, "kcc {args:?}: {run:?}");
        assert!(
            run.stderr
                .contains(&tr(Locale::En, keys::CLI_ERROR_POLICY, None)),
            "{}",
            run.stderr
        );
        assert_eq!(
            lab.fake.request_count(),
            0,
            "kcc {args:?}: {:?}",
            lab.fake.request_log()
        );
    }
    let entries = read_entries(&lab.env.state_dir())?;
    assert_eq!(entries.len(), CHANGES.len(), "{entries:?}");
    assert!(
        entries
            .iter()
            .all(|entry| entry.action == "cli.refused" && entry.outcome == "forbidden"),
        "{entries:?}"
    );
    lab.shutdown().await
}
