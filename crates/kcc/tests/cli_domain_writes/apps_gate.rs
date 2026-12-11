//! The permission gate of every `kcc apps` change: a viewer is refused before any router request
//! and the refusal is audited, so no command can be lowered to a read unnoticed.

use kcc_app::audit::read_entries;
use kcc_i18n::{bundle::tr, keys, locale::Locale};

use super::{lab::Lab, support::TestResult};

/// Every change command of `kcc apps`, as a viewer would try it.
const CHANGES: &[&[&str]] = &[
    &["apps", "service", "cifs", "on"],
    &["apps", "service", "dlna", "off"],
    &["apps", "switch", "cifs-automount", "on"],
    &["apps", "switch", "cifs-map-hidden", "off"],
    &["apps", "switch", "webdav-enable", "on"],
    &[
        "apps",
        "switch",
        "printer-bidirectional",
        "on",
        "--printer",
        "printer-1",
    ],
    &["apps", "set", "dlna-port", "8200"],
    &["apps", "set", "webdav-security-level", "public"],
    &["apps", "reset", "dlna-port"],
    &["apps", "share", "add", "docs", "volume-1:/docs"],
    &["apps", "share", "remove", "docs"],
    &["apps", "directory", "add", "volume-1:/video"],
    &["apps", "directory", "remove", "volume-1:/video"],
];

/// A viewer's change is refused with exit 10 before any router request, and audited.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_viewer_is_refused_every_apps_change_before_any_request() -> TestResult {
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
