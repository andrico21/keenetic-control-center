//! The permission gate of every tracking and routes-by-domain-list change: a viewer is refused
//! before any router request and the refusal is audited, so no command can be lowered to a
//! read unnoticed.

use kcc_app::audit::read_entries;
use kcc_i18n::{bundle::tr, keys, locale::Locale};

use super::{lab::Lab, support::TestResult};

/// Every write command of `kcc routes tracking` and `kcc policies dns-route`, as a viewer
/// would try it.
const CHANGES: &[&[&str]] = &[
    &[
        "policies",
        "dns-route",
        "Policy9",
        "--group",
        "list-1",
        "--interface",
        "ISP",
    ],
    &[
        "policies",
        "dns-route",
        "Policy9",
        "--group",
        "list-1",
        "--interface",
        "ISP",
        "--remove",
    ],
    &[
        "routes",
        "tracking",
        "ip-routing",
        "1",
        "--interface",
        "ISP",
    ],
    &["routes", "tracking", "ip-routing", "1", "--remove"],
    &[
        "routes",
        "tracking",
        "list-boolean",
        "2",
        "--composition",
        "and",
    ],
    &["routes", "tracking", "list-boolean", "2", "--remove"],
    &[
        "routes",
        "tracking",
        "attach",
        "1",
        "--interface",
        "Bridge0",
        "--group",
        "1",
        "--decrement",
        "10",
    ],
    &[
        "routes",
        "tracking",
        "detach",
        "1",
        "--interface",
        "Bridge0",
        "--group",
        "1",
    ],
];

/// A viewer's change is refused with exit 10 before any router request, and audited.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_viewer_is_refused_every_tracking_change_before_any_request() -> TestResult {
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
