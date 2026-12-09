//! `kcc ntce`: `IntelliQoS`, upstream limits, application filter profiles and assignments.
//!
//! Each is written and read back; a removal names the row the router lists and exits 4 for one
//! it does not, and a hostile word is refused unsent.

use core::error::Error;

use kcc_i18n::{bundle::tr_named, keys, locale::Locale};
use kcc_testkit::{FakeRouter, FakeRouterBuilder, FaultInjection, model::Profile};
use serde_json::json;

use super::{
    lab::Lab,
    speed_options::{lines, run, written},
};

/// A router that lists the applications `app-1` to `app-250` and the group `group-1`.
fn router() -> FakeRouterBuilder {
    let row = |id: u32, short: String| json!({"id-num": id, "short": short, "long": "long"});
    FakeRouter::builder(Profile::default())
        .show_fixture(
            "ntce/applications",
            json!({"application": (1..=250).map(|id| row(id, format!("app-{id}"))).collect::<Vec<_>>()}),
        )
        .show_fixture("ntce/groups", json!({"group": [row(1, "group-1".to_owned())]}))
}

/// A lab whose router lists the applications `app-1` to `app-250` and the group `group-1`.
async fn listing() -> Result<Lab, Box<dyn Error>> {
    Lab::with_builder("", router()).await
}

/// `IntelliQoS`, a category priority and an analyser switch are written as one line each.
///
/// Each is read back and returned to the default by its `no` form; a category the router does
/// not list exits 4 and sends nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn intelliqos_and_the_analyser_switches_are_written_and_read_back()
-> Result<(), Box<dyn Error>> {
    let lab = listing().await?;
    assert!(lab.fake.configure("ntce qos category surfing priority 1"));

    for args in [
        &["ntce", "qos", "on"][..],
        &["ntce", "qos-priority", "surfing", "--priority", "3"],
        &["ntce", "analyser", "debug", "on"],
    ] {
        assert_eq!(run(&lab, args)?, 0_i32, "{args:?}");
    }
    let before = written(&lab.fake).len();
    assert_eq!(
        run(&lab, &["ntce", "qos-priority", "work", "--priority", "2"])?,
        4_i32
    );
    assert_eq!(written(&lab.fake).len(), before, "nothing was sent");
    assert_eq!(
        run(&lab, &["ntce", "qos-priority", "surfing", "--reset"])?,
        0_i32
    );

    assert_eq!(lines(&lab.fake, "qos"), ["qos enable".to_owned()]);
    assert_eq!(lines(&lab.fake, "debug"), ["debug".to_owned()]);
    assert_eq!(lines(&lab.fake, "surfing"), Vec::<String>::new());
    let shown = lab.run(&["--router", "lab-1", "ntce", "show"])?;
    assert_eq!(shown.code, 0_i32);
    assert!(shown.stdout.contains("\"enabled\""), "{}", shown.stdout);
    Ok(())
}

/// An upstream limit is a management change.
///
/// It is refused without `--yes` (exit 10) and sent with it; its removal names the interface
/// and direction.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_upstream_limit_is_a_management_change() -> Result<(), Box<dyn Error>> {
    let lab = listing().await?;
    let limit_args = [
        "ntce",
        "upstream-limit",
        "--interface",
        "ISP",
        "--direction",
        "input",
        "--rate",
        "100",
    ];

    let refused = run(&lab, &limit_args)?;
    let sent = written(&lab.fake).len();
    let mut confirmed = vec!["--yes"];
    confirmed.extend(limit_args);
    let applied = run(&lab, &confirmed)?;
    let removed = run(
        &lab,
        &[
            "ntce",
            "remove-upstream-limit",
            "--interface",
            "ISP",
            "--direction",
            "input",
        ],
    )?;
    let again = run(
        &lab,
        &[
            "ntce",
            "remove-upstream-limit",
            "--interface",
            "ISP",
            "--direction",
            "input",
        ],
    )?;

    assert_eq!((refused, sent), (10_i32, 0));
    assert_eq!((applied, removed, again), (0_i32, 0_i32, 4_i32));
    assert_eq!(lines(&lab.fake, "rate-limit"), Vec::<String>::new());
    Ok(())
}

/// A profile is added with its rules, assigned to a client and taken away again.
///
/// The profile is not removed while assigned (exit 4) and a hostile name is refused unsent.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_profile_is_added_assigned_and_removed() -> Result<(), Box<dyn Error>> {
    let lab = listing().await?;

    assert_eq!(
        run(
            &lab,
            &[
                "ntce",
                "profile",
                "add",
                "profile-1",
                "--kind",
                "deny",
                "--application",
                "app-1",
                "--group",
                "group-1"
            ]
        )?,
        0_i32
    );
    assert_eq!(
        run(
            &lab,
            &[
                "ntce",
                "profile",
                "edit",
                "profile-1",
                "add-application",
                "app-2"
            ]
        )?,
        0_i32
    );
    assert_eq!(
        run(
            &lab,
            &[
                "ntce",
                "assign",
                "host",
                "--mac",
                "02:00:00:00:56:01",
                "--profile",
                "profile-1"
            ]
        )?,
        0_i32
    );
    let before = written(&lab.fake).len();
    assert_eq!(
        run(&lab, &["ntce", "profile", "remove", "profile-1"])?,
        4_i32
    );
    assert_eq!(
        run(
            &lab,
            &["ntce", "profile", "add", "x;reboot", "--kind", "deny"]
        )?,
        4_i32
    );
    assert_eq!(
        run(
            &lab,
            &[
                "ntce",
                "assign",
                "remove-host",
                "--mac",
                "02:00:00:00:56:09"
            ]
        )?,
        4_i32
    );
    assert_eq!(written(&lab.fake).len(), before, "nothing was sent");
    assert_eq!(
        run(
            &lab,
            &[
                "ntce",
                "assign",
                "remove-host",
                "--mac",
                "02:00:00:00:56:01"
            ]
        )?,
        0_i32
    );
    assert_eq!(
        run(&lab, &["ntce", "profile", "remove", "profile-1"])?,
        0_i32
    );
    assert_eq!(lines(&lab.fake, "profile-1"), Vec::<String>::new());
    Ok(())
}

/// A table is listed one bounded page at a time.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_table_is_listed_one_page_at_a_time() -> Result<(), Box<dyn Error>> {
    let lab = listing().await?;
    let page = lab.run(&[
        "--router",
        "lab-1",
        "ntce",
        "table",
        "applications",
        "--limit",
        "5",
    ])?;
    assert_eq!(page.code, 0_i32);
    assert!(
        page.stdout.contains("\"total\": 250") || page.stdout.contains("\"total\":250"),
        "{}",
        page.stdout
    );
    Ok(())
}

/// A refused line of an added profile leaves none: the CLI exits with the router code, says
/// the profile was created and removed again, and the router lists no line of it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_line_of_an_added_profile_leaves_none_and_the_cli_says_so()
-> Result<(), Box<dyn Error>> {
    let said = tr_named(Locale::En, keys::DOMAINS_NTCE_PROFILE_REMOVED, "profile-1");
    let faults = FaultInjection::default().fail_parse_matching("type deny", 1);
    let lab = Lab::with_builder("", router().faults(faults)).await?;

    let run = lab.run(&[
        "--lang",
        "en",
        "--router",
        "lab-1",
        "ntce",
        "profile",
        "add",
        "profile-1",
        "--kind",
        "deny",
    ])?;

    assert_eq!(run.code, 6_i32, "{run:?}");
    assert!(run.stderr.contains(&said), "{run:?}");
    assert_eq!(lines(&lab.fake, "profile-1"), Vec::<String>::new());
    lab.shutdown().await?;
    Ok(())
}
