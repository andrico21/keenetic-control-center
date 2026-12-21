//! `kcc hotspot filter`: the keyword filter's profiles and assignments.
//!
//! Each is written and read back; a removal names the row the router lists and exits 4 for one
//! it does not; a router without the component exits 4 and sends nothing; a viewer is refused
//! before any router request; a hostile word is refused unsent.

use core::error::Error;

use kcc_app::audit::read_entries;
use kcc_testkit::{FakeRouter, FakeRouterBuilder, model::Profile};
use serde_json::json;

use super::{
    lab::Lab,
    speed_options::{lines, run, written},
};

/// `show version` of a KN-1811 on 5.2.2 whose installed components are `components`.
fn version(components: &str) -> serde_json::Value {
    json!({
        "title": "5.2.2", "release": "5.02.C.2.0-0", "model": "Keenetic Ultra",
        "device": "Ultra", "hw_id": "KN-1811", "hw_version": "10000000", "hw_type": "router",
        "arch": "aarch64", "sandbox": "stable", "vendor": "Keenetic",
        "manufacturer": "Keenetic Ltd.", "series": "KN", "region": "EA",
        "ndm": {"exact": "0-00000000", "cdate": "1 Jan 2026"},
        "ndw": {"components": components, "features": "wifi2ghz"},
    })
}

/// A 5.2.2 router with `components`.
fn router(components: &str) -> FakeRouterBuilder {
    FakeRouter::builder(Profile::default()).show_fixture("version", version(components))
}

/// A lab whose router has the keyword filter component and the group `words-1`.
async fn with_filter() -> Result<Lab, Box<dyn Error>> {
    let lab = Lab::with_builder("", router("base,keyword-filter")).await?;
    assert!(
        lab.fake
            .configure("object-group fqdn-keyword words-1 include casino"),
        "the keyword group is configured"
    );
    Ok(lab)
}

/// A profile is added, changed, assigned and removed; each write reads back as the line it sent.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_profile_is_added_changed_assigned_and_removed() -> Result<(), Box<dyn Error>> {
    let lab = with_filter().await?;
    let mac = "02:00:00:00:57:01";
    for args in [
        &[
            "hotspot",
            "filter",
            "add",
            "profile-1",
            "--object-group",
            "words-1",
            "--enable",
        ][..],
        &[
            "hotspot",
            "filter",
            "edit",
            "profile-1",
            "description",
            "two words",
        ],
        &[
            "hotspot",
            "filter",
            "assign",
            "host",
            "--mac",
            mac,
            "--profile",
            "profile-1",
        ],
    ] {
        assert_eq!(run(&lab, args)?, 0_i32, "{args:?}");
    }
    let held = lab.fake.running_config_text();
    for wanted in ["object-group words-1", "enable", "assign host"] {
        assert!(held.contains(wanted), "{wanted}: {held}");
    }

    let before = written(&lab.fake).len();
    assert_eq!(
        run(&lab, &["hotspot", "filter", "remove", "profile-1"])?,
        4_i32,
        "in use"
    );
    assert_eq!(
        run(
            &lab,
            &[
                "hotspot",
                "filter",
                "assign",
                "remove-host",
                "--mac",
                "02:00:00:00:57:02"
            ]
        )?,
        4_i32
    );
    assert_eq!(run(&lab, &["hotspot", "filter", "add", "bad;word"])?, 4_i32);
    assert_eq!(written(&lab.fake).len(), before, "nothing was sent");
    for args in [
        &["hotspot", "filter", "assign", "remove-host", "--mac", mac][..],
        &["hotspot", "filter", "remove", "profile-1"],
    ] {
        assert_eq!(run(&lab, args)?, 0_i32, "{args:?}");
    }
    assert_eq!(lines(&lab.fake, "ip hotspot filter"), Vec::<String>::new());
    let shown = lab.run(&["--router", "lab-1", "hotspot", "filter", "show"])?;
    assert_eq!(shown.code, 0_i32);
    assert!(shown.stdout.contains("words-1"), "{}", shown.stdout);
    lab.shutdown().await
}

/// A router without the component refuses every change (exit 4) and sends nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_router_without_the_component_refuses_every_change() -> Result<(), Box<dyn Error>> {
    let lab = Lab::with_builder("", router("base")).await?;
    for args in [
        &["hotspot", "filter", "add", "profile-1"][..],
        &["hotspot", "filter", "remove", "profile-1"],
        &[
            "hotspot",
            "filter",
            "assign",
            "interface",
            "--interface",
            "Bridge0",
            "--profile",
            "profile-1",
        ],
    ] {
        assert_eq!(run(&lab, args)?, 4_i32, "{args:?}");
    }
    assert_eq!(written(&lab.fake), Vec::<String>::new());
    lab.shutdown().await
}

/// A viewer's change is refused with exit 10 before any router request, and audited.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_viewer_is_refused_every_keyword_filter_change_before_any_request()
-> Result<(), Box<dyn Error>> {
    const CHANGES: &[&[&str]] = &[
        &["hotspot", "filter", "add", "profile-1"],
        &["hotspot", "filter", "edit", "profile-1", "enable"],
        &["hotspot", "filter", "remove", "profile-1"],
        &[
            "hotspot",
            "filter",
            "assign",
            "host",
            "--mac",
            "02:00:00:00:57:01",
            "--profile",
            "profile-1",
        ],
        &[
            "hotspot",
            "filter",
            "assign",
            "remove-host",
            "--mac",
            "02:00:00:00:57:01",
        ],
        &[
            "hotspot",
            "filter",
            "assign",
            "interface",
            "--interface",
            "Bridge0",
            "--profile",
            "profile-1",
        ],
        &[
            "hotspot",
            "filter",
            "assign",
            "remove-interface",
            "--interface",
            "Bridge0",
        ],
    ];
    let lab = Lab::spawn("role = \"viewer\"").await?;
    for args in CHANGES {
        let run = lab.run(args)?;
        assert_eq!(run.code, 10_i32, "kcc {args:?}: {run:?}");
        assert_eq!(lab.fake.request_count(), 0, "kcc {args:?}");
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

/// A refused line of an added profile leaves none and the command says so, with the
/// profile's name, under a failing exit code.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_line_of_an_added_profile_leaves_none_and_the_command_says_so()
-> Result<(), Box<dyn Error>> {
    use kcc_i18n::{bundle::tr_named, keys, locale::Locale};
    use kcc_testkit::FaultInjection;

    let faulted = router("base,keyword-filter")
        .faults(FaultInjection::default().fail_parse_matching("object-group words-1", 1));
    let lab = Lab::with_builder("", faulted).await?;
    assert!(
        lab.fake
            .configure("object-group fqdn-keyword words-1 include casino"),
        "the keyword group is configured"
    );
    let outcome = lab.run(&[
        "--router",
        "lab-1",
        "hotspot",
        "filter",
        "add",
        "profile-1",
        "--object-group",
        "words-1",
    ])?;
    assert_ne!(outcome.code, 0_i32, "{outcome:?}");
    let said = tr_named(
        Locale::En,
        keys::DOMAINS_KEYWORD_PROFILE_REMOVED,
        "profile-1",
    );
    assert!(outcome.stderr.contains(&said), "{}", outcome.stderr);
    assert_eq!(lines(&lab.fake, "ip hotspot filter"), Vec::<String>::new());
    lab.shutdown().await
}
