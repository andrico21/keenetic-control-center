//! `kcc nvox`: options, SIP lines and the call history.
//!
//! Each is written and read back; an item the router does not list exits 4 and sends nothing, a
//! hostile word is refused unsent, a credential reaches the router only through a file or a prompt,
//! and the clear of the call history needs the router's name.

use core::error::Error;
use std::process;

use kcc_app::permissions::Permission;
use kcc_i18n::{bundle::tr_named, keys, locale::Locale};
use kcc_testkit::{FakeRouter, FaultInjection, model::Profile};
use serde_json::{Value, json};

use super::{
    lab::Lab,
    speed_options::{lines, run, written},
};

/// A lab whose router keeps a call history of a hundred and fifty calls and one SIP line.
async fn calling() -> Result<Lab, Box<dyn Error>> {
    let rows: Vec<Value> = (0_u32..150)
        .map(|index| json!({"number": format!("planted-number-{index}"), "type": "in"}))
        .collect();
    let builder = FakeRouter::builder(Profile::default())
        .show_fixture("nvox/call-history", json!({"call": rows}));
    let lab = Lab::with_builder("", builder).await?;
    assert!(
        lab.fake.configure("nvox sip line-1 login user-1"),
        "the fake takes the seeded line"
    );
    Ok(lab)
}

/// An option is set, a switch switched on and off and an option reset, each as one line read back;
/// an unlisted item exits 4 and a hostile word is refused, both unsent.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn options_are_set_switched_and_reset() -> Result<(), Box<dyn Error>> {
    let lab = calling().await?;

    for args in [
        &["nvox", "set", "sip-common.udp-port", "5061"][..],
        &["nvox", "set", "sip.disable", "--item", "line-1"],
        &["nvox", "reset", "sip.disable", "--item", "line-1"],
        &[
            "nvox",
            "set",
            "sip.display-name",
            "--item",
            "line-1",
            "Alice Smith",
        ],
    ] {
        assert_eq!(run(&lab, args)?, 0_i32, "{args:?}");
    }
    let before = written(&lab.fake).len();
    let unlisted = run(&lab, &["nvox", "set", "sip.login", "--item", "line-9", "x"])?;
    let hostile = run(
        &lab,
        &["nvox", "set", "sip.login", "--item", "line-1", "a;reboot"],
    )?;
    let bounds = run(&lab, &["nvox", "set", "sip-common.udp-port", "70000"])?;
    let unknown = run(&lab, &["nvox", "set", "sip.nothing"])?;

    assert_eq!(unlisted, 4_i32);
    assert_ne!(hostile, 0_i32);
    assert_ne!(bounds, 0_i32);
    assert_ne!(unknown, 0_i32);
    assert_eq!(written(&lab.fake).len(), before, "nothing was sent");
    assert_eq!(lines(&lab.fake, "udp-port"), ["udp-port 5061".to_owned()]);
    assert_eq!(lines(&lab.fake, "disable"), Vec::<String>::new());
    assert_eq!(
        lines(&lab.fake, "display-name"),
        ["display-name \"Alice Smith\"".to_owned()]
    );
    let shown = lab.json(&["nvox", "options"])?;
    assert!(
        shown.as_array().is_some_and(|rows| rows
            .iter()
            .any(|row| row.get("option") == Some(&json!("sip.login")))),
        "{shown}"
    );
    Ok(())
}

/// A SIP line is added with its password from a file, enabled and removed; the password reaches
/// the router and nothing else.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_sip_line_is_added_and_removed_without_printing_its_password()
-> Result<(), Box<dyn Error>> {
    let lab = calling().await?;
    let secret = format!("cli-sip-{}", process::id());
    let file = lab.env.write("password", &secret)?;
    let path = file.to_str().ok_or("non-UTF-8 path")?;

    let added = lab.run(&[
        "--router",
        "lab-1",
        "--password-file",
        path,
        "nvox",
        "line-add",
        "line-9",
        "--login",
        "user-9",
        "--domain",
        "sip-9.example.invalid",
        "--enable",
    ])?;
    let running = lab.fake.running_config_text();
    let removed = run(&lab, &["nvox", "line-remove", "line-9"])?;
    let again = run(&lab, &["nvox", "line-remove", "line-9"])?;

    assert_eq!(added.code, 0_i32, "{added:?}");
    assert!(!added.stdout.contains(&secret) && !added.stderr.contains(&secret));
    for expected in ["sip line-9", " login user-9", " password ns3 "] {
        assert!(running.contains(expected), "{expected}: {running}");
    }
    assert!(!running.contains(&secret));
    assert!(!running.contains(" disable"), "the line was enabled");
    assert_eq!(removed, 0_i32);
    assert_eq!(again, 4_i32, "the line is gone");
    assert_eq!(lines(&lab.fake, "line-9"), Vec::<String>::new());
    Ok(())
}

/// The call history is read a page at a time and cleared only with the router's name.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_call_history_is_paged_and_cleared_only_when_confirmed() -> Result<(), Box<dyn Error>> {
    let lab = calling().await?;

    let page = lab.json(&["--router", "lab-1", "nvox", "calls", "--limit", "500"])?;
    let refused = run(&lab, &["nvox", "clear-history"])?;
    let sent = written(&lab.fake);
    let cleared = lab.run(&[
        "--router",
        "lab-1",
        "--confirm-destructive",
        "lab-1",
        "nvox",
        "clear-history",
    ])?;

    assert_eq!(
        page.pointer("/rows")
            .and_then(Value::as_array)
            .map(Vec::len),
        Some(100),
        "{page}"
    );
    assert_eq!(refused, 10_i32);
    assert!(
        !sent.iter().any(|line| line.contains("call-history clear")),
        "{sent:?}"
    );
    assert_eq!(cleared.code, 0_i32, "{cleared:?}");
    assert!(
        written(&lab.fake)
            .iter()
            .any(|line| line == "nvox call-history clear")
    );
    Ok(())
}

/// A role with `Write` and no `Destructive` cannot clear the call history, even with the router's
/// name: the CLI refuses with exit 10 before any request.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_writer_cannot_clear_the_call_history() -> Result<(), Box<dyn Error>> {
    let lab = Lab::spawn("role = \"writer\"").await?;
    lab.add_role("writer", [Permission::Read, Permission::Write])?;

    let refused = lab.run(&[
        "--router",
        "lab-1",
        "--confirm-destructive",
        "lab-1",
        "nvox",
        "clear-history",
    ])?;

    assert_eq!(refused.code, 10_i32, "{refused:?}");
    assert_eq!(
        lab.fake.request_log().len(),
        0,
        "a refused clear contacted the router"
    );
    lab.shutdown().await
}

/// A refused line of an added SIP line leaves none: the CLI exits with the router code, says the
/// line was created and removed again, and the router lists no line of it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_line_of_an_added_sip_line_leaves_none_and_the_cli_says_so()
-> Result<(), Box<dyn Error>> {
    let said = tr_named(Locale::En, keys::DOMAINS_NVOX_LINE_REMOVED, "line-9");
    let faults = FaultInjection::default().fail_parse_matching(" login ", 1);
    let builder = FakeRouter::builder(Profile::default()).faults(faults);
    let lab = Lab::with_builder("", builder).await?;
    let file = lab
        .env
        .write("password", &format!("cli-sip-{}", process::id()))?;
    let path = file.to_str().ok_or("non-UTF-8 path")?;

    let refused = lab.run(&[
        "--lang",
        "en",
        "--router",
        "lab-1",
        "--password-file",
        path,
        "nvox",
        "line-add",
        "line-9",
        "--login",
        "user-9",
        "--domain",
        "sip-9.example.invalid",
    ])?;

    assert_eq!(refused.code, 6_i32, "{refused:?}");
    assert!(refused.stderr.contains(&said), "{refused:?}");
    assert_eq!(lines(&lab.fake, "line-9"), Vec::<String>::new());
    lab.shutdown().await?;
    Ok(())
}

/// A line added without `--enable` stays disabled: the running configuration keeps its `disable`
/// line.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_sip_line_added_without_enable_stays_disabled() -> Result<(), Box<dyn Error>> {
    let lab = calling().await?;
    let file = lab
        .env
        .write("password", &format!("cli-sip-{}", process::id()))?;
    let path = file.to_str().ok_or("non-UTF-8 path")?;

    let added = lab.run(&[
        "--router",
        "lab-1",
        "--password-file",
        path,
        "nvox",
        "line-add",
        "line-9",
        "--login",
        "user-9",
        "--domain",
        "sip-9.example.invalid",
    ])?;

    assert_eq!(added.code, 0_i32, "{added:?}");
    assert!(
        lab.fake.running_config_text().contains(" disable"),
        "the line was built disabled and left so"
    );
    lab.shutdown().await
}
