//! `kcc nvox filters|filter-add|filter-edit|filter-remove`.
//!
//! One number of a SIP line's blocked or allowed list is added, replaced and removed as one line
//! read back; an unlisted line exits 4, a hostile number, an unknown list or a number the list does
//! not hold is refused unsent, and no number reaches the audit log or the output of a change.

use core::error::Error;

use kcc_app::audit::read_entries;
use kcc_i18n::{bundle::tr, keys, locale::Locale};
use kcc_testkit::{FakeRouter, model::Profile};
use serde_json::json;

use super::{
    lab::Lab,
    speed_options::{lines, run, written},
};

/// A number built at run time: no phone number is a literal of the source.
fn number(index: u32) -> String {
    format!("+{}", 440_000_000_u32.saturating_add(index))
}

/// A lab whose router has the SIP line `line-1`.
async fn lab() -> Result<Lab, Box<dyn Error>> {
    let lab = Lab::with_builder("", FakeRouter::builder(Profile::default())).await?;
    for line in [
        "nvox sip line-1 login user-1",
        "nvox sip line-1 enable-blacklist",
        "nvox sip line-1 enable-whitelist-phonebook",
    ] {
        assert!(lab.fake.configure(line), "the fake takes {line}");
    }
    Ok(lab)
}

/// A number is added to the allowed list, another edited in and the first removed, the last removal
/// takes the option away, and `filters` lists the lists on the way.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_number_is_added_edited_and_removed() -> Result<(), Box<dyn Error>> {
    let lab = lab().await?;
    let (first, second, third) = (number(1), number(2), number(3));

    let change = |args: &[&str]| {
        let mut all = vec!["--router", "lab-1", "nvox"];
        all.extend_from_slice(args);
        lab.run(&all)
    };
    let fourth = number(4);
    let mut outputs = vec![
        change(&["filter-add", "whitelist", "line-1", &first])?,
        change(&["filter-add", "whitelist", "line-1", &second])?,
    ];
    let listed = lab.json(&["nvox", "filters"])?;
    outputs.extend([
        change(&["filter-edit", "whitelist", "line-1", &second, &third])?,
        change(&["filter-add", "whitelist", "line-1", &fourth])?,
    ]);
    let kept = |numbers: &[&String]| {
        let joined: Vec<&str> = numbers.iter().map(|text| text.as_str()).collect();
        vec![format!("whitelist {}", joined.join("|"))]
    };
    let plain = || -> Vec<String> {
        lines(&lab.fake, "whitelist")
            .into_iter()
            .filter(|line| line.starts_with("whitelist "))
            .map(|line| line.replace('"', ""))
            .collect()
    };
    outputs.push(change(&["filter-remove", "whitelist", "line-1", &third])?);
    let after_middle = plain();
    outputs.push(change(&["filter-remove", "whitelist", "line-1", &fourth])?);
    let after_last = plain();
    outputs.push(change(&["filter-remove", "whitelist", "line-1", &first])?);

    for output in &outputs {
        assert_eq!(output.code, 0_i32, "{output:?}");
        for index in 1..=4 {
            assert!(
                !output.stdout.contains(&number(index)) && !output.stderr.contains(&number(index)),
                "a change printed a number"
            );
        }
    }
    assert_eq!(
        listed.pointer("/0/whitelist/numbers"),
        Some(&json!([first, second])),
        "{listed}"
    );
    assert_eq!(
        [
            "/0/blacklist/enabled",
            "/0/whitelist/enabled",
            "/0/whitelist_phonebook"
        ]
        .map(|at| listed.pointer(at).cloned()),
        [Some(json!(true)), Some(json!(false)), Some(json!(true))],
        "{listed}"
    );
    assert_eq!(after_middle, kept(&[&first, &fourth]));
    assert_eq!(after_last, kept(&[&first]));
    assert_eq!(plain(), Vec::<String>::new());
    let audit = lab.audit_text()?;
    for index in 1..=4 {
        assert!(
            !audit.contains(&number(index)),
            "the audit log keeps a number"
        );
    }
    Ok(())
}

/// An unlisted line exits 4; a hostile number, an unknown list and a number the list does not hold
/// are refused; nothing is sent.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_number_sends_nothing() -> Result<(), Box<dyn Error>> {
    let lab = lab().await?;
    let before = written(&lab.fake).len();
    let one = number(1);

    let unlisted = run(&lab, &["nvox", "filter-add", "blacklist", "line-9", &one])?;
    let case = run(&lab, &["nvox", "filter-add", "blacklist", "LINE-1", &one])?;
    let hostile = run(
        &lab,
        &["nvox", "filter-add", "blacklist", "line-1", "12;reboot"],
    )?;
    let unknown = run(&lab, &["nvox", "filter-add", "greylist", "line-1", &one])?;
    let absent = run(
        &lab,
        &["nvox", "filter-remove", "blacklist", "line-1", &one],
    )?;

    assert_eq!(unlisted, 4_i32);
    assert_eq!(case, 4_i32);
    for code in [hostile, unknown, absent] {
        assert_ne!(code, 0_i32);
    }
    assert_eq!(written(&lab.fake).len(), before, "nothing was sent");
    Ok(())
}

/// The three changes of the filter are `Write` commands: a viewer is refused each before any
/// router request and the refusal is audited, while the read of the lists stays open to it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_viewer_is_refused_every_filter_change_before_any_request() -> Result<(), Box<dyn Error>>
{
    let lab = Lab::spawn("role = \"viewer\"").await?;
    let (one, two) = (number(1), number(2));
    let changes: [&[&str]; 3] = [
        &["nvox", "filter-add", "blacklist", "line-1", &one],
        &["nvox", "filter-edit", "blacklist", "line-1", &one, &two],
        &["nvox", "filter-remove", "blacklist", "line-1", &one],
    ];
    for args in changes {
        let run = lab.run(args)?;
        assert_eq!(run.code, 10_i32, "{run:?}");
        assert!(
            run.stderr
                .contains(&tr(Locale::En, keys::CLI_ERROR_POLICY, None)),
            "{}",
            run.stderr
        );
        assert_eq!(lab.fake.request_count(), 0, "{:?}", lab.fake.request_log());
    }
    let entries = read_entries(&lab.env.state_dir())?;
    assert_eq!(entries.len(), changes.len(), "{entries:?}");
    assert!(
        entries
            .iter()
            .all(|entry| entry.action == "cli.refused" && entry.outcome == "forbidden"),
        "{entries:?}"
    );
    let read = lab.run(&["nvox", "filters"])?;
    assert_eq!(read.code, 0_i32, "{read:?}");
    lab.shutdown().await
}
