//! `kcc nvox filters|filter-add|filter-edit|filter-remove`.
//!
//! One number of a SIP line's blocked or allowed list is added, replaced and removed as one line
//! read back; an unlisted line exits 4, a hostile number, an unknown list or a number the list does
//! not hold is refused unsent, and no number reaches the audit log or the output of a change.

use core::error::Error;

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
    assert!(
        lab.fake.configure("nvox sip line-1 login user-1"),
        "the fake takes the seeded line"
    );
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
    let mut outputs = vec![
        change(&["filter-add", "whitelist", "line-1", &first])?,
        change(&["filter-add", "whitelist", "line-1", &second])?,
    ];
    let listed = lab.json(&["nvox", "filters"])?;
    outputs.extend([
        change(&["filter-edit", "whitelist", "line-1", &second, &third])?,
        change(&["filter-remove", "whitelist", "line-1", &first])?,
        change(&["filter-remove", "whitelist", "line-1", &third])?,
    ]);

    for output in &outputs {
        assert_eq!(output.code, 0_i32, "{output:?}");
        for index in 1..=3 {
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
    assert_eq!(lines(&lab.fake, "whitelist"), Vec::<String>::new());
    let audit = lab.audit_text()?;
    for index in 1..=3 {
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
