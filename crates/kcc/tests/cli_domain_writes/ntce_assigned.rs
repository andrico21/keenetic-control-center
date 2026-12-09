//! `kcc ntce profile edit` of a profile that is assigned: never into a whitelist that names
//! nothing, and the profile of the management segment only with `--yes`.

use core::error::Error;

use kcc_testkit::{FakeRouter, model::Profile};
use serde_json::json;

use super::{
    lab::Lab,
    speed_options::{lines, run, written},
};

/// A blacklist assigned to a client and a whitelist of one rule assigned to the bridge kcc's
/// connection runs through, on a router that lists the application `app-1`.
async fn assigned() -> Result<Lab, Box<dyn Error>> {
    let row = |id: u32, short: &str| json!({"id-num": id, "short": short, "long": "long"});
    let builder = FakeRouter::builder(Profile::default()).show_fixture(
        "ntce/applications",
        json!({"application": [row(1, "app-1")]}),
    );
    let lab = Lab::with_builder("", builder).await?;
    for line in [
        "ntce filter profile profile-1 type deny",
        "ntce filter profile profile-2 type permit",
        "ntce filter profile profile-2 application app-1",
        "ntce filter assign host 02:00:00:00:59:01 profile-1",
        "ntce filter assign interface Bridge0 profile-2",
    ] {
        assert!(lab.fake.configure(line), "{line}");
    }
    Ok(lab)
}

/// An assigned blacklist is not made a whitelist and the last rule of an assigned whitelist is
/// not removed: exit 4 even with `--yes`, and nothing is sent.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_assigned_profile_is_not_edited_into_a_whitelist_that_names_nothing()
-> Result<(), Box<dyn Error>> {
    let lab = assigned().await?;
    let before = written(&lab.fake).len();

    let permit = run(
        &lab,
        &[
            "--yes",
            "ntce",
            "profile",
            "edit",
            "profile-1",
            "kind",
            "permit",
        ],
    )?;
    let last = run(
        &lab,
        &[
            "--yes",
            "ntce",
            "profile",
            "edit",
            "profile-2",
            "remove-application",
            "app-1",
        ],
    )?;

    assert_eq!((permit, last), (4_i32, 4_i32));
    assert_eq!(written(&lab.fake).len(), before, "nothing was sent");
    assert_eq!(lines(&lab.fake, "type "), ["type deny", "type permit"]);
    lab.shutdown().await?;
    Ok(())
}

/// What a profile assigned to the management segment does reaches every client behind it.
///
/// Its edit is refused without `--yes` (exit 10, nothing sent) and runs with it inside the
/// recovery timer; a profile of a client alone is an ordinary write.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_edit_of_a_profile_on_the_management_segment_needs_yes() -> Result<(), Box<dyn Error>> {
    let lab = assigned().await?;
    let before = written(&lab.fake).len();
    let segment = [
        "ntce",
        "profile",
        "edit",
        "profile-2",
        "description",
        "text-2",
    ];

    let refused = run(&lab, &segment)?;
    let sent = written(&lab.fake).len();
    let plain = run(
        &lab,
        &[
            "ntce",
            "profile",
            "edit",
            "profile-1",
            "description",
            "text-1",
        ],
    )?;
    let plain_sent = written(&lab.fake);
    let mut confirmed = vec!["--yes"];
    confirmed.extend(segment);
    let applied = run(&lab, &confirmed)?;

    assert_eq!((refused, sent), (10_i32, before));
    assert_eq!(plain, 0_i32);
    assert!(
        plain_sent.iter().all(|line| !line.contains("fail-safe")),
        "{plain_sent:?}"
    );
    assert_eq!(applied, 0_i32);
    assert!(
        written(&lab.fake)
            .iter()
            .any(|line| line.contains("fail-safe")),
        "the confirmed edit ran inside the recovery timer"
    );
    assert_eq!(
        lines(&lab.fake, "description text"),
        ["description text-1", "description text-2"]
    );
    lab.shutdown().await?;
    Ok(())
}

/// Assigning a profile to a segment, and taking the assignment away, are refused without
/// `--yes` (exit 10, nothing sent) and run inside the recovery timer with it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_segment_assignment_and_its_removal_need_yes() -> Result<(), Box<dyn Error>> {
    let lab = assigned().await?;
    let assign = [
        "ntce",
        "assign",
        "interface",
        "--interface",
        "Bridge0",
        "--profile",
        "profile-1",
    ];
    let remove = [
        "ntce",
        "assign",
        "remove-interface",
        "--interface",
        "Bridge0",
    ];
    let before = written(&lab.fake).len();

    let assign_refused = run(&lab, &assign)?;
    let remove_refused = run(&lab, &remove)?;
    let sent = written(&lab.fake).len();
    let mut confirmed = vec!["--yes"];
    confirmed.extend(assign);
    let assigned_now = run(&lab, &confirmed)?;
    let mut removing = vec!["--yes"];
    removing.extend(remove);
    let removed = run(&lab, &removing)?;

    assert_eq!((assign_refused, remove_refused), (10_i32, 10_i32));
    assert_eq!(sent, before, "nothing was sent before --yes");
    assert_eq!((assigned_now, removed), (0_i32, 0_i32));
    assert_eq!(
        written(&lab.fake)
            .iter()
            .filter(|line| line.contains("fail-safe"))
            .count(),
        4,
        "each confirmed change ran inside the recovery timer"
    );
    lab.shutdown().await?;
    Ok(())
}
