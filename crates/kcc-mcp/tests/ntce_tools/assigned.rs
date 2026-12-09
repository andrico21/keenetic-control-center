//! The edit of a profile that is assigned: never into a whitelist that names nothing, and the
//! profile of the management segment only with `confirm` and under the recovery timer.

use kcc_testkit::bracket::Recovery;
use serde_json::json;

use crate::{
    lab::{TestResult, admin},
    tests::{lab, running, write, written},
};

/// The profiles of the tests: a blacklist assigned to a client, a whitelist of one rule assigned
/// to the bridge kcc's connection runs through.
const LINES: [&str; 5] = [
    "ntce filter profile profile-1 type deny",
    "ntce filter profile profile-2 type permit",
    "ntce filter profile profile-2 application app-1",
    "ntce filter assign host 02:00:00:00:59:01 profile-1",
    "ntce filter assign interface Bridge0 profile-2",
];

/// An assigned blacklist is not made a whitelist and the last rule of an assigned whitelist is
/// not removed: `validation_failed`, nothing sent, with or without `confirm`.
#[tokio::test]
async fn an_assigned_profile_is_not_edited_into_a_whitelist_that_names_nothing() -> TestResult {
    let lab = lab(admin(), &LINES).await?;
    let before = written(&lab)?;

    let permit = write(
        &lab,
        "profile_edit",
        json!({"name": "profile-1", "change": "kind", "value": "permit"}),
        true,
    )
    .await?;
    let last = write(
        &lab,
        "profile_edit",
        json!({"name": "profile-2", "change": "remove_application", "value": "app-1"}),
        true,
    )
    .await?;

    assert_eq!(permit.error(), Some("validation_failed"), "{permit:?}");
    assert_eq!(last.error(), Some("validation_failed"), "{last:?}");
    assert_eq!(written(&lab)?, before);
    assert_eq!(running(&lab, "type ")?, ["type deny", "type permit"]);
    lab.stop().await
}

/// What a profile assigned to the management segment does reaches every client behind it.
///
/// Its edit is `confirm_required` and sends nothing without `confirm`, and runs inside the
/// recovery timer with it; a profile assigned to a client only is an ordinary write.
#[tokio::test]
async fn an_edit_of_a_profile_on_the_management_segment_needs_confirm_and_the_timer() -> TestResult
{
    let lab = lab(admin(), &LINES).await?;
    let before = written(&lab)?;
    let edit = json!({"name": "profile-2", "change": "description", "value": "two words"});

    let unconfirmed = write(&lab, "profile_edit", edit.clone(), false).await?;
    let plain = write(
        &lab,
        "profile_edit",
        json!({"name": "profile-1", "change": "description", "value": "text"}),
        false,
    )
    .await?;
    assert_eq!(
        unconfirmed.error(),
        Some("confirm_required"),
        "{unconfirmed:?}"
    );
    assert_eq!(
        plain.value()?.get("applied"),
        Some(&json!(true)),
        "{plain:?}"
    );
    assert_eq!(written(&lab)?.len(), before.len() + 1);

    let confirmed = write(&lab, "profile_edit", edit, true).await?;
    let [arm, disarm] = Recovery::FailSafeTimer.lines();
    let bracketed: Vec<String> = lab
        .router("lab-1")?
        .request_log()
        .iter()
        .filter_map(|record| record.command().map(str::to_owned))
        .filter(|line| line.contains("fail-safe") || line.contains("profile-2 description"))
        .collect();
    assert_eq!(
        confirmed.value()?.get("applied"),
        Some(&json!(true)),
        "{confirmed:?}"
    );
    assert_eq!(
        bracketed,
        [
            arm,
            "ntce filter profile profile-2 description \"two words\"",
            disarm
        ],
        "a management change runs inside the recovery timer"
    );
    lab.stop().await
}
