//! The refusals of the keyword filter tools.
//!
//! A segment assignment needs `confirm`, a router without the component refuses every change
//! unsent, a failed addition says what it left, and a role without `Write` is `forbidden`.

use kcc_app::permissions::{Permission, Role};
use kcc_testkit::FaultInjection;
use serde_json::json;

use crate::{
    lab::{TestResult, admin},
    tests::{lab, lab_with, running, write, written},
};

/// A segment assignment is a management change: `confirm_required` and nothing sent without
/// `confirm`; a router without the component refuses every change unsent.
#[tokio::test]
#[expect(
    clippy::significant_drop_tightening,
    reason = "an rmcp session's message queue names a tokio permit in its type; no lock is held"
)]
async fn a_segment_assignment_needs_confirm_and_a_missing_component_refuses() -> TestResult {
    let segment = lab(admin(), "base,keyword-filter").await?;
    assert!(
        segment
            .router("lab-1")?
            .configure("ip hotspot filter profile profile-1 object-group words-1")
    );
    let before = written(&segment)?;
    let args = json!({"interface": "Bridge0", "profile": "profile-1"});
    let bare = write(&segment, "keyword_assign_interface", args.clone(), false).await?;
    let confirmed = write(&segment, "keyword_assign_interface", args, true).await?;
    assert_eq!(bare.error(), Some("confirm_required"), "{bare:?}");
    assert_eq!(
        confirmed.value()?.get("applied"),
        Some(&json!(true)),
        "{confirmed:?}"
    );
    assert!(written(&segment)?.len() > before.len());
    segment.stop().await?;

    let missing = lab(admin(), "base").await?;
    let refused = write(
        &missing,
        "keyword_profile_add",
        json!({"name": "profile-1"}),
        true,
    )
    .await?;
    assert!(refused.error().is_some(), "{refused:?}");
    assert_eq!(written(&missing)?, Vec::<String>::new());
    missing.stop().await
}

/// A refused line of an added profile leaves none and the failure says so, with the
/// profile's name.
#[tokio::test]
async fn a_refused_line_of_an_added_profile_leaves_none_and_the_reply_says_so() -> TestResult {
    use kcc_i18n::{bundle::tr_named, keys, locale::Locale};

    let lab = lab_with(
        admin(),
        "base,keyword-filter",
        FaultInjection::default().fail_parse_matching("object-group words-1", 1),
    )
    .await?;
    let reply = write(
        &lab,
        "keyword_profile_add",
        json!({"name": "profile-1", "object_group": "words-1"}),
        false,
    )
    .await?;
    let said = tr_named(
        Locale::En,
        keys::DOMAINS_KEYWORD_PROFILE_REMOVED,
        "profile-1",
    );
    assert!(
        reply.error().is_some_and(|code| !code.is_empty()),
        "{reply:?}"
    );
    assert!(format!("{reply:?}").contains(&said), "{reply:?}");
    assert_eq!(running(&lab)?, Vec::<String>::new());
    lab.stop().await
}

/// A role without `Write` is `forbidden` for every keyword filter write, and nothing reaches
/// the router.
#[tokio::test]
async fn a_reader_cannot_change_anything() -> TestResult {
    let reader = Role::new(
        "reader".to_owned(),
        [Permission::Read],
        vec!["*".to_owned()],
    );
    let lab = lab(reader, "base,keyword-filter").await?;
    let before = lab.requests("lab-1")?;
    for (op, arguments) in [
        ("keyword_profile_add", json!({"name": "profile-1"})),
        (
            "keyword_profile_edit",
            json!({"name": "profile-1", "change": "enable"}),
        ),
        ("keyword_profile_remove", json!({"name": "profile-1"})),
        (
            "keyword_assign_host",
            json!({"mac": "02:00:00:00:58:01", "profile": "profile-1"}),
        ),
        (
            "keyword_assign_interface",
            json!({"interface": "Bridge0", "profile": "profile-1"}),
        ),
    ] {
        let reply = write(&lab, op, arguments, true).await?;
        assert_eq!(reply.error(), Some("forbidden"), "{op}: {reply:?}");
    }
    assert_eq!(lab.requests("lab-1")?, before);
    lab.stop().await
}
