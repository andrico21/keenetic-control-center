//! The writes of `kcc_ntce_write` that change items: a profile added, changed and removed, a
//! client's assignment set and taken away, and the confirmation an upstream limit needs.

use kcc_i18n::{bundle::tr_named, keys, locale::Locale};
use kcc_testkit::{FaultInjection, bracket::Recovery};
use serde_json::{Value, json};

use crate::{
    lab::{TestResult, admin},
    tests::{faulted, lab, running, write, written},
};

/// A profile is added (built, then read back), changed rule by rule and removed; each
/// write reads back as the line it sent and a hostile word is `validation_failed` unsent.
#[tokio::test]
async fn a_profile_is_added_changed_and_removed() -> TestResult {
    let lab = lab(admin(), &[]).await?;

    let added = write(
        &lab,
        "profile_add",
        json!({"name": "profile-1", "kind": "DENY", "applications": ["app-1"], "groups": ["group-1"]}),
        false,
    )
    .await?;
    let edited = write(
        &lab,
        "profile_edit",
        json!({"name": "profile-1", "change": "add_application", "value": "app-2"}),
        false,
    )
    .await?;
    let before = written(&lab)?.len();
    let hostile = write(
        &lab,
        "profile_add",
        json!({"name": "x; reboot", "kind": "deny"}),
        false,
    )
    .await?;
    let unlisted = write(
        &lab,
        "profile_edit",
        json!({"name": "profile-1", "change": "add_application", "value": "planned-9"}),
        false,
    )
    .await?;
    let removed = write(&lab, "profile_remove", json!({"name": "profile-1"}), false).await?;

    assert_eq!(
        added.value()?.get("applied"),
        Some(&json!(true)),
        "{added:?}"
    );
    assert_eq!(
        edited.value()?.get("applied"),
        Some(&json!(true)),
        "{edited:?}"
    );
    assert_eq!(hostile.error(), Some("validation_failed"), "{hostile:?}");
    assert_eq!(unlisted.error(), Some("validation_failed"), "{unlisted:?}");
    assert_eq!(
        written(&lab)?.len(),
        before + 1,
        "only the removal reached the router"
    );
    assert_eq!(
        removed.value()?.get("applied"),
        Some(&json!(true)),
        "{removed:?}"
    );
    assert_eq!(running(&lab, "ntce")?, Vec::<String>::new());
    lab.stop().await
}

/// Assigning a profile to a client and taking it away.
///
/// The row is named by its MAC address, an assignment the router does not list is
/// `validation_failed` and `remove` is refused for an operation that has no removal.
#[tokio::test]
async fn a_client_assignment_is_set_and_taken_away_by_its_row() -> TestResult {
    let lab = lab(admin(), &["ntce filter profile profile-1 type deny"]).await?;

    let set = write(
        &lab,
        "assign_host",
        json!({"mac": "02:00:00:00:55:01", "profile": "profile-1"}),
        false,
    )
    .await?;
    let unlisted = write(
        &lab,
        "assign_host",
        json!({"mac": "02:00:00:00:55:09", "remove": true}),
        false,
    )
    .await?;
    let wrong = write(
        &lab,
        "assign_host",
        json!({"mac": "02:00:00:00:55:01", "profile": "profile-2", "remove": true}),
        false,
    )
    .await?;
    let refused = write(
        &lab,
        "profile_add",
        json!({"name": "profile-2", "kind": "deny", "remove": true}),
        false,
    )
    .await?;
    let in_use = write(&lab, "profile_remove", json!({"name": "profile-1"}), false).await?;
    let removed = write(
        &lab,
        "assign_host",
        json!({"mac": "02:00:00:00:55:01", "remove": true}),
        false,
    )
    .await?;

    assert_eq!(set.value()?.get("applied"), Some(&json!(true)), "{set:?}");
    assert_eq!(unlisted.error(), Some("validation_failed"));
    assert_eq!(wrong.error(), Some("validation_failed"));
    assert_eq!(refused.error(), Some("invalid_arguments"));
    assert_eq!(in_use.error(), Some("validation_failed"), "{in_use:?}");
    assert_eq!(removed.value()?.get("applied"), Some(&json!(true)));
    assert_eq!(
        written(&lab)?,
        [
            "ntce filter assign host 02:00:00:00:55:01 profile-1",
            "no ntce filter assign host 02:00:00:00:55:01"
        ]
    );
    lab.stop().await
}

/// An upstream limit and a segment assignment are management changes.
///
/// Without `confirm` they are `confirm_required` and nothing is sent; confirmed, the limit is
/// set and read back, and its removal is a plain write.
#[tokio::test]
async fn an_upstream_limit_and_a_segment_assignment_need_confirm() -> TestResult {
    let lab = lab(admin(), &["ntce filter profile profile-1 type deny"]).await?;
    let limit = json!({"interface": "ISP", "direction": "Input", "rate": 100_u32});
    let segment = json!({"interface": "Bridge0", "profile": "profile-1"});
    let before = written(&lab)?.len();

    let unconfirmed = write(&lab, "upstream_limit", limit.clone(), false).await?;
    let assigned = write(&lab, "assign_interface", segment, false).await?;
    let zero = write(
        &lab,
        "upstream_limit",
        json!({"interface": "ISP", "direction": "input", "rate": 0_u32}),
        true,
    )
    .await?;
    assert_eq!(
        unconfirmed.error(),
        Some("confirm_required"),
        "{unconfirmed:?}"
    );
    assert_eq!(assigned.error(), Some("confirm_required"), "{assigned:?}");
    assert_eq!(zero.error(), Some("validation_failed"), "{zero:?}");
    assert_eq!(written(&lab)?.len(), before);

    let set = write(&lab, "upstream_limit", limit, true).await?;
    let [arm, disarm] = Recovery::FailSafeTimer.lines();
    let bracketed: Vec<String> = lab
        .router("lab-1")?
        .request_log()
        .iter()
        .filter_map(|record| record.command().map(str::to_owned))
        .filter(|line| line.contains("fail-safe") || line.starts_with("ntce upstream"))
        .collect();
    assert_eq!(
        bracketed,
        [arm, "ntce upstream rate-limit ISP input 100", disarm],
        "a management change runs inside the recovery timer"
    );
    let removed = write(
        &lab,
        "upstream_limit",
        json!({"interface": "ISP", "direction": "input", "remove": true}),
        false,
    )
    .await?;

    assert_eq!(set.value()?.get("applied"), Some(&json!(true)), "{set:?}");
    assert_eq!(
        removed.value()?.get("applied"),
        Some(&json!(true)),
        "{removed:?}"
    );
    assert_eq!(
        written(&lab)?,
        [
            "ntce upstream rate-limit ISP input 100",
            "no ntce upstream rate-limit ISP input"
        ]
    );
    lab.stop().await
}

/// A refused line of an added profile leaves none: the reply keeps the code of the refusal,
/// says the profile was created and removed again, and the router lists no line of it.
#[tokio::test]
async fn a_refused_line_of_an_added_profile_leaves_none_and_the_reply_says_so() -> TestResult {
    let said = tr_named(Locale::En, keys::DOMAINS_NTCE_PROFILE_REMOVED, "profile-1");
    let faults = FaultInjection::default().fail_parse_matching("type deny", 1);
    let lab = faulted(admin(), &[], faults).await?;

    let reply = write(
        &lab,
        "profile_add",
        json!({"name": "profile-1", "kind": "deny"}),
        false,
    )
    .await?;

    assert_eq!(reply.error(), Some("router_rejected"), "{reply:?}");
    let failure = reply.failure().ok_or("a failure")?;
    assert_eq!(
        failure.get("message").and_then(Value::as_str),
        Some(said.as_str()),
        "{failure}"
    );
    assert_eq!(running(&lab, "ntce filter profile")?, Vec::<String>::new());
    lab.stop().await
}
