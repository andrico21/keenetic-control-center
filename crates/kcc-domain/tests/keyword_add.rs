//! Adding a keyword filter profile: built and read back, switched on second, and removed again
//! when a change fails, only while the router lists it holding what the addition set.

#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    clippy::tests_outside_test_module,
    reason = "integration tests use assertions and a boxed error result"
)]

#[path = "keyword_add/guards.rs"]
mod guards;
#[path = "ntce_support/helpers.rs"]
mod ntce_support;
#[expect(
    dead_code,
    reason = "this suite uses only the routers with the component and its helpers"
)]
#[path = "keyword_support/router.rs"]
mod router;
mod support;

use kcc_domain::ntce::keyword::{
    self,
    add::{ProfileAddError, ProfileSpec},
};
use kcc_i18n::keys;
use kcc_testkit::FaultInjection;

use crate::{
    ntce_support::held,
    router::{seed_references, with_filter},
    support::{Fixture, TestResult},
};

/// The profile the tests add: a group, a description and a schedule, optionally switched on.
fn spec(enabled: bool) -> ProfileSpec {
    let mut spec = ProfileSpec::new("profile-1".to_owned());
    spec.description = Some("two words".to_owned());
    spec.object_group = Some("words-1".to_owned());
    spec.schedule = "night".parse().ok();
    spec.enabled = enabled;
    spec
}

/// A router that lists the group and the schedule the tests name.
async fn router(faults: FaultInjection) -> TestResult<Fixture> {
    let fixture = with_filter(faults).await?;
    seed_references(&fixture);
    Ok(fixture)
}

/// Adds `spec` on `fixture` with a fresh change set.
async fn add(fixture: &Fixture, spec: &ProfileSpec) -> TestResult<Result<(), ProfileAddError>> {
    let mut changes = fixture.changes().await?;
    let outcome = keyword::apply_add(&mut changes, fixture.context(), spec).await;
    drop(changes);
    Ok(outcome.map(drop))
}

/// The router's lines of the profile `profile-1`.
fn profile_lines(fixture: &Fixture) -> TestResult<Vec<String>> {
    held(fixture, "ip hotspot filter profile profile-1")
}

/// A clean addition is the build as one change and the switching on as a second, sent only
/// after the build was read back; the build never enables.
#[tokio::test]
async fn a_profile_is_built_as_one_change_and_switched_on_as_a_second() -> TestResult {
    let fixture = router(FaultInjection::default()).await?;
    let outcome = add(&fixture, &spec(true)).await?;
    let requests: Vec<Vec<String>> = fixture
        .handle()
        .request_log()
        .iter()
        .map(|record| {
            record
                .commands()
                .flatten()
                .map(str::to_owned)
                .collect::<Vec<_>>()
        })
        .filter(|lines| !lines.is_empty())
        .collect();
    let lines = profile_lines(&fixture)?;
    fixture.shutdown().await?;

    assert!(outcome.is_ok(), "{outcome:?}");
    let build = requests.first().ok_or("a build request")?;
    assert_eq!(
        build.first().map(String::as_str),
        Some("ip hotspot filter profile profile-1")
    );
    assert!(
        build
            .iter()
            .any(|line| line.contains("object-group words-1"))
    );
    assert!(build.iter().any(|line| line.contains("schedule night")));
    assert!(
        !build.iter().any(|line| line.ends_with(" enable")),
        "the build never enables"
    );
    assert_eq!(
        requests.get(1),
        Some(&vec![
            "ip hotspot filter profile profile-1 enable".to_owned()
        ])
    );
    assert!(
        lines.iter().any(|line| line.ends_with(" enable")),
        "{lines:?}"
    );
    Ok(())
}

/// Every refused line of the build leaves nothing: the profile is removed again and the
/// outcome says so.
#[tokio::test]
async fn a_build_line_the_router_refuses_leaves_no_profile() -> TestResult {
    for refused in ["description", "object-group words-1", "schedule night"] {
        let fixture = router(FaultInjection::default().fail_parse_matching(refused, 1)).await?;
        let outcome = add(&fixture, &spec(false)).await?;
        let left = profile_lines(&fixture)?;
        fixture.shutdown().await?;
        assert!(
            matches!(&outcome, Err(ProfileAddError::Removed { source: _ })),
            "{refused}: {outcome:?}"
        );
        assert_eq!(
            outcome.as_ref().err().and_then(ProfileAddError::left),
            Some(keys::DOMAINS_KEYWORD_PROFILE_REMOVED)
        );
        assert_eq!(left, Vec::<String>::new(), "{refused}");
    }
    Ok(())
}

/// A switching on that fails after the build leaves no half-created profile either; when the
/// removal is refused too, the outcome says the profile stays and may be switched on.
#[tokio::test]
async fn a_failed_switching_on_removes_the_profile_or_says_it_may_be_on() -> TestResult {
    let removed = router(FaultInjection::default().fail_parse_matching(" enable", 1)).await?;
    let stays = router(
        FaultInjection::default()
            .fail_parse_matching(" enable", 1)
            .fail_parse_matching("no ip hotspot filter profile", 1),
    )
    .await?;
    let first = add(&removed, &spec(true)).await?;
    let second = add(&stays, &spec(true)).await?;
    let (gone, kept) = (profile_lines(&removed)?, profile_lines(&stays)?);
    removed.shutdown().await?;
    stays.shutdown().await?;

    assert!(
        matches!(&first, Err(ProfileAddError::Removed { source: _ })),
        "{first:?}"
    );
    assert_eq!(gone, Vec::<String>::new());
    assert!(
        matches!(
            &second,
            Err(ProfileAddError::NotRemoved {
                source: _,
                removal: _,
                may_be_enabled: true
            })
        ),
        "{second:?}"
    );
    assert_eq!(
        second.as_ref().err().and_then(ProfileAddError::left),
        Some(keys::DOMAINS_KEYWORD_PROFILE_NOT_REMOVED_ENABLED)
    );
    assert_ne!(kept, Vec::<String>::new());
    Ok(())
}

/// A router that acknowledges the build and keeps nothing fails the read-back: the addition
/// does not report success for a profile that is not there.
#[tokio::test]
async fn a_build_the_router_does_not_keep_is_not_a_success() -> TestResult {
    let fixture = router(FaultInjection::default().silent_noop_path("parse")).await?;
    let outcome = add(&fixture, &spec(false)).await?;
    fixture.shutdown().await?;
    assert!(outcome.is_err(), "{outcome:?}");
    Ok(())
}
