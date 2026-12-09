//! Adding an application filter profile: built and read back, switched on second, and removed
//! again when a change fails, only while the router lists it holding what the addition set.

#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    clippy::tests_outside_test_module,
    reason = "integration tests use assertions and a boxed error result"
)]

#[path = "ntce_add/guards.rs"]
mod guards;
#[path = "ntce_support/helpers.rs"]
mod ntce_support;
#[path = "ntce_add/reads.rs"]
mod reads;
mod support;

use kcc_domain::ntce::{
    self,
    profile::ProfileKind,
    profile_add::{ProfileAddError, ProfileSpec},
};
use kcc_i18n::keys;
use kcc_testkit::FaultInjection;

use crate::{
    ntce_support::{held, listing},
    support::{Fixture, PROFILES, TestResult},
};

/// The profile the tests add: a blacklist of an application and a group, switched on.
fn spec(enabled: bool) -> ProfileSpec {
    let mut spec = ProfileSpec::new("profile-1".to_owned(), ProfileKind::Deny);
    spec.description = Some("two words".to_owned());
    spec.applications = vec!["app-1".to_owned()];
    spec.groups = vec!["group-1".to_owned()];
    spec.enabled = enabled;
    spec
}

/// Adds `spec` on `fixture` with a fresh change set.
async fn add(fixture: &Fixture, spec: &ProfileSpec) -> TestResult<Result<(), ProfileAddError>> {
    let mut changes = fixture.changes().await?;
    let outcome = ntce::filter::apply_profile_add(&mut changes, fixture.context(), spec).await;
    drop(changes);
    Ok(outcome.map(drop))
}

/// The router's lines of the profile `profile-1`.
fn profile_lines(fixture: &Fixture) -> TestResult<Vec<String>> {
    held(fixture, "ntce filter profile profile-1")
}

/// A clean addition is the build as one change and, on a firmware that has the line, the
/// switching on as a second.
///
/// The lines of the build are sent in one request, the enabling only after the build was read
/// back.
#[tokio::test]
async fn a_profile_is_built_as_one_change_and_switched_on_as_a_second() -> TestResult {
    for firmware in PROFILES {
        let fixture = listing(firmware, FaultInjection::default()).await?;
        let router = fixture.context();
        let has_enable = router
            .catalog
            .lookup("ntce filter profile enable")
            .is_some();

        let outcome = add(&fixture, &spec(has_enable)).await?;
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

        assert!(outcome.is_ok(), "{firmware:?}: {outcome:?}");
        let build = requests.first().ok_or("a build request")?;
        assert_eq!(
            build.first().map(String::as_str),
            Some("ntce filter profile profile-1")
        );
        assert!(
            build.iter().any(|line| line.ends_with("type deny"))
                && build.iter().any(|line| line.contains("application app-1"))
                && build.iter().any(|line| line.contains("group group-1")),
            "{build:?}"
        );
        assert!(
            !build.iter().any(|line| line.ends_with(" enable")),
            "the build never enables"
        );
        if has_enable {
            assert_eq!(
                requests.get(1),
                Some(&vec!["ntce filter profile profile-1 enable".to_owned()])
            );
        } else {
            assert_eq!(requests.len(), 1);
        }
        fixture.shutdown().await?;
    }
    Ok(())
}

/// Every refused line of the build leaves nothing: the profile is removed again, the outcome
/// says so, and the router lists no line of it.
#[tokio::test]
async fn a_build_line_the_router_refuses_leaves_no_profile() -> TestResult {
    for firmware in PROFILES {
        for refused in [
            "type deny",
            "description",
            "application app-1",
            "group group-1",
        ] {
            let faults = FaultInjection::default().fail_parse_matching(refused, 1);
            let fixture = listing(firmware, faults).await?;

            let outcome = add(&fixture, &spec(false)).await?;
            let left = profile_lines(&fixture)?;
            fixture.shutdown().await?;

            assert!(
                matches!(&outcome, Err(ProfileAddError::Removed { source: _ })),
                "{firmware:?} {refused}: {outcome:?}"
            );
            assert_eq!(
                outcome.as_ref().err().and_then(ProfileAddError::left),
                Some(keys::DOMAINS_NTCE_PROFILE_REMOVED)
            );
            assert_eq!(left, Vec::<String>::new(), "{firmware:?} {refused}");
        }
    }
    Ok(())
}

/// A switching on that fails after the build leaves no half-created profile either.
///
/// The whole profile is removed again. When that removal is refused too, the outcome says the
/// profile stays and may be switched on.
#[tokio::test]
async fn a_failed_switching_on_removes_the_profile_or_says_it_may_be_on() -> TestResult {
    let firmware = PROFILES[1];
    let removed = listing(
        firmware,
        FaultInjection::default().fail_parse_matching(" enable", 1),
    )
    .await?;
    let stays = listing(
        firmware,
        FaultInjection::default()
            .fail_parse_matching(" enable", 1)
            .fail_parse_matching("no ntce filter profile", 1),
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
        Some(keys::DOMAINS_NTCE_PROFILE_NOT_REMOVED_ENABLED)
    );
    assert_ne!(kept, Vec::<String>::new());
    Ok(())
}
