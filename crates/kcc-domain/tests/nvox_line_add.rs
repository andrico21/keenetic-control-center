//! Adding a SIP line: built disabled and read back, enabled as a second change, removed again
//! when a change fails and the line still holds what the addition set, and removed on request.

#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    clippy::tests_outside_test_module,
    reason = "integration tests use assertions and a boxed error result"
)]

#[path = "nvox_line_add/enabling.rs"]
mod enabling;
#[path = "nvox_line_add/guards.rs"]
mod guards;
#[path = "nvox_support/helpers.rs"]
mod nvox_support;
#[path = "nvox_line_add/removal.rs"]
mod removal;
mod support;

use kcc_domain::nvox::{
    self,
    sip_add::{LineAddError, LineSpec},
};
use kcc_testkit::FaultInjection;
use secrecy::SecretString;

use crate::{
    nvox_support::{held, password, seeded, sent},
    support::{PROFILES, TestResult},
};

/// The line the tests add: an account at a provider with a name, proxy and transport.
fn spec(enabled: bool) -> LineSpec {
    let mut spec = LineSpec::new(
        "line-9".to_owned(),
        "user-9".to_owned(),
        SecretString::from(password(9)),
        "sip-9.example.invalid".to_owned(),
    );
    spec.name = Some("two words".to_owned());
    spec.proxy = Some("proxy-9.example.invalid".to_owned());
    spec.transport = Some("TLS".to_owned());
    spec.enabled = enabled;
    spec
}

/// Adds `spec` on `fixture` with a fresh change set.
async fn add(fixture: &support::Fixture, spec: &LineSpec) -> TestResult<Result<(), LineAddError>> {
    let mut changes = fixture.changes().await?;
    let outcome = nvox::apply_line_add(&mut changes, fixture.context(), spec).await;
    drop(changes);
    Ok(outcome.map(drop))
}

/// The router's lines of the line `line-9`.
fn lines_of(fixture: &support::Fixture) -> TestResult<Vec<String>> {
    held(fixture, "nvox sip line-9")
}

/// A clean addition is the build as one change, disabled, and the enabling as a second change
/// sent only after the build was read back; a line that is not enabled stays disabled.
#[tokio::test]
async fn a_line_is_built_disabled_and_enabled_as_a_second_change() -> TestResult {
    for firmware in PROFILES {
        for enabled in [true, false] {
            let fixture = seeded(firmware, FaultInjection::default()).await?;
            let outcome = add(&fixture, &spec(enabled)).await?;
            let requests: Vec<Vec<String>> = fixture
                .handle()
                .request_log()
                .iter()
                .map(|record| {
                    record
                        .commands()
                        .map(|line| line.unwrap_or("<secret>").to_owned())
                        .collect::<Vec<_>>()
                })
                .filter(|lines| !lines.is_empty())
                .collect();
            let kept = lines_of(&fixture)?;

            assert!(outcome.is_ok(), "{firmware:?}: {outcome:?}");
            let build = requests.first().ok_or("a build request")?;
            assert_eq!(
                build.iter().map(String::as_str).take(2).collect::<Vec<_>>(),
                ["nvox sip line-9", "nvox sip line-9 disable"],
                "{firmware:?}"
            );
            assert!(
                build
                    .iter()
                    .any(|line| line == "nvox sip line-9 transport tls")
                    && build
                        .iter()
                        .any(|line| line == "nvox sip line-9 login user-9")
                    && build.iter().any(|line| line == "<secret>"),
                "{build:?}"
            );
            if enabled {
                assert_eq!(
                    requests.get(1),
                    Some(&vec!["no nvox sip line-9 disable".to_owned()]),
                    "{firmware:?}"
                );
                assert!(
                    !kept.iter().any(|line| line.ends_with(" disable")),
                    "{kept:?}"
                );
            } else {
                assert_eq!(requests.len(), 1, "{firmware:?}");
                assert!(
                    kept.iter().any(|line| line.ends_with(" disable")),
                    "{kept:?}"
                );
            }
            assert!(
                kept.iter()
                    .any(|line| line.starts_with("nvox sip line-9 password ns3")),
                "{kept:?}"
            );
            assert!(
                held(&fixture, "nvox sip line-1")?.len() == 3,
                "the other line is as it was"
            );
            fixture.shutdown().await?;
        }
    }
    Ok(())
}

/// Every refused line of the build leaves nothing: the line is removed again, the outcome says
/// so, the router lists no line of it, and the other lines are as they were.
#[tokio::test]
async fn a_build_line_the_router_refuses_leaves_no_line() -> TestResult {
    for firmware in PROFILES {
        for refused in [
            "nvox sip line-9 disable",
            " name ",
            " login ",
            " password ",
            " domain ",
            " proxy ",
            " transport ",
        ] {
            let faults = FaultInjection::default().fail_parse_matching(refused, 1);
            let fixture = seeded(firmware, faults).await?;

            let outcome = add(&fixture, &spec(true)).await?;
            let kept = lines_of(&fixture)?;
            let others = held(&fixture, "nvox sip line-1")?;

            assert!(
                matches!(&outcome, Err(LineAddError::Removed { source: _ })),
                "{firmware:?} {refused}: {outcome:?}"
            );
            assert_eq!(kept, Vec::<String>::new(), "{firmware:?} {refused}");
            assert_eq!(others.len(), 3, "{firmware:?} {refused}");
            assert!(
                !sent(&fixture)
                    .iter()
                    .any(|line| line.ends_with("line-9 disable") && line.starts_with("no "))
            );
            fixture.shutdown().await?;
        }
    }
    Ok(())
}

/// A refused enabling leaves no enabled line: the build was read back, the enabling failed, and
/// the line is removed again.
#[tokio::test]
async fn a_refused_enabling_removes_the_line() -> TestResult {
    for firmware in PROFILES {
        let faults = FaultInjection::default().fail_parse_matching("no nvox sip line-9 disable", 1);
        let fixture = seeded(firmware, faults).await?;

        let outcome = add(&fixture, &spec(true)).await?;

        assert!(
            matches!(&outcome, Err(LineAddError::Removed { source: _ })),
            "{firmware:?}: {outcome:?}"
        );
        assert_eq!(lines_of(&fixture)?, Vec::<String>::new(), "{firmware:?}");
        fixture.shutdown().await?;
    }
    Ok(())
}

/// A line the router will not remove is reported as left behind, and says it may be enabled only
/// when the enabling was sent.
#[tokio::test]
async fn a_line_that_cannot_be_removed_is_reported_as_left_behind() -> TestResult {
    let built = FaultInjection::default()
        .fail_parse_matching(" login ", 1)
        .fail_parse_matching("no nvox sip line-9", 1);
    let enabling = FaultInjection::default()
        .fail_parse_matching("no nvox sip line-9 disable", 1)
        .fail_parse_matching("no nvox sip line-9", 2);
    for (faults, expected_enabled) in [(built, false), (enabling, true)] {
        let fixture = seeded(PROFILES[1], faults).await?;

        let outcome = add(&fixture, &spec(true)).await?;

        let flag = match &outcome {
            Err(LineAddError::NotRemoved {
                source: _,
                removal: _,
                may_be_enabled,
            }) => *may_be_enabled,
            other => return Err(format!("not left behind: {other:?}").into()),
        };
        assert_eq!(flag, expected_enabled);
        fixture.shutdown().await?;
    }
    Ok(())
}
