//! A change of one telephony option reads back that the other lines of its item stay as they were:
//! the neighbour is dropped by somebody else while the change waits for its read-back (the router is
//! slow and the fake logs a request before it sleeps), and the control run without that shows the
//! same change succeeds, so the failure is the neighbour's.

#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    clippy::tests_outside_test_module,
    reason = "integration tests use assertions and a boxed error result"
)]

#[path = "nvox_support/helpers.rs"]
#[expect(
    dead_code,
    reason = "each integration crate uses only the helpers it needs"
)]
mod nvox_support;
#[expect(
    dead_code,
    reason = "the shared race helpers; this suite needs part of them"
)]
#[path = "neighbour_race/race.rs"]
mod race;
mod support;

use std::process;

use kcc_app::workflow::WorkflowError;
use kcc_domain::nvox::{
    self,
    call_filter::{EntryChange, FilterList, Number},
    setting::Change,
    sip_add::{LineAddError, LineSpec},
};
use kcc_testkit::FaultInjection;
use secrecy::SecretString;

use crate::{
    nvox_support::{SEED, seed},
    race::{FIRST_READ_BACK, Moment, slow_router, while_meddling},
    support::{Fixture, TestResult},
};

/// The running configuration is downloaded twice while an addition is planned (the build's
/// neighbours, then the removal's): the third download is the first read-back of the build.
const BUILD_FIRST_READ_BACK: Moment = Moment::new("GET", "/ci/running-config.txt", 3);

/// A router that is slow to answer and holds the seed lines and a shared port setting.
async fn router() -> TestResult<Fixture> {
    let fixture = slow_router(FaultInjection::default()).await?;
    seed(&fixture, SEED);
    seed(&fixture, &["nvox sip-common tcp-port 5070"]);
    Ok(fixture)
}

/// The change of `key` of `line-1` to `change`, applied while `meddling` is made on the router.
async fn changed_while(
    fixture: &Fixture,
    meddling: &[&str],
    (key, change): (&str, Change),
) -> TestResult<Result<(), WorkflowError>> {
    let plan = nvox::plan_option(fixture.context(), key, Some("line-1"), &change).await?;
    let mut changes = fixture.changes().await?;
    let outcome = while_meddling(fixture, FIRST_READ_BACK, meddling, async {
        nvox::apply(&mut changes, &plan).await.map(drop)
    })
    .await?;
    drop(changes);
    Ok(outcome)
}

/// The change of the login of `line-1`.
fn login() -> (&'static str, Change) {
    ("sip.login", Change::Set(vec!["user-9".to_owned()]))
}

/// The control run succeeds, and a neighbour of the same line dropped, or changed, meanwhile fails
/// the read-back of the change.
#[tokio::test]
async fn a_neighbour_dropped_while_the_change_is_read_back_fails_it() -> TestResult {
    let control = router().await?;
    let quiet = changed_while(&control, &[], login()).await?;
    control.shutdown().await?;
    assert!(quiet.is_ok(), "{quiet:?}");

    for edit in [
        "no nvox sip line-1 domain",
        "nvox sip line-1 domain other.example.invalid",
        "no nvox sip line-1 name",
    ] {
        let fixture = router().await?;

        let outcome = changed_while(&fixture, &[edit], login()).await?;

        assert!(
            matches!(outcome, Err(WorkflowError::VerificationFailed { field: _ })),
            "{edit}: {outcome:?}"
        );
        fixture.shutdown().await?;
    }
    Ok(())
}

/// A change of a credential reads back the other lines of its item too: one dropped by somebody
/// else while the password is read back fails the change, and the control run succeeds.
#[tokio::test]
async fn a_neighbour_dropped_while_a_password_is_read_back_fails_it() -> TestResult {
    let first = format!("plain{}", process::id());
    let secret = || {
        (
            "sip.password",
            Change::SetSecret(SecretString::from(format!("{first}-again"))),
        )
    };
    let control = router().await?;
    assert!(
        control
            .handle()
            .configure(&format!("nvox sip line-1 password {first}")),
        "the first password is stored"
    );
    let quiet = changed_while(&control, &[], secret()).await?;
    control.shutdown().await?;
    assert!(quiet.is_ok(), "{quiet:?}");

    let fixture = router().await?;
    assert!(
        fixture
            .handle()
            .configure(&format!("nvox sip line-1 password {first}")),
        "the first password is stored"
    );
    let outcome = changed_while(&fixture, &["no nvox sip line-1 domain"], secret()).await?;
    fixture.shutdown().await?;

    assert!(
        matches!(outcome, Err(WorkflowError::VerificationFailed { field: _ })),
        "{outcome:?}"
    );
    Ok(())
}

/// The addition of a line reads back the other lines too: one dropped by somebody else while the
/// build is read back fails the build, and the addition is removed again; the control run succeeds.
#[tokio::test]
async fn a_neighbour_dropped_while_a_line_is_added_fails_the_addition() -> TestResult {
    let line = || {
        LineSpec::new(
            "line-9".to_owned(),
            "user-9".to_owned(),
            SecretString::from(format!("pw-{}", process::id())),
            "sip-9.example.invalid".to_owned(),
        )
    };
    let add = async |fixture: &Fixture, meddling: &[&str]| {
        let mut changes = fixture.changes().await?;
        let outcome = while_meddling(fixture, BUILD_FIRST_READ_BACK, meddling, async {
            nvox::apply_line_add(&mut changes, fixture.context(), &line())
                .await
                .map(drop)
        })
        .await?;
        drop(changes);
        TestResult::Ok(outcome)
    };
    let control = router().await?;
    let quiet = add(&control, &[]).await?;
    control.shutdown().await?;
    assert!(quiet.is_ok(), "{quiet:?}");

    let fixture = router().await?;
    let outcome = add(&fixture, &["no nvox sip line-2 login"]).await?;
    fixture.shutdown().await?;

    assert!(
        matches!(&outcome, Err(LineAddError::Removed { source: _ })),
        "{outcome:?}"
    );
    Ok(())
}

/// An entry added to a list reads back the other lines of the SIP line too: one dropped by
/// somebody else while the list is read back fails the change, and the control run succeeds.
#[tokio::test]
async fn a_neighbour_dropped_while_a_filter_entry_is_added_fails_it() -> TestResult {
    let number = |index: u32| format!("+{}", 440_000_000_u32.saturating_add(index));
    let add = async |meddling: &[&str]| {
        let fixture = router().await?;
        seed(
            &fixture,
            &[&format!("nvox sip line-1 blacklist {}", number(1))],
        );
        let entry = EntryChange::Add(Number::parse(&number(2))?);
        let plan =
            nvox::plan_filter_entry(fixture.context(), "line-1", FilterList::Blacklist, &entry)
                .await?;
        let mut changes = fixture.changes().await?;
        let outcome = while_meddling(&fixture, FIRST_READ_BACK, meddling, async {
            nvox::apply(&mut changes, &plan).await.map(drop)
        })
        .await?;
        drop(changes);
        fixture.shutdown().await?;
        TestResult::Ok(outcome)
    };

    let quiet = add(&[]).await?;
    let dropped = add(&["no nvox sip line-1 domain"]).await?;

    assert!(quiet.is_ok(), "{quiet:?}");
    assert!(
        matches!(dropped, Err(WorkflowError::VerificationFailed { field: _ })),
        "{dropped:?}"
    );
    Ok(())
}
