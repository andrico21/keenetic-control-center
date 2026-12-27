//! Router-user changes inside the recovery bracket on a router whose `show last-change`
//! reports the fail-safe timer in a 5.1.10 router's shape, the one warning each failed write
//! leaves, and what that warning and the timer's read-backs never trust.
#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    clippy::tests_outside_test_module,
    reason = "integration tests use assertions and a boxed error result"
)]

#[path = "users_bracket/harness.rs"]
mod harness;
#[path = "users_bracket/privacy.rs"]
mod privacy;
mod support;
#[path = "users_bracket/timer.rs"]
mod timer;
#[path = "users_bracket/unreported.rs"]
mod unreported;

use kcc_app::workflow::WorkflowError;
use kcc_catalog::Risk;
use kcc_domain::{
    ChangeOp,
    configuration::{bracket::ArmedFate, recovery::Fate},
    router_users::{self, protection::OwnLogins},
};
use kcc_testkit::{DEFAULT_LOGIN, FaultInjection};
use secrecy::SecretString;

use crate::{
    harness::{NEW, TAGS, add, applied, failed_add, run, seeded, warnings},
    support::{PROFILES, TestResult, TraceCapture},
};

/// Todo 32: every router-user operation succeeds inside the bracket on the real timer shape.
///
/// On a router whose `show last-change` reports the timer as a 5.1.10 router does
/// (`fail-safe.action`, no `active`), an add, an add with a password, a tag added and
/// removed, a password set and an account deleted each arm the timer, send their lines,
/// read them back, disarm and leave no warning. Before, both timer read-backs looked for
/// `active`, so the arm and its disarm both read as failed and nothing was ever sent.
#[tokio::test]
async fn every_user_operation_succeeds_inside_the_bracket_on_the_real_timer_shape() -> TestResult {
    for firmware in PROFILES {
        let capture = TraceCapture::install();
        let fixture = seeded(firmware, FaultInjection::default()).await?;
        let context = fixture.context();
        let own = OwnLogins::new(DEFAULT_LOGIN, None)?;
        let password = format!("{}-{}", "dummy", 1_u8);
        let created = router_users::plan_create(context, "user-4", &TAGS)?;
        let protected = router_users::plan_password(
            context,
            "user-4",
            &own,
            SecretString::from(password.clone()),
        )?;
        let mut requests = created.requests;
        requests.extend(protected.requests.into_iter().skip(1));
        let with_password = ChangeOp::new(
            requests,
            protected.verify,
            Risk::Management,
            protected.permission,
            false,
        );
        let operations = [
            router_users::plan_create(context, NEW, &TAGS)?,
            with_password,
            router_users::plan_tag(context, "user-2", &own, ("http", true))?,
            router_users::plan_tag(context, "user-2", &own, ("sstp", false))?,
            router_users::plan_password(
                context,
                "user-1",
                &own,
                SecretString::from(format!("{}-{}", "dummy", 2_u8)),
            )?,
            router_users::plan_delete(context, "user-1", &own)?,
        ];

        for operation in &operations {
            applied(run(&fixture, operation).await?);
            assert!(!fixture.handle().recovery_armed(), "{firmware}: timer off");
        }

        let users = router_users::read_users(context).await?;
        let tags = |name: &str| {
            users
                .iter()
                .find(|user| user.name.as_deref() == Some(name))
                .map(|user| user.tags.clone())
        };
        assert_eq!(
            tags(NEW),
            Some(TAGS.map(str::to_owned).to_vec()),
            "{firmware}"
        );
        assert_eq!(tags("user-2"), Some(vec!["http".to_owned()]), "{firmware}");
        assert!(
            tags("user-4").is_some(),
            "{firmware}: added with a password"
        );
        assert!(tags("user-1").is_none(), "{firmware}: deleted");
        assert!(
            !capture.text()?.contains(&password),
            "the password is never logged"
        );
        assert_eq!(warnings(&capture)?, Vec::<String>::new(), "{firmware}");
        fixture.shutdown().await?;
    }
    Ok(())
}

/// Todo 32: a refused write leaves one warning with the router's ident and code.
///
/// A tag line the router refuses leaves one warning with the router's ident and code and
/// the catalog family of the line, and none of the router's words.
#[tokio::test]
async fn a_refused_write_warns_once_with_the_routers_cause() -> TestResult {
    for firmware in PROFILES {
        let faults = FaultInjection::default()
            .fail_parse_matching(format!("user {NEW} tag http"), 1)
            .parse_failure_message("tag refused");

        let (failure, warning, log) = failed_add(firmware, faults).await?;

        assert!(
            matches!(failure.into_source(), WorkflowError::Rci(_)),
            "{firmware}: the router's refusal"
        );
        for part in [
            "cause=\"refused\"",
            "family=\"user tag\"",
            "ident=\"FakeRouter\"",
            "code=\"0\"",
        ] {
            assert!(warning.contains(part), "{part} in {warning}");
        }
        assert!(!log.contains("tag refused"), "{firmware}: no message");
    }
    Ok(())
}

/// Todo 32: an unapplied write leaves one warning that it did not apply.
///
/// A tag line the router acknowledges without applying leaves one warning that names the
/// read-back.
#[tokio::test]
async fn an_unapplied_write_warns_once_that_it_did_not_apply() -> TestResult {
    for firmware in PROFILES {
        let faults = FaultInjection::default().silent_noop_path(format!("user {NEW} tag http"));

        let (failure, warning, _log) = failed_add(firmware, faults).await?;

        assert!(
            matches!(
                failure.into_source(),
                WorkflowError::VerificationFailed { field: _ }
            ),
            "{firmware}: the read-back failed"
        );
        for part in ["cause=\"not_applied\"", "read_back=\"show rc\""] {
            assert!(warning.contains(part), "{part} in {warning}");
        }
    }
    Ok(())
}

/// Todo 32: a failed read-back leaves one warning that it could not be read.
#[tokio::test]
async fn a_failed_read_back_warns_once_that_it_could_not_be_read() -> TestResult {
    for firmware in PROFILES {
        let faults = FaultInjection::default().fail_read_matching("\"rc\":{\"user\"", 1);

        let (_failure, warning, _log) = failed_add(firmware, faults).await?;

        for part in ["cause=\"unreadable\"", "read_back=\"show rc\""] {
            assert!(warning.contains(part), "{part} in {warning}");
        }
    }
    Ok(())
}

/// Todo 32: a refused disarm leaves its own warning.
///
/// The add is applied and the router refuses the disarm that follows; the bracket reports
/// the armed timer and keeps the add's result, and the refusal of the disarm is still
/// logged once with the timer's family.
#[tokio::test]
async fn a_refused_disarm_warns_once_although_the_bracket_keeps_its_work() -> TestResult {
    for firmware in PROFILES {
        let capture = TraceCapture::install();
        let faults = FaultInjection::default()
            .fail_parse_matching("no system configuration fail-safe timer", 1);
        let fixture = seeded(firmware, faults).await?;

        let failure = add(&fixture)
            .await?
            .err()
            .ok_or("the add succeeded under the fault")?;

        assert_eq!(failure.outcome(), Fate::Armed(ArmedFate::Applied));
        assert!(fixture.handle().recovery_armed(), "the timer is armed");
        let warned = warnings(&capture)?;
        assert_eq!(warned.len(), 1, "exactly one warning: {warned:?}");
        for part in [
            "cause=\"refused\"",
            "family=\"system configuration fail-safe timer\"",
        ] {
            assert!(warned.iter().all(|line| line.contains(part)), "{part}");
        }
        fixture.shutdown().await?;
    }
    Ok(())
}

/// Only an account this change created is removed when its password fails: one that was
/// on the router before the request, however it got there, stays.
#[tokio::test]
async fn an_account_that_existed_before_is_never_removed() -> TestResult {
    let faults = FaultInjection::default().fail_parse_matching("user user-1 password", 1);
    let fixture = seeded(PROFILES[0], faults).await?;
    let context = fixture.context();
    let own = OwnLogins::new(DEFAULT_LOGIN, None)?;
    let secret = SecretString::from(format!("{}-{}", "dummy", 3_u8));
    let request = router_users::change_request(&router_users::plan_password(
        context, "user-1", &own, secret,
    )?)?;
    let mut changes = fixture.changes().await?;

    let failure = router_users::create_account(&mut changes, context, "user-1", request)
        .await
        .err()
        .ok_or("the refused password was accepted")?;

    assert!(matches!(failure, WorkflowError::Rci(_)), "{failure:?}");
    let users = router_users::read_users(context).await?;
    assert!(
        users
            .iter()
            .any(|user| user.name.as_deref() == Some("user-1")),
        "still there"
    );
    drop(changes);
    fixture.shutdown().await?;
    Ok(())
}
