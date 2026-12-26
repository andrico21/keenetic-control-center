//! Account passwords on a router that reports none of them, as KeeneticOS 5.2.2.

use kcc_app::workflow::WorkflowError;
use kcc_catalog::Risk;
use kcc_domain::{
    ChangeOp,
    router_users::{self, protection::OwnLogins},
};
use kcc_testkit::{
    DEFAULT_LOGIN, FakeRouter, FaultInjection,
    model::{Firmware, Model, Profile},
};
use secrecy::SecretString;

use crate::{
    harness::NEW,
    support::{Fixture, TestResult},
};

/// A KN-1811 whose configuration and `show rc user` hold no account password.
async fn hiding(faults: FaultInjection) -> TestResult<Fixture> {
    let builder = FakeRouter::builder(Profile::new(Model::Kn1811, Firmware::V5_1)?)
        .hides_user_passwords()
        .faults(faults);
    Fixture::spawn_unreached_builder(builder).await
}

/// The new account [`NEW`] with a password, as one change.
fn account(fixture: &Fixture) -> TestResult<ChangeOp> {
    let context = fixture.context();
    let own = OwnLogins::new(DEFAULT_LOGIN, None)?;
    let secret = SecretString::from(format!("{}-{}", "dummy", 4_u8));
    let created = router_users::plan_create(context, NEW, &["cli"])?;
    let protected = router_users::plan_password(context, NEW, &own, secret)?;
    let mut requests = created.requests;
    requests.extend(protected.requests.into_iter().skip(1));
    Ok(ChangeOp::new(
        requests,
        protected.verify,
        Risk::Management,
        protected.permission,
        false,
    ))
}

#[tokio::test]
async fn an_accepted_password_nobody_reports_keeps_the_account() -> TestResult {
    let fixture = hiding(FaultInjection::default()).await?;
    let context = fixture.context();
    let request = router_users::change_request(&account(&fixture)?)?;
    let mut changes = fixture.changes().await?;

    drop(router_users::create_account(&mut changes, context, NEW, request).await?);

    assert!(changes.password_unverified(), "said to be unread");
    let users = router_users::read_users(context).await?;
    assert!(users.iter().any(|user| user.name.as_deref() == Some(NEW)));
    drop(changes);
    fixture.shutdown().await?;
    Ok(())
}

#[tokio::test]
async fn a_refused_password_nobody_reports_still_removes_the_new_account() -> TestResult {
    let faults = FaultInjection::default().fail_parse_matching(format!("user {NEW} password"), 1);
    let fixture = hiding(faults).await?;
    let context = fixture.context();
    let request = router_users::change_request(&account(&fixture)?)?;
    let mut changes = fixture.changes().await?;

    let failure = router_users::create_account(&mut changes, context, NEW, request)
        .await
        .err()
        .ok_or("the refused password was accepted")?;

    assert!(
        matches!(
            failure,
            WorkflowError::AccountIncomplete {
                removed: true,
                name: _,
                cause: _,
            }
        ),
        "{failure:?}"
    );
    assert!(!changes.password_unverified());
    let users = router_users::read_users(context).await?;
    assert!(users.iter().all(|user| user.name.as_deref() != Some(NEW)));
    drop(changes);
    fixture.shutdown().await?;
    Ok(())
}
