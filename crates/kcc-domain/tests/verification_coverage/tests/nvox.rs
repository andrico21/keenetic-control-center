//! Registry coverage of the `nvox` writes: each is planned and applied through its real apply
//! path against a router that acknowledges every line and keeps nothing.

use std::process;

use kcc_app::workflow::{ChangeSet, WorkflowError};
use kcc_domain::{
    RouterCtx,
    nvox::{self, setting::Change, sip_add::LineSpec},
};
use secrecy::SecretString;

use crate::support::{Fixture, TestResult};

/// The lines the coverage router holds before the change: a SIP line with an account.
pub(super) fn seed(fixture: &Fixture) {
    for line in [
        "nvox sip line-1 login user-1",
        "nvox sip line-1 domain sip-1.example.invalid",
    ] {
        assert!(fixture.handle().configure(line), "{line}");
    }
}

/// Exercises `op` through its real apply path.
pub(super) async fn write(changes: &mut ChangeSet, router: &RouterCtx, op: &str) -> TestResult {
    if op == "line_add" {
        let spec = LineSpec::new(
            "line-67".to_owned(),
            "user-67".to_owned(),
            SecretString::from(format!("pw-{}", process::id())),
            "sip-67.example.invalid".to_owned(),
        );
        let outcome = nvox::apply_line_add(changes, router, &spec).await;
        assert!(
            outcome.is_err(),
            "line addition no-op escaped verification: {outcome:?}"
        );
        return Ok(());
    }
    let plan = match op {
        "option" => {
            nvox::plan_option(
                router,
                "sip.login",
                Some("line-1"),
                &Change::Set(vec!["user-67".to_owned()]),
            )
            .await?
        }
        "line_remove" => nvox::plan_line_remove(router, "line-1").await?,
        _ => return Err("uncovered nvox operation".into()),
    };
    let outcome = nvox::apply(changes, &plan).await;
    assert!(
        matches!(outcome, Err(WorkflowError::VerificationFailed { field: _ })),
        "nvox no-op escaped verification: {op}: {outcome:?}"
    );
    Ok(())
}
