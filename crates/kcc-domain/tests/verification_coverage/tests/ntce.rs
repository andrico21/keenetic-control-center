//! Registry coverage of the `ntce` writes: each is planned and applied through its real apply
//! path against a router that acknowledges every line and keeps nothing.

use kcc_app::workflow::{ChangeSet, WorkflowError};
use kcc_domain::{
    RouterCtx,
    ntce::{
        self,
        profile::{ProfileEdit, ProfileKind},
        profile_add::ProfileSpec,
        qos::Flag,
        upstream::{Direction, Rate},
    },
};

use crate::support::{Fixture, TestResult};

/// The lines the coverage router holds before the change: a category, a profile with a kind.
pub(super) fn seed(fixture: &Fixture) {
    for line in [
        "ntce qos category surfing priority 1",
        "ntce filter profile profile-1 type deny",
    ] {
        assert!(fixture.handle().configure(line), "{line}");
    }
}

/// Exercises `op` through its real apply path.
pub(super) async fn write(changes: &mut ChangeSet, router: &RouterCtx, op: &str) -> TestResult {
    if op == "profile_add" {
        let spec = ProfileSpec::new("profile-67".to_owned(), ProfileKind::Deny);
        let outcome = ntce::filter::apply_profile_add(changes, router, &spec).await;
        assert!(
            outcome.is_err(),
            "profile addition no-op escaped verification: {outcome:?}"
        );
        return Ok(());
    }
    let plan = match op {
        "qos" => ntce::plan_qos(router, true).await?,
        "qos_priority" => ntce::plan_qos_priority(router, "surfing", 5).await?,
        "analyser_flag" => ntce::plan_flag(router, Flag::Debug, true)?,
        "upstream_limit" => {
            ntce::plan_upstream_limit(router, &"ISP".parse()?, Direction::Input, Rate::Limit(5))
                .await?
        }
        "profile_edit" => {
            ntce::filter::plan_profile_edit(
                router,
                "profile-1",
                &ProfileEdit::Kind(ProfileKind::Permit),
            )
            .await?
        }
        "profile_remove" => ntce::filter::plan_profile_remove(router, "profile-1").await?,
        "assign_host" => {
            ntce::filter::plan_assign_host(router, "02:00:00:00:67:01".parse()?, "profile-1")
                .await?
        }
        "assign_interface" => {
            ntce::filter::plan_assign_interface(router, &"Bridge0".parse()?, "profile-1").await?
        }
        _ => return Err("uncovered ntce operation".into()),
    };
    let outcome = ntce::apply(changes, &plan).await;
    assert!(
        matches!(outcome, Err(WorkflowError::VerificationFailed { field: _ })),
        "ntce no-op escaped verification: {op}: {outcome:?}"
    );
    Ok(())
}
