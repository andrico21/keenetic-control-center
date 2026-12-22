//! Registry coverage of the `ntce` writes: each is planned and applied through its real apply
//! path against a router that acknowledges every line and keeps nothing.

use kcc_app::workflow::{ChangeSet, WorkflowError};
use kcc_domain::{
    RouterCtx,
    ntce::{
        self, keyword,
        profile::{ProfileEdit, ProfileKind},
        profile_add::ProfileSpec,
        qos::Flag,
        upstream::{Direction, Rate},
    },
};

use crate::{
    router::with_filter,
    support::{Fixture, TestResult},
};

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

/// The keyword filter operations, which only a 5.2 catalog has.
const KEYWORD_OPS: [&str; 5] = [
    "keyword_profile_add",
    "keyword_profile_edit",
    "keyword_profile_remove",
    "keyword_assign_host",
    "keyword_assign_interface",
];

/// Whether `keyword_checks` exercises the `Ntce` write `op`, so the per-profile loop leaves it
/// alone.
pub(super) fn covers(op: &str) -> bool {
    KEYWORD_OPS.contains(&op)
}

/// Exercises each keyword filter operation, which no seeded firmware profile's catalog has, and
/// returns the registry names (`Ntce/<op>`) it covered: the registry guard fails for a write no
/// catalog has.
pub(super) async fn keyword_checks() -> TestResult<Vec<String>> {
    let mut covered = Vec::new();
    for name in KEYWORD_OPS {
        keyword_check(name).await?;
        covered.push(format!("Ntce/{name}"));
    }
    Ok(covered)
}

/// Exercises the keyword filter operation `op` through its real apply path against a 5.2.2 router
/// that acknowledges every line and keeps nothing.
async fn keyword_check(op: &str) -> TestResult {
    let fixture =
        with_filter(kcc_testkit::FaultInjection::default().silent_noop_path("parse")).await?;
    for line in [
        "object-group fqdn-keyword words-1 include casino",
        "ip hotspot filter profile profile-1 object-group words-1",
    ] {
        assert!(fixture.handle().configure(line), "{line}");
    }
    let router = fixture.context();
    let mut changes = fixture.changes().await?;
    if op == "keyword_profile_add" {
        let mut spec = keyword::add::ProfileSpec::new("profile-67".to_owned());
        spec.object_group = Some("words-1".to_owned());
        let outcome = keyword::apply_add(&mut changes, router, &spec).await;
        assert!(
            outcome.is_err(),
            "keyword profile addition no-op escaped verification: {outcome:?}"
        );
        drop(changes);
        return fixture.shutdown().await;
    }
    let plan = match op {
        "keyword_profile_edit" => {
            keyword::plan_edit(
                router,
                "profile-1",
                &keyword::profile::ProfileEdit::Enabled(true),
            )
            .await?
        }
        "keyword_profile_remove" => keyword::plan_remove(router, "profile-1").await?,
        "keyword_assign_host" => {
            keyword::plan_assign_host(router, "02:00:00:00:67:01".parse()?, "profile-1").await?
        }
        "keyword_assign_interface" => {
            keyword::plan_assign_interface(router, &"Bridge0".parse()?, "profile-1").await?
        }
        _ => return Err("uncovered keyword filter operation".into()),
    };
    let outcome = keyword::apply(&mut changes, &plan).await;
    assert!(
        matches!(outcome, Err(WorkflowError::VerificationFailed { field: _ })),
        "keyword filter no-op escaped verification: {op}: {outcome:?}"
    );
    drop(changes);
    fixture.shutdown().await
}
