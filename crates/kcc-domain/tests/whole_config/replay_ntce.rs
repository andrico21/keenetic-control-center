//! (B) `IntelliQoS`, the analyser's switches, the upstream limits and the filter profiles.
//!
//! They and their assignments are replayed on the categories and interfaces of the
//! configuration and on one synthetic profile, client and segment.

use kcc_domain::{
    DomainId,
    ntce::{
        self,
        profile::{ProfileEdit, ProfileKind},
        profile_add::ProfileSpec,
        qos::Flag,
        upstream::{Direction, Rate},
    },
};
use kcc_rci::ObjectName;
use serde_json::Value;

use crate::{
    capture::TestResult,
    outcome,
    replay_net::applied,
    replay_ops::{Outcomes, Replayed, keys, rows, text},
    support::Fixture,
};

/// The `ntce` operations: `IntelliQoS` and each of its categories, the analyser's switches, an
/// upstream limit on each interface, and a synthetic profile and assignments.
pub(crate) async fn replay(fixture: &Fixture, rc: &Value, out: &mut Outcomes) -> TestResult {
    let router = fixture.context();
    let domain = DomainId::Ntce;
    for on in [true, false] {
        let plan = ntce::plan_qos(router, on).await;
        out.push(Replayed::new(
            domain,
            "qos",
            applied_plan(fixture, plan).await?,
        ));
    }
    for row in rows(rc, "/ntce/qos/category") {
        let Some(category) = text(row, "category") else {
            continue;
        };
        let set = ntce::plan_qos_priority(router, &category, 3).await;
        out.push(Replayed::new(
            domain,
            "qos_priority",
            applied_plan(fixture, set).await?,
        ));
        let reset = ntce::plan_qos_priority_reset(router, &category).await;
        out.push(Replayed::new(
            domain,
            "qos_priority",
            applied_plan(fixture, reset).await?,
        ));
    }
    for flag in Flag::ALL {
        for on in [true, false] {
            let plan = ntce::plan_flag(router, flag, on);
            out.push(Replayed::new(
                domain,
                "analyser_flag",
                applied_plan(fixture, plan).await?,
            ));
        }
    }
    for name in keys(rc, "/interface").into_iter().take(3) {
        let interface: ObjectName = name.parse()?;
        let set =
            ntce::plan_upstream_limit(router, &interface, Direction::Output, Rate::Auto).await;
        out.push(Replayed::new(
            domain,
            "upstream_limit",
            applied_plan(fixture, set).await?,
        ));
        let remove = ntce::plan_upstream_remove(router, &interface, Direction::Output).await;
        out.push(Replayed::new(
            domain,
            "upstream_limit",
            applied_plan(fixture, remove).await?,
        ));
    }
    synthetic(fixture, rc, out).await
}

/// A synthetic profile, planned as an addition (a two-step change a static replay cannot
/// follow), and the changes of a profile, a client and a segment the router lists none for.
async fn synthetic(fixture: &Fixture, rc: &Value, out: &mut Outcomes) -> TestResult {
    let router = fixture.context();
    let domain = DomainId::Ntce;
    let spec = ProfileSpec::new("profile-31".to_owned(), ProfileKind::Deny);
    let addition = ntce::filter::plan_profile_add(router, &spec)
        .await
        .map(drop);
    let planned = match addition {
        Ok(()) => outcome::Outcome::Planned,
        Err(error) => outcome::of::<()>(&Err(error)),
    };
    out.push(Replayed::new(domain, "profile_add", planned));
    let edit = ntce::filter::plan_profile_edit(router, "profile-31", &ProfileEdit::Enable).await;
    out.push(Replayed::new(
        domain,
        "profile_edit",
        applied_plan(fixture, edit).await?,
    ));
    let removal = ntce::filter::plan_profile_remove(router, "profile-31").await;
    out.push(Replayed::new(
        domain,
        "profile_remove",
        applied_plan(fixture, removal).await?,
    ));
    let mac = "02:00:00:00:31:31".parse()?;
    let host = ntce::filter::plan_assign_host(router, mac, "profile-31").await;
    out.push(Replayed::new(
        domain,
        "assign_host",
        applied_plan(fixture, host).await?,
    ));
    let host_removal = ntce::filter::plan_remove_assign_host(router, mac, None).await;
    out.push(Replayed::new(
        domain,
        "assign_host",
        applied_plan(fixture, host_removal).await?,
    ));
    let bridge = keys(rc, "/interface")
        .into_iter()
        .find(|name| name.starts_with("Bridge"))
        .unwrap_or_else(|| "Bridge0".to_owned());
    let segment: ObjectName = bridge.parse()?;
    let assigned = ntce::filter::plan_assign_interface(router, &segment, "profile-31").await;
    out.push(Replayed::new(
        domain,
        "assign_interface",
        applied_plan(fixture, assigned).await?,
    ));
    let unassigned = ntce::filter::plan_remove_assign_interface(router, &segment, None).await;
    out.push(Replayed::new(
        domain,
        "assign_interface",
        applied_plan(fixture, unassigned).await?,
    ));
    Ok(())
}

/// The outcome of applying `planned` in a change set of its own.
async fn applied_plan(
    fixture: &Fixture,
    planned: kcc_domain::Result<kcc_domain::ChangeOp>,
) -> TestResult<outcome::Outcome> {
    applied(fixture, planned, async |changes, _context, plan| {
        ntce::apply(changes, plan).await
    })
    .await
}
