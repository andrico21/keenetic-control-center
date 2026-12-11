//! (B) File sharing and media: the SMB server's service and flags, `WebDAV`'s flags and level, and
//! a synthetic share.
//!
//! The configuration's SMB server and `WebDAV` are switched on and off and a share is added; the
//! DLNA server is not replayed because the router whose configuration this is has none (its
//! catalog was probed without it).

use kcc_domain::{
    DomainId,
    applications::{self, app::App, setting::Setting, share::ShareSpec, switch::Switch},
};
use serde_json::Value;

use crate::{
    capture::TestResult,
    outcome,
    replay_net::applied,
    replay_ops::{Outcomes, Replayed, keys},
    support::Fixture,
};

/// The operations of the applications: the SMB server's service and flags, `WebDAV`'s flags and
/// level, a synthetic share and the removal of each share the configuration lists.
pub(crate) async fn replay(fixture: &Fixture, rc: &Value, out: &mut Outcomes) -> TestResult {
    let router = fixture.context();
    let domain = DomainId::Applications;
    for on in [true, false] {
        let plan = applications::plan_service(router, App::Cifs, on);
        out.push(Replayed::new(
            domain,
            "service",
            applied_plan(fixture, plan).await?,
        ));
    }
    for switch in [
        Switch::CifsAutomount,
        Switch::CifsMapHidden,
        Switch::CifsPermissive,
        Switch::WebdavEnable,
        Switch::WebdavPermissive,
    ] {
        for on in [true, false] {
            let plan = applications::plan_switch(router, switch, None, on).await;
            out.push(Replayed::new(
                domain,
                "switch",
                applied_plan(fixture, plan).await?,
            ));
        }
    }
    for level in ["public", "private"] {
        let plan = applications::plan_setting(router, Setting::WebdavSecurityLevel, level).await;
        out.push(Replayed::new(
            domain,
            "setting",
            applied_plan(fixture, plan).await?,
        ));
    }
    let share = ShareSpec::new("share-31".to_owned(), "volume-1:/share-31".to_owned());
    let added = applications::plan_share_add(router, &share).await;
    out.push(Replayed::new(
        domain,
        "share",
        applied_plan(fixture, added).await?,
    ));
    for label in keys(rc, "/cifs/share") {
        let removed = applications::plan_share_remove(router, &label).await;
        out.push(Replayed::new(
            domain,
            "share",
            applied_plan(fixture, removed).await?,
        ));
    }
    Ok(())
}

/// The outcome of applying `planned` in a change set of its own.
async fn applied_plan(
    fixture: &Fixture,
    planned: kcc_domain::Result<kcc_domain::ChangeOp>,
) -> TestResult<outcome::Outcome> {
    applied(fixture, planned, async |changes, _context, plan| {
        applications::apply(changes, plan).await
    })
    .await
}
