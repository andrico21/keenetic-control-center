//! Registry coverage of the applications' writes: each is planned and applied through its real
//! apply path against a router that acknowledges every line and keeps nothing.

use kcc_app::workflow::WorkflowError;
use kcc_domain::applications::{
    self, app::App, setting::Setting, share::ShareSpec, switch::Switch,
};
use kcc_testkit::{
    FakeRouter, FaultInjection,
    model::{Firmware, Model, Profile},
};

use crate::support::{Fixture, TestResult};

/// Plans `op` on the router of `fixture` and applies it; the router keeps nothing, so the
/// read-back must fail.
async fn refused(fixture: &Fixture, op: &str) -> TestResult {
    let router = fixture.context();
    let plan = match op {
        "service" => applications::plan_service(router, App::Cifs, true)?,
        "switch" => applications::plan_switch(router, Switch::CifsMapHidden, None, true).await?,
        "setting" => applications::plan_setting(router, Setting::DlnaPort, "8200").await?,
        "share" => {
            let spec = ShareSpec::new("share-67".to_owned(), "volume-1:/share-67".to_owned());
            applications::plan_share_add(router, &spec).await?
        }
        "directory" => applications::plan_directory_add(router, "volume-1:/dir-67").await?,
        _ => return Err("uncovered applications operation".into()),
    };
    let mut changes = fixture.changes().await?;
    let outcome = applications::apply(&mut changes, &plan).await;
    assert!(
        matches!(outcome, Err(WorkflowError::VerificationFailed { field: _ })),
        "applications no-op escaped verification: {op}: {outcome:?}"
    );
    Ok(())
}

/// Exercises `op` through its real apply path on a KN-3810, which has every application (the
/// KN-1811's catalog was probed without the DLNA server).
pub(super) async fn write(firmware: Firmware, op: &str) -> TestResult {
    let faults = FaultInjection::default().silent_noop_path("parse");
    let builder = FakeRouter::builder(Profile::new(Model::Kn3810, firmware)?).faults(faults);
    let fixture = Fixture::spawn_builder(builder, None).await?;
    let outcome = refused(&fixture, op).await;
    fixture.shutdown().await?;
    outcome
}
