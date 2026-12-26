//! A persisted run that left its recovery timer running, as `migrate apply` and `preset
//! apply` with `--fail-safe` leave one for a later finish.

extern crate alloc;

use alloc::sync::Arc;
use core::error::Error;

use kcc_app::{
    audit::AuditLog,
    jobs::{JobRunner, JobTarget},
    persist::StateStore,
    registry::RouterRegistry,
    settings::OutboundConfig,
};

use super::support::Env;

/// Records such a run on router `name` in the state of `env`; returns its job id.
// NOT cancel-safe: writes a job record.
pub(super) async fn left_timer_run(env: &Env, name: &str) -> Result<String, Box<dyn Error>> {
    let state = StateStore::open(&env.state_dir())?;
    let registry = Arc::new(RouterRegistry::new(
        state.clone(),
        &[],
        &OutboundConfig::default(),
    )?);
    let runner = JobRunner::open(state.clone(), registry, AuditLog::spawn(&state)?).await?;
    let id = runner
        .start(
            "migration".to_owned(),
            JobTarget::Read(Some(name.to_owned())),
            async |_context| Ok(()),
        )
        .await?;
    runner.ended(&id).await;
    runner.set_recovery_timer(&id, true)?;
    Ok(id)
}
