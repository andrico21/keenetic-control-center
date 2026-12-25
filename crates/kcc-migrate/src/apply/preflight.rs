//! Source checks, acknowledgements, drift detection, and recovery arming.

use alloc::sync::Arc;

use kcc_app::{
    permissions::Permission,
    registry::authorize,
    workflow::{ChangeSet, ReplayOutcome, ReplayPolicy, fail_safe},
};
use kcc_catalog::Catalog;
use kcc_domain::{
    RouterCtx,
    configuration::{SafetyMode, TIMER_RANGE},
};
use kcc_rci::{
    ConfigKind, RciClient, SecretBytes,
    capabilities::{RouterInfo, SupportTier},
};
use secrecy::ExposeSecret as _;

use super::{
    Applier, ApplyError, ApplyReport, ApplyRequest, ApplySource, agreements, agreements::audit,
    bootstrap, command, components, credential::LoginCredential, drift, settle,
};
use crate::{
    planner::{LoginPassword, plain_password},
    refusal::PathKind,
    source::SourceConfig,
};

/// Checks all read-only prerequisites before arming the first protected mutation.
///
/// # Errors
/// Returns typed source, firmware, drift, agreement, or workflow failures; a failure that
/// leaves the recovery timer possibly armed keeps the lease when the request asks for it.
// NOT cancel-safe: cancellation after arming leaves router recovery active.
pub(super) async fn prepare(mut request: ApplyRequest) -> Result<Applier, ApplyError> {
    if !TIMER_RANGE.contains(&request.options.safety_seconds) {
        return Err(ApplyError::Validation);
    }
    authorize(&request.role, Permission::Migrate, &request.target)
        .map_err(|_error| ApplyError::Workflow)?;
    let (workflow, actor, role) = (&request.workflow, request.actor.clone(), &request.role);
    let begun = match request.reservation.take() {
        Some(reservation) => {
            workflow
                .begin_reserved_migration(reservation, actor, role)
                .await
        }
        None => workflow.begin_migration(&request.target, actor, role).await,
    };
    let mut changes = begun.map_err(|_error| ApplyError::Workflow)?;
    let original = changes.client();
    let bytes = source_bytes(&request, &original).await?;
    let (path, router) = origin(&request.source);
    let source = SourceConfig::read(bytes.expose_secret(), path, router)
        .map_err(|_error| ApplyError::Source)?;
    let info = original
        .detect()
        .await
        .map_err(|_error| ApplyError::Unreachable)?;
    support_tier(&request, &info).await?;
    let firmware = source
        .firmware_or(request.options.source_firmware)
        .ok_or(ApplyError::Firmware)?;
    if info.firmware.is_none_or(|target| target < firmware) {
        return Err(ApplyError::Firmware);
    }
    let backup = original
        .download_config(ConfigKind::Startup)
        .await
        .map_err(|_error| ApplyError::Unreachable)?;
    let running = original
        .download_config(ConfigKind::Running)
        .await
        .map_err(|_error| ApplyError::Unreachable)?;
    drift::check(&request, &source, &backup, &running)?;
    if changes.baseline().checksum != request.plan.target_fingerprint.last_change_checksum {
        return Err(ApplyError::Drift);
    }
    let agreements = agreements::pending(&request, &original).await?;
    let catalog = Catalog::for_router(&info).map_err(|_error| ApplyError::Validation)?;
    for line in request
        .plan
        .phases
        .additive
        .iter()
        .chain(&request.plan.phases.prune)
        .chain(&request.plan.phases.management)
    {
        drop(command::build(&catalog, line.expose_command())?);
    }
    validate_credentials(&request, &original).await?;
    let timer = request
        .options
        .fail_safe
        .then(|| SafetyMode::decide(info.system_mode.as_ref(), changes.baseline()))
        .transpose()
        .map_err(|_unknown| ApplyError::ModeUnknown)?;
    if timer.is_some() && fail_safe::armed(&changes.baseline().fail_safe) == Some(true) {
        return Err(ApplyError::TimerInUse);
    }
    let ctx = RouterCtx::new(Arc::clone(&original), catalog);
    bootstrap::initialize(&request, &mut changes, &ctx).await?;
    protected_preparation(&request, &mut changes, &ctx, (agreements, timer)).await?;
    let armed_at = request.options.clock.now();
    let credential = LoginCredential::new(
        original.credentials().login,
        request.options.management_password.as_ref(),
    );
    let report = ApplyReport {
        warnings: request.options.initial_warnings.clone(),
        ..ApplyReport::default()
    };
    Ok(Applier {
        changes,
        plan: request.plan,
        original,
        backup,
        baseline: running,
        timer,
        options: request.options,
        credential,
        armed_at,
        report,
    })
}

/// Arms the recovery the operator asked for, then accepts agreements and installs
/// components; a failed step turns that recovery off again.
///
/// # Errors
/// Returns the arm's or the step's failure, or the still-armed failure of its cleanup.
// NOT cancel-safe: the arm, an acceptance or a component commit may reach the router before
// the caller receives its result.
async fn protected_preparation(
    request: &ApplyRequest,
    changes: &mut ChangeSet,
    ctx: &RouterCtx,
    (agreements, timer): (Vec<&str>, Option<SafetyMode>),
) -> Result<(), ApplyError> {
    if let Some(mode) = timer {
        settle::arm(changes, ctx, mode, request.options.safety_seconds).await?;
    }
    let prepared = match initialize(request, changes, agreements).await {
        Ok(()) => components::install(request, changes, ctx).await,
        Err(error) => Err(error),
    };
    match (prepared, timer) {
        (Err(stopped), Some(mode)) => Err(settle::settle(stopped, changes, ctx, mode).await),
        (outcome, _) => outcome,
    }
}

/// Refuses a target firmware line the request does not accept; an acknowledged
/// documentation-based line is audited.
///
/// # Errors
/// [`ApplyError::UnverifiedFirmwareTier`] without the acknowledgement,
/// [`ApplyError::Firmware`] for an unsupported line, or the audit failure.
// NOT cancel-safe: the audit writer may append after cancellation.
async fn support_tier(request: &ApplyRequest, info: &RouterInfo) -> Result<(), ApplyError> {
    match info.support_tier() {
        SupportTier::HardwareVerified => Ok(()),
        SupportTier::DocumentationBased if request.options.ack_documentation_tier => {
            audit(request, "migration.ack_documentation_tier").await
        }
        SupportTier::DocumentationBased => Err(ApplyError::UnverifiedFirmwareTier),
        SupportTier::Unsupported | _ => Err(ApplyError::Firmware),
    }
}

/// Requires the new password for every line that sets kcc's own login password.
///
/// Such a line outside the management phase, or one that removes that password, is refused.
///
/// # Errors
/// Returns missing or mismatched credential input, or a refused line, before any write.
// cancel-safe: it only builds a client for the reconnect address, which sends nothing, and checks
// the plan in memory.
async fn validate_credentials(
    request: &ApplyRequest,
    client: &RciClient,
) -> Result<(), ApplyError> {
    let login = client.credentials().login;
    if let Some(url) = &request.plan.reconnect_url {
        let endpoint = url.parse().map_err(|_error| ApplyError::Validation)?;
        drop(
            client
                .retarget(endpoint, None)
                .await
                .map_err(|_error| ApplyError::Validation)?,
        );
    }
    let phases = &request.plan.phases;
    let lines = phases
        .additive
        .iter()
        .chain(&phases.prune)
        .map(|line| (false, line))
        .chain(phases.management.iter().map(|line| (true, line)));
    for (management, line) in lines {
        let command = line.expose_command();
        match LoginPassword::of(command, &login) {
            LoginPassword::Untouched => {}
            LoginPassword::Removed => return Err(ApplyError::Validation),
            LoginPassword::Set if !management => return Err(ApplyError::Validation),
            LoginPassword::Set => {
                let supplied = request
                    .options
                    .management_password
                    .as_ref()
                    .ok_or(ApplyError::PasswordRequired)?;
                if command.split_whitespace().nth(3) == Some("plain")
                    && plain_password(command, &login)
                        .is_none_or(|secret| secret.expose_secret() != supplied.expose_secret())
                {
                    return Err(ApplyError::Validation);
                }
            }
        }
    }
    Ok(())
}

/// Applies confirmed agreements after recovery is armed.
///
/// # Errors
/// Returns audit or protected agreement failures.
// NOT cancel-safe: an agreement can be accepted before its receipt arrives.
async fn initialize(
    request: &ApplyRequest,
    changes: &mut ChangeSet,
    agreements: Vec<&str>,
) -> Result<(), ApplyError> {
    for agreement in agreements {
        audit(request, &format!("migration.confirm_{agreement}")).await?;
        let client = changes.client();
        let catalog = Catalog::for_router(
            &client
                .detect()
                .await
                .map_err(|_error| ApplyError::Workflow)?,
        )
        .map_err(|_error| ApplyError::Validation)?;
        let command = command::build(&catalog, &format!("{agreement} accept"))?;
        let result = changes
            .replay(&[command], ReplayPolicy::StopOnError)
            .await
            .map_err(|_error| ApplyError::Workflow)?;
        if result.outcomes != [ReplayOutcome::Applied] || result.completion.is_err() {
            return Err(ApplyError::Stopped);
        }
    }
    Ok(())
}

/// Where the bytes of `source` came from, and the router they belong to when known: a
/// live router, an uploaded file, or a stored backup or preset.
fn origin(source: &ApplySource) -> (PathKind, Option<&str>) {
    match source {
        ApplySource::LiveRouter { id, client: _ } => (PathKind::Router, Some(id.as_str())),
        ApplySource::File(_) => (PathKind::Upload, None),
        ApplySource::Backup {
            store: _,
            router,
            name: _,
        } => (PathKind::Backup, Some(router.as_str())),
        ApplySource::Preset {
            bytes: _,
            source_router,
        } => (PathKind::Backup, source_router.as_deref()),
    }
}

/// Loads the chosen source without probing unrelated routers.
///
/// # Errors
/// Returns scope, origin collision, backup, or source-read failures.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, source acquisition only reads.
async fn source_bytes(
    request: &ApplyRequest,
    target: &RciClient,
) -> Result<SecretBytes, ApplyError> {
    match &request.source {
        ApplySource::LiveRouter { id, client } => {
            authorize(&request.role, Permission::Migrate, id)
                .map_err(|_error| ApplyError::Workflow)?;
            if client.router_url() == target.router_url() {
                return Err(ApplyError::SameRouter);
            }
            client
                .download_config(ConfigKind::Startup)
                .await
                .map_err(|_error| ApplyError::Source)
        }
        ApplySource::File(bytes) => Ok(bytes.clone()),
        ApplySource::Preset {
            bytes,
            source_router,
        } => {
            if let Some(router) = source_router {
                authorize(&request.role, Permission::Migrate, router)
                    .map_err(|_error| ApplyError::Workflow)?;
            }
            Ok(bytes.clone())
        }
        ApplySource::Backup {
            store,
            router,
            name,
        } => {
            authorize(&request.role, Permission::Migrate, router)
                .map_err(|_error| ApplyError::Workflow)?;
            let text = store
                .get(router, name)
                .map_err(|_error| ApplyError::Source)?;
            Ok(SecretBytes::from(text.expose_secret().as_bytes().to_vec()))
        }
    }
}
