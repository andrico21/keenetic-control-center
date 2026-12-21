//! The system option operations of `kcc_system_write`: caption, CDN, zRAM, accelerator,
//! conntrack limits, indicators, buttons and USB.

use kcc_app::workflow::CliChangeRequest;
use kcc_domain::{
    ChangeOp, DomainError,
    storage::{backup_image, path::FilePath},
    system::{
        backup, buttons,
        caption::{self, Template},
        conntrack::{self, Kind, Limit},
        indicators::{self, PowerShutdown},
        lockout::{self, Policy, Service},
        performance::{self, CdnMode, Engine, ZramSize, restart},
        setting, usb,
    },
};
use kcc_i18n::{bundle::tr, keys, locale::Locale};
use secrecy::SecretString;
use serde_json::Value;

use super::{Input, Op};
use crate::{
    KccMcp, McpFailure,
    domains::{
        table::Area,
        write::common::{Opened, apply_cli, check_remove, needed, open, secret, text},
    },
    support::errors::map_domain,
};

/// The operations that can return to the router's default: every option but the CDN mode,
/// whose default is a mode of its own, and the connection limit, whose `no` form the catalog
/// does not document.
const RESETTABLE: &[&str] = &[
    "caption",
    "zram",
    "accelerator",
    "conntrack_lockout_disable",
    "conntrack_lockout_duration",
    "conntrack_lockout_threshold",
    "conntrack_sweep_threshold",
    "led",
    "led_power",
    "button",
    "usb_mode",
    "lockout",
    "backup_password",
];

/// Runs one system option write: a destructive button handler needs the destructive
/// permission, a USB change is a management change.
///
/// # Errors
///
/// Returns an `McpFailure` naming the refusal or failure to report to the client.
// NOT cancel-safe: it sends the planned change through `apply_cli`; dropped mid-way, the change
// may be applied before its read-back or timer cleanup.
pub(super) async fn write(server: &KccMcp, mut input: Input) -> Result<Value, McpFailure> {
    let op = input.op.name();
    check_remove(RESETTABLE, op, input.reset)?;
    let described = if input.op.is_button() {
        buttons::button_operation(input.value.as_deref().unwrap_or_default())
    } else if matches!(input.op, Op::Lockout) {
        service(input.name.as_deref())?.operation()
    } else {
        op
    };
    let opened = open(
        server,
        Area::System,
        (input.host.clone(), described, input.confirm),
    )
    .await?;
    let password = input.secret.take();
    let planned = plan(&opened, &input, password).await;
    let deferred = planned
        .as_ref()
        .is_ok_and(|planning| planning.as_ref().is_ok_and(restart::waits));
    let convert: fn(&ChangeOp) -> Result<CliChangeRequest, DomainError> =
        if matches!(input.op, Op::BackupImage) {
            backup_image::change_request
        } else {
            setting::request
        };
    let applied = apply_cli(server, &opened, (planned?, input.confirm, convert)).await?;
    Ok(restarting(applied, deferred))
}

/// `result` marked `restart_required`, with the notice, when the router applies the change
/// only after it restarts: kcc never restarts it.
fn restarting(mut result: Value, restart: bool) -> Value {
    if restart && let Value::Object(object) = &mut result {
        drop(object.insert("restart_required".to_owned(), Value::Bool(true)));
        drop(object.insert(
            "notice".to_owned(),
            Value::String(tr(
                Locale::En,
                keys::WEB_SYSTEM_OPTIONS_RESTART_NOTICE,
                None,
            )),
        ));
    }
    result
}

/// The router word the argument `value` names, as `parse` reads it.
///
/// # Errors
///
/// Returns an `McpFailure` for a missing, oversized or unknown word.
fn word<T>(value: Option<&String>, parse: fn(&str) -> Option<T>) -> Result<T, McpFailure> {
    parse(text(value.map(String::as_str))?).ok_or(McpFailure::InvalidArguments)
}

/// A limit the caller gave as `count`.
///
/// # Errors
///
/// Returns an `McpFailure` for a missing or out-of-range count.
fn limit(count: Option<u32>) -> Result<Limit, McpFailure> {
    Limit::new(needed(count)?).map_err(map_domain)
}

/// Plans the option `input` names.
///
/// # Errors
///
/// Returns an `McpFailure` for an argument the operation needs and lacks.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned
// router session. Apart from that, read requests; cancellation changes nothing on the router.
async fn plan(
    opened: &Opened,
    input: &Input,
    password: Option<SecretString>,
) -> Result<Result<ChangeOp, DomainError>, McpFailure> {
    let ctx = &opened.2;
    let name = || text(input.name.as_deref());
    Ok(match input.op {
        Op::Caption if input.reset => caption::plan_reset(ctx).await,
        Op::Caption => caption::plan(ctx, word(input.value.as_ref(), Template::from_word)?),
        Op::Cdn => performance::plan_cdn(ctx, word(input.value.as_ref(), CdnMode::from_word)?),
        Op::Zram => zram_plan(ctx, input).await,
        Op::Accelerator => accelerator_plan(ctx, input).await?,
        Op::ConntrackMaxEntries => conntrack_plan(ctx, input, Kind::MaxEntries).await?,
        Op::ConntrackLockoutDisable => conntrack_plan(ctx, input, Kind::LockoutDisable).await?,
        Op::ConntrackLockoutDuration => conntrack_plan(ctx, input, Kind::LockoutDuration).await?,
        Op::ConntrackLockoutThreshold => conntrack_plan(ctx, input, Kind::LockoutThreshold).await?,
        Op::ConntrackSweepThreshold => conntrack_plan(ctx, input, Kind::SweepThreshold).await?,
        Op::Led if input.reset => indicators::plan_led_reset(ctx, name()?).await,
        Op::Led => indicators::plan_led(ctx, name()?, text(input.value.as_deref())?).await,
        Op::LedPower if input.reset => indicators::plan_power_reset(ctx).await,
        Op::LedPower => {
            indicators::plan_power(ctx, word(input.value.as_ref(), PowerShutdown::from_word)?).await
        }
        Op::Button => button_plan(ctx, input).await?,
        Op::UsbMode if input.reset => usb::plan_mode_reset(ctx, name()?).await,
        Op::UsbMode => usb::plan_mode(ctx, name()?, needed(input.enabled)?).await,
        Op::Lockout => lockout_plan(ctx, input).await?,
        Op::BackupPassword => password_plan(ctx, input.reset, password).await?,
        Op::BackupImage => image_plan(opened, input).await?,
        Op::BackupReset => backup::plan_reset(ctx).await,
        Op::Hostname
        | Op::Domainname
        | Op::Description
        | Op::Timezone
        | Op::NtpServer
        | Op::NtpMaster
        | Op::NtpSyncPeriod
        | Op::Reboot
        | Op::FactoryReset
        | Op::BackupCommit => return Err(McpFailure::InvalidArguments),
    })
}

/// Plans switching zRAM on with the size `input` gives, or off with `reset`.
///
/// # Errors
///
/// Returns the planner's refusal, such as a size out of range.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned
// router session. Apart from that, read requests; cancellation changes nothing on the router.
async fn zram_plan(ctx: &kcc_domain::RouterCtx, input: &Input) -> Result<ChangeOp, DomainError> {
    if input.reset {
        return performance::plan_zram_removal(ctx).await;
    }
    performance::plan_zram(ctx, input.count.map(ZramSize::new).transpose()?).await
}

/// Plans setting the backup password from `password`, or clearing it with `reset`.
///
/// # Errors
///
/// Returns an `McpFailure` for a missing password.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned
// router session. Apart from that, read requests; cancellation changes nothing on the router.
async fn password_plan(
    ctx: &kcc_domain::RouterCtx,
    reset: bool,
    password: Option<SecretString>,
) -> Result<Result<ChangeOp, DomainError>, McpFailure> {
    if reset {
        return Ok(backup::plan_password_clear(ctx).await);
    }
    Ok(backup::plan_password(ctx, secret(password)?).await)
}

/// Plans writing the backup image to the new file `input` names.
///
/// # Errors
///
/// Returns an `McpFailure` for a missing or unparseable file name.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned
// router session. Apart from that, read requests; cancellation changes nothing on the router.
async fn image_plan(
    opened: &Opened,
    input: &Input,
) -> Result<Result<ChangeOp, DomainError>, McpFailure> {
    let (identity, router, ctx) = opened;
    let destination = FilePath::parse(text(input.name.as_deref())?).map_err(map_domain)?;
    Ok(backup_image::plan(ctx, router.as_str(), &identity.role, &destination).await)
}

/// The login service `name` names, in any letter case.
///
/// # Errors
///
/// Returns an `McpFailure` for a missing, oversized or unknown service.
fn service(name: Option<&str>) -> Result<Service, McpFailure> {
    Service::from_slug(text(name)?).ok_or(McpFailure::InvalidArguments)
}

/// Plans the lockout policy of the service `input` names, or its return to the router's default
/// with `reset`.
///
/// # Errors
///
/// Returns an `McpFailure` for a missing service or number, or one out of range.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned
// router session. Apart from that, read requests; cancellation changes nothing on the router.
async fn lockout_plan(
    ctx: &kcc_domain::RouterCtx,
    input: &Input,
) -> Result<Result<ChangeOp, DomainError>, McpFailure> {
    let service = service(input.name.as_deref())?;
    if input.reset {
        return Ok(lockout::plan_remove(ctx, service).await);
    }
    let policy = Policy::new(
        needed(input.threshold)?,
        needed(input.duration)?,
        needed(input.observation_window)?,
    )
    .map_err(map_domain)?;
    Ok(lockout::plan(ctx, service, policy).await)
}

/// Plans switching the accelerator engine `input` names on, or off with `reset`.
///
/// # Errors
///
/// Returns an `McpFailure` for a missing or unknown engine.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned
// router session. Apart from that, read requests; cancellation changes nothing on the router.
async fn accelerator_plan(
    ctx: &kcc_domain::RouterCtx,
    input: &Input,
) -> Result<Result<ChangeOp, DomainError>, McpFailure> {
    let engine =
        Engine::from_word(text(input.name.as_deref())?).ok_or(McpFailure::InvalidArguments)?;
    Ok(if input.reset {
        performance::plan_engine_removal(ctx, engine).await
    } else {
        performance::plan_engine(ctx, engine).await
    })
}

/// Plans the handler `input` binds to its press, or the removal of the press with `reset`.
///
/// # Errors
///
/// Returns an `McpFailure` for a missing button, press or handler.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned
// router session. Apart from that, read requests; cancellation changes nothing on the router.
async fn button_plan(
    ctx: &kcc_domain::RouterCtx,
    input: &Input,
) -> Result<Result<ChangeOp, DomainError>, McpFailure> {
    let button = text(input.name.as_deref())?;
    let press = text(input.action.as_deref())?;
    Ok(if input.reset {
        buttons::plan_button_removal(ctx, button, press).await
    } else {
        buttons::plan_button(ctx, button, press, text(input.value.as_deref())?).await
    })
}

/// Plans the conntrack setting `kind`: its reset, or the value `count` (none for a switch).
///
/// # Errors
///
/// Returns an `McpFailure` for a missing or out-of-range `count`.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned
// router session. Apart from that, read requests; cancellation changes nothing on the router.
async fn conntrack_plan(
    ctx: &kcc_domain::RouterCtx,
    input: &Input,
    kind: Kind,
) -> Result<Result<ChangeOp, DomainError>, McpFailure> {
    if input.reset {
        return Ok(conntrack::plan_reset(ctx, kind).await);
    }
    let value = if kind.numeric() {
        Some(limit(input.count)?)
    } else {
        None
    };
    Ok(conntrack::plan(ctx, kind, value).await)
}
