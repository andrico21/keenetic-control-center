//! The system option operations of `kcc_system_write`: caption, CDN, zRAM, accelerator,
//! conntrack limits, indicators, buttons and USB.

use kcc_domain::{
    ChangeOp, DomainError,
    system::{
        buttons,
        caption::{self, Template},
        conntrack::{self, Kind, Limit},
        indicators::{self, PowerShutdown},
        performance::{self, CdnMode, Engine, ZramSize},
        setting, usb,
    },
};
use serde_json::Value;

use super::{Input, Op};
use crate::{
    KccMcp, McpFailure,
    domains::{
        table::Area,
        write::common::{apply_cli, check_remove, needed, open, text},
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
];

/// Runs one system option write: a destructive button handler needs the destructive
/// permission, a USB change is a management change.
///
/// # Errors
///
/// Returns an `McpFailure` naming the refusal or failure to report to the client.
// NOT cancel-safe: it sends the planned change through `apply_cli`; dropped mid-way, the change
// may be applied before its read-back or timer cleanup.
pub(super) async fn write(server: &KccMcp, input: Input) -> Result<Value, McpFailure> {
    let op = input.op.name();
    check_remove(RESETTABLE, op, input.reset)?;
    let described = if input.op.is_button() {
        buttons::button_operation(input.value.as_deref().unwrap_or_default())
    } else {
        op
    };
    let opened = open(
        server,
        Area::System,
        (input.host.clone(), described, input.confirm),
    )
    .await?;
    let planned = plan(&opened.2, &input).await;
    apply_cli(server, &opened, (planned?, input.confirm, setting::request)).await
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
    ctx: &kcc_domain::RouterCtx,
    input: &Input,
) -> Result<Result<ChangeOp, DomainError>, McpFailure> {
    let name = || text(input.name.as_deref());
    Ok(match input.op {
        Op::Caption if input.reset => caption::plan_reset(ctx).await,
        Op::Caption => caption::plan(ctx, word(input.value.as_ref(), Template::from_word)?),
        Op::Cdn => performance::plan_cdn(ctx, word(input.value.as_ref(), CdnMode::from_word)?),
        Op::Zram if input.reset => performance::plan_zram_removal(ctx).await,
        Op::Zram => match input.count.map(ZramSize::new).transpose() {
            Ok(size) => performance::plan_zram(ctx, size),
            Err(error) => Err(error),
        },
        Op::Accelerator => {
            let engine = Engine::from_word(name()?).ok_or(McpFailure::InvalidArguments)?;
            if input.reset {
                performance::plan_engine_removal(ctx, engine).await
            } else {
                performance::plan_engine(ctx, engine)
            }
        }
        Op::ConntrackMaxEntries => conntrack_plan(ctx, input, Kind::MaxEntries).await?,
        Op::ConntrackLockoutDisable => conntrack_plan(ctx, input, Kind::LockoutDisable).await?,
        Op::ConntrackLockoutDuration => conntrack_plan(ctx, input, Kind::LockoutDuration).await?,
        Op::ConntrackLockoutThreshold => conntrack_plan(ctx, input, Kind::LockoutThreshold).await?,
        Op::ConntrackSweepThreshold => conntrack_plan(ctx, input, Kind::SweepThreshold).await?,
        Op::Led if input.reset => indicators::plan_led_reset(ctx, name()?).await,
        Op::Led => indicators::plan_led(ctx, name()?, text(input.value.as_deref())?),
        Op::LedPower if input.reset => indicators::plan_power_reset(ctx).await,
        Op::LedPower => {
            indicators::plan_power(ctx, word(input.value.as_ref(), PowerShutdown::from_word)?)
        }
        Op::Button => {
            let press = text(input.action.as_deref())?;
            if input.reset {
                buttons::plan_button_removal(ctx, name()?, press).await
            } else {
                buttons::plan_button(ctx, name()?, press, text(input.value.as_deref())?)
            }
        }
        Op::UsbMode if input.reset => usb::plan_mode_reset(ctx, name()?).await,
        Op::UsbMode => usb::plan_mode(ctx, name()?, needed(input.enabled)?).await,
        Op::Hostname
        | Op::Domainname
        | Op::Description
        | Op::Timezone
        | Op::NtpServer
        | Op::NtpMaster
        | Op::NtpSyncPeriod
        | Op::Reboot
        | Op::FactoryReset => return Err(McpFailure::InvalidArguments),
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
    Ok(conntrack::plan(ctx, kind, value))
}
