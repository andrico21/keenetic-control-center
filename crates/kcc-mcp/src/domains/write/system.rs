//! `kcc_system_write`.

mod options;

use kcc_domain::system::{self, backup};
use schemars::JsonSchema;
use secrecy::SecretString;
use serde::Deserialize;
use serde_json::{Value, json};

use super::common::{applied, apply, apply_registered, needed, open, text};
use crate::{
    KccMcp, McpFailure,
    domains::table::Area,
    support::{
        errors::{map_domain, map_workflow},
        route::parse,
        shape::noting,
    },
};

/// A system write operation.
#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Op {
    /// Sets the hostname.
    Hostname,
    /// Sets the domain name.
    Domainname,
    /// Sets the description.
    Description,
    /// Sets the timezone.
    Timezone,
    /// Sets the NTP server.
    NtpServer,
    /// Turns the NTP server role on or off.
    NtpMaster,
    /// Sets the NTP sync period.
    NtpSyncPeriod,
    /// Reboots the router.
    Reboot,
    /// Resets the router to factory defaults.
    FactoryReset,
    /// Sets the caption template; `reset` returns it to the default.
    Caption,
    /// Sets the CDN mode of the web interface.
    Cdn,
    /// Switches zRAM on, with an optional `count` size; `reset` switches it off.
    Zram,
    /// Switches the accelerator engine `name` on; `reset` switches it off.
    Accelerator,
    /// Sets the connection limit `count`; it has no reset.
    ConntrackMaxEntries,
    /// Switches the conntrack lockout off; `reset` switches it back on.
    ConntrackLockoutDisable,
    /// Sets the lockout duration `count`; `reset` returns the default.
    ConntrackLockoutDuration,
    /// Sets the lockout threshold `count` for public clients; `reset` returns the default.
    ConntrackLockoutThreshold,
    /// Sets the sweep threshold `count`; `reset` returns the default.
    ConntrackSweepThreshold,
    /// Shows the control `value` on the LED `name`; `reset` returns the default.
    Led,
    /// Sets the indicator power mode `value`; `reset` returns the default.
    LedPower,
    /// Runs the handler `value` on the press `action` of the button `name`; `reset` removes it.
    Button,
    /// Gives the router's USB setting `name` the value `enabled`; `reset` returns the default.
    UsbMode,
    /// Sets the brute-force lockout policy of the service `name` (`ftp`, `http`, `telnet`,
    /// `ssh`, `vpn-server`) from `threshold`, `duration` and `observation_window` (minutes);
    /// `reset` returns the router's default (5, 15, 3; it does not switch the protection off).
    /// A management change.
    Lockout,
    /// Sets the configuration backup password from `secret`; `reset` clears it.
    BackupPassword,
    /// Writes the configuration backup image to the new file `name` on user storage.
    BackupImage,
    /// Discards a restored configuration backup (destructive).
    BackupReset,
    /// Applies a restored configuration backup: the router restarts (destructive).
    BackupCommit,
}

impl Op {
    /// Whether the operation binds a button.
    const fn is_button(self) -> bool {
        matches!(self, Self::Button)
    }

    /// Whether the operation is one of the system options.
    const fn is_option(self) -> bool {
        !matches!(
            self,
            Self::Hostname
                | Self::Domainname
                | Self::Description
                | Self::Timezone
                | Self::NtpServer
                | Self::NtpMaster
                | Self::NtpSyncPeriod
                | Self::Reboot
                | Self::FactoryReset
                | Self::BackupCommit
        )
    }

    /// The operation's wire name.
    const fn name(self) -> &'static str {
        match self {
            Self::Hostname => "hostname",
            Self::Domainname => "domainname",
            Self::Description => "description",
            Self::Timezone => "timezone",
            Self::NtpServer => "ntp_server",
            Self::NtpMaster => "ntp_master",
            Self::NtpSyncPeriod => "ntp_sync_period",
            Self::Reboot => "reboot",
            Self::FactoryReset => "factory_reset",
            Self::Caption => "caption",
            Self::Cdn => "cdn",
            Self::Zram => "zram",
            Self::Accelerator => "accelerator",
            Self::ConntrackMaxEntries => "conntrack_max_entries",
            Self::ConntrackLockoutDisable => "conntrack_lockout_disable",
            Self::ConntrackLockoutDuration => "conntrack_lockout_duration",
            Self::ConntrackLockoutThreshold => "conntrack_lockout_threshold",
            Self::ConntrackSweepThreshold => "conntrack_sweep_threshold",
            Self::Led => "led",
            Self::LedPower => "led_power",
            Self::Button => "button",
            Self::UsbMode => "usb_mode",
            Self::Lockout => "lockout",
            Self::BackupPassword => "backup_password",
            Self::BackupImage => "backup_image",
            Self::BackupReset => "backup_reset",
            Self::BackupCommit => "backup_commit",
        }
    }
}

/// System write operations.
pub(super) const OPS: &[&str] = &[
    Op::Hostname.name(),
    Op::Domainname.name(),
    Op::Description.name(),
    Op::Timezone.name(),
    Op::NtpServer.name(),
    Op::NtpMaster.name(),
    Op::NtpSyncPeriod.name(),
    Op::Reboot.name(),
    Op::FactoryReset.name(),
    Op::Caption.name(),
    Op::Cdn.name(),
    Op::Zram.name(),
    Op::Accelerator.name(),
    Op::ConntrackMaxEntries.name(),
    Op::ConntrackLockoutDisable.name(),
    Op::ConntrackLockoutDuration.name(),
    Op::ConntrackLockoutThreshold.name(),
    Op::ConntrackSweepThreshold.name(),
    Op::Led.name(),
    Op::LedPower.name(),
    Op::Button.name(),
    Op::UsbMode.name(),
    Op::Lockout.name(),
    Op::BackupPassword.name(),
    Op::BackupImage.name(),
    Op::BackupReset.name(),
    Op::BackupCommit.name(),
];

/// Arguments of `kcc_system_write`.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub(super) struct Input {
    /// Router profile id.
    host: String,
    /// Write operation.
    #[schemars(with = "String")]
    op: Op,
    /// Confirms a management or destructive operation.
    #[serde(default)]
    confirm: bool,
    /// New value: hostname, domain, description, timezone locality, NTP server, caption
    /// template (`default`, `hostname`, `hwid`, `product`), CDN mode (`auto`, `disable`,
    /// `non-local`), LED control, indicator power mode (`all`, `back`, `front`) or button
    /// handler.
    #[serde(default)]
    value: Option<String>,
    /// Enables `ntp_master`, or gives a USB setting the value on (`true`) or off.
    #[serde(default)]
    enabled: Option<bool>,
    /// NTP sync period in seconds.
    #[serde(default)]
    seconds: Option<u32>,
    /// The router profile id typed again to confirm `factory_reset` and `backup_commit`.
    #[serde(default)]
    confirm_name: Option<String>,
    /// The item a system option names: an accelerator engine (`hardware`, `software`), a
    /// LED, a button, a USB setting the router lists or a USB port; the service of `lockout`;
    /// the new file of `backup_image` (for example `Media0:/backup.bin`).
    #[serde(default)]
    name: Option<String>,
    /// The press of a button: `click`, `double-click` or `hold`.
    #[serde(default)]
    action: Option<String>,
    /// A zRAM size or a conntrack limit.
    #[serde(default)]
    count: Option<u32>,
    /// The failed sign-ins that lock a source out, for `lockout` (4 to 20; `ftp` 3 to 20,
    /// `vpn-server` 2 to 20).
    #[serde(default)]
    threshold: Option<u32>,
    /// The minutes a source stays locked out, for `lockout` (1 to 60; `vpn-server` 1 to 120).
    #[serde(default)]
    duration: Option<u32>,
    /// The minutes the failed sign-ins are counted over, for `lockout` (1 to 10; `vpn-server`
    /// 1 to 20).
    #[serde(default)]
    observation_window: Option<u32>,
    /// The backup password of `backup_password`; never returned or logged.
    #[serde(default)]
    #[schemars(with = "Option<String>")]
    secret: Option<SecretString>,
    /// Returns a system option to the router's default (removes it); refused for an
    /// operation that has no reset.
    #[serde(default)]
    reset: bool,
}

/// Runs one system write.
///
/// # Errors
///
/// Returns an `McpFailure` naming the refusal or failure to report to the client.
// NOT cancel-safe: transmitted work may precede verification or recovery cleanup.
pub(super) async fn write(server: &KccMcp, arguments: Value) -> Result<Value, McpFailure> {
    let input: Input = parse(arguments)?;
    if input.op.is_option() {
        return options::write(server, input).await;
    }
    let op = input.op.name();
    let opened = open(
        server,
        Area::System,
        (input.host.clone(), op, input.confirm),
    )
    .await?;
    let (_identity, router, ctx) = &opened;
    let value = || text(input.value.as_deref());
    let planned = match input.op {
        Op::Reboot => {
            let result = apply_registered(
                server,
                &opened,
                (Area::System, op, input.confirm, async |changes| {
                    system::reboot(changes, ctx).await.map_err(map_workflow)
                }),
            )
            .await?;
            let reply = json!({ "applied": true, "rebooting": true });
            return Ok(noting(reply, &result.audit));
        }
        Op::FactoryReset => {
            let typed = text(input.confirm_name.as_deref())?;
            system::confirm_factory_reset(router.as_str(), typed)
                .map_err(|_error| McpFailure::InvalidArguments)?;
            let result = apply_registered(
                server,
                &opened,
                (Area::System, op, input.confirm, async |changes| {
                    system::factory_reset(changes, ctx, router.as_str(), typed)
                        .await
                        .map_err(|error| map_workflow(error.into()))
                }),
            )
            .await?;
            let reply = json!({ "applied": true, "factory_reset": true });
            return Ok(noting(reply, &result.audit));
        }
        Op::BackupCommit => {
            let typed = text(input.confirm_name.as_deref())?;
            system::confirm_factory_reset(router.as_str(), typed)
                .map_err(|_error| McpFailure::InvalidArguments)?;
            let result = apply_registered(
                server,
                &opened,
                (Area::System, op, input.confirm, async |changes| {
                    backup::commit(changes, ctx, router.as_str(), typed)
                        .await
                        .map_err(|error| map_workflow(error.into()))
                }),
            )
            .await?;
            let reply = json!({ "applied": true, "restarting": true });
            return Ok(noting(reply, &result.audit));
        }
        Op::Hostname => system::plan_hostname(ctx, value()?),
        Op::Domainname => system::plan_domainname(ctx, value()?),
        Op::Description => system::plan_description(ctx, value()?),
        Op::Timezone => system::plan_timezone(ctx, value()?),
        Op::NtpServer => system::plan_ntp_server(ctx, value()?),
        Op::NtpMaster => system::plan_ntp_master(ctx, needed(input.enabled)?),
        Op::NtpSyncPeriod => system::plan_ntp_sync_period(ctx, needed(input.seconds)?),
        Op::Caption
        | Op::Cdn
        | Op::Zram
        | Op::Accelerator
        | Op::ConntrackMaxEntries
        | Op::ConntrackLockoutDisable
        | Op::ConntrackLockoutDuration
        | Op::ConntrackLockoutThreshold
        | Op::ConntrackSweepThreshold
        | Op::Led
        | Op::LedPower
        | Op::Button
        | Op::UsbMode
        | Op::Lockout
        | Op::BackupPassword
        | Op::BackupImage
        | Op::BackupReset => return Err(McpFailure::InvalidArguments),
    };
    let operation = planned.map_err(map_domain)?;
    let request = system::change_request(&operation).map_err(map_domain)?;
    let result = apply(
        server,
        &opened,
        (&operation, input.confirm, async |changes| {
            changes.apply(request).await.map_err(map_workflow)
        }),
    )
    .await?;
    Ok(applied(result.unsaved, &result.audit))
}
