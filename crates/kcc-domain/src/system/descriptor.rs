//! System operation inventory.

use kcc_app::permissions::Permission;
use kcc_catalog::Risk;

use crate::{OperationDescriptor, descriptor};

/// System read inventory.
pub(super) const READS: &[OperationDescriptor] = &[
    descriptor::read("version", "show version"),
    descriptor::read("system", "show system"),
    descriptor::read("clock_date", "show clock date"),
    descriptor::read("ntp_status", "show ntp status"),
    descriptor::read("system_mode", "show system mode"),
];

/// System write inventory.
pub(super) const WRITES: &[OperationDescriptor] = &[
    descriptor::operation(
        "hostname",
        "system hostname",
        Risk::Write,
        Permission::Write,
    ),
    descriptor::operation(
        "domainname",
        "system domainname",
        Risk::Write,
        Permission::Write,
    ),
    descriptor::operation(
        "description",
        "system description",
        Risk::Write,
        Permission::Write,
    ),
    descriptor::operation(
        "timezone",
        "system clock timezone",
        Risk::Write,
        Permission::Write,
    ),
    descriptor::operation("ntp_server", "ntp server", Risk::Write, Permission::Write),
    descriptor::operation("ntp_master", "ntp master", Risk::Write, Permission::Write),
    descriptor::operation(
        "ntp_sync_period",
        "ntp sync-period",
        Risk::Write,
        Permission::Write,
    ),
    descriptor::write("caption", "system caption"),
    descriptor::write("cdn", "cloud webui cdn"),
    descriptor::write("zram", "system zram"),
    descriptor::write("accelerator", "ppe"),
    descriptor::write("conntrack_max_entries", "ip conntrack max-entries"),
    descriptor::write("conntrack_lockout_disable", "ip conntrack lockout disable"),
    descriptor::write(
        "conntrack_lockout_duration",
        "ip conntrack lockout duration",
    ),
    descriptor::write(
        "conntrack_lockout_threshold",
        "ip conntrack lockout threshold public",
    ),
    descriptor::write("conntrack_sweep_threshold", "ip conntrack sweep threshold"),
    descriptor::write("led", "system led"),
    descriptor::write("led_power", "system led power shutdown"),
    descriptor::write("button", "system button"),
    descriptor::operation(
        "button_destructive",
        "system button",
        Risk::Destructive,
        Permission::Destructive,
    ),
    descriptor::by_risk("usb_mode", "system set", Risk::Management),
    descriptor::by_risk("lockout_http", "ip http lockout-policy", Risk::Management),
    descriptor::by_risk("lockout_ssh", "ip ssh lockout-policy", Risk::Management),
    descriptor::by_risk(
        "lockout_telnet",
        "ip telnet lockout-policy",
        Risk::Management,
    ),
    descriptor::by_risk("lockout_ftp", "ip ftp lockout-policy", Risk::Management),
    descriptor::by_risk(
        "lockout_vpn_server",
        "vpn-server lockout-policy",
        Risk::Management,
    ),
    descriptor::write("backup_password", "system backup password set"),
    descriptor::write("backup_image", "show system backup status"),
    descriptor::operation(
        "backup_reset",
        "system backup reset",
        Risk::Destructive,
        Permission::Destructive,
    ),
    descriptor::operation(
        "backup_commit",
        "system backup commit",
        Risk::Destructive,
        Permission::Destructive,
    ),
    descriptor::operation(
        "reboot",
        "system reboot",
        Risk::Destructive,
        Permission::Destructive,
    ),
    descriptor::operation(
        "factory_reset",
        "system configuration factory-reset",
        Risk::Destructive,
        Permission::Destructive,
    ),
];
