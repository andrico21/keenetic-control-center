//! (B) System, logging, services, KeenDNS, schedules, mesh and components, replayed on
//! the items of the configuration and with synthetic values.

use kcc_app::permissions::built_in_roles;
use kcc_domain::{
    DomainError, DomainId, components, keendns, logging, mesh, schedules,
    services::{self, HttpSslSetting, ManagementListener},
    system::{
        self, buttons, caption,
        conntrack::{self, Kind, Limit},
        indicators::{self, PowerShutdown},
        performance::{self, CdnMode, Engine, ZramSize},
    },
};
use serde_json::Value;

use crate::{
    capture::TestResult,
    outcome,
    replay_ops::{Outcomes, Replayed, go, keys, send_rci},
    support::Fixture,
};

/// The system settings, each planned and sent as the Web form does.
async fn system_ops(fixture: &Fixture, out: &mut Outcomes) -> TestResult {
    let router = fixture.context();
    let domain = DomainId::System;
    let plans = [
        ("hostname", system::plan_hostname(router, "host-31")),
        (
            "domainname",
            system::plan_domainname(router, "example.invalid"),
        ),
        ("description", system::plan_description(router, "text-31")),
        ("timezone", system::plan_timezone(router, "Etc/UTC")),
        (
            "ntp_server",
            system::plan_ntp_server(router, "ntp-31.example.invalid"),
        ),
        ("ntp_master", system::plan_ntp_master(router, true)),
        (
            "ntp_sync_period",
            system::plan_ntp_sync_period(router, 3_600),
        ),
    ];
    for (op, planned) in plans {
        let outcome = send_rci(
            fixture,
            planned.and_then(|planned_op| system::change_request(&planned_op)),
        )
        .await?;
        out.push(Replayed::new(domain, op, outcome));
    }
    system_options(fixture, out).await
}

/// The system options (caption, CDN, zRAM, accelerator, conntrack limits, indicators,
/// buttons and USB), each planned and sent as the Web form does.
async fn system_options(fixture: &Fixture, out: &mut Outcomes) -> TestResult {
    let router = fixture.context();
    let domain = DomainId::System;
    let limit = Limit::new(4_096)?;
    let usb_name = system::usb::read(router)
        .await
        .ok()
        .and_then(|read| read.settings.first().map(|row| row.name.clone()))
        .unwrap_or_else(|| "usb.synthetic_3".to_owned());
    let plans = [
        (
            "caption",
            caption::plan(router, caption::Template::Hostname),
        ),
        ("cdn", performance::plan_cdn(router, CdnMode::Auto)),
        (
            "zram",
            performance::plan_zram(router, Some(ZramSize::new(50)?)),
        ),
        (
            "accelerator",
            performance::plan_engine(router, Engine::Hardware),
        ),
        (
            "conntrack_max_entries",
            conntrack::plan(router, Kind::MaxEntries, Some(limit)),
        ),
        (
            "conntrack_lockout_disable",
            conntrack::plan(router, Kind::LockoutDisable, None),
        ),
        (
            "conntrack_lockout_duration",
            conntrack::plan(router, Kind::LockoutDuration, Some(limit)),
        ),
        (
            "conntrack_lockout_threshold",
            conntrack::plan(router, Kind::LockoutThreshold, Some(limit)),
        ),
        (
            "conntrack_sweep_threshold",
            conntrack::plan(router, Kind::SweepThreshold, Some(limit)),
        ),
        ("led", indicators::plan_led(router, "FN_1", "BackupWan")),
        (
            "led_power",
            indicators::plan_power(router, PowerShutdown::Front),
        ),
        (
            "button",
            buttons::plan_button(router, "FN1", "click", "WifiToggle"),
        ),
        (
            "button_destructive",
            buttons::plan_button(router, "FN1", "hold", "Reboot"),
        ),
        (
            "usb_mode",
            system::usb::plan_mode(router, &usb_name, true).await,
        ),
    ];
    for (op, planned) in plans {
        go(
            fixture,
            out,
            (domain, op),
            planned.and_then(|planned_op| system::setting::request(&planned_op)),
        )
        .await?;
    }
    Ok(())
}

/// The logging settings, and the log clear with the administrator role's confirmation.
async fn logging_ops(fixture: &Fixture, out: &mut Outcomes) -> TestResult {
    let router = fixture.context();
    let domain = DomainId::Logging;
    let admin = built_in_roles()
        .into_iter()
        .find(|role| role.name == "admin")
        .ok_or("no built-in admin role")?;
    let plans = [
        (
            "server",
            logging::plan_server(router, "192.0.2.31", Some(514), true),
        ),
        (
            "server",
            logging::plan_server(router, "192.0.2.31", None, false),
        ),
        ("reduction", logging::plan_reduction(router, true)),
        ("suppress", logging::plan_suppress(router, "ident-31", true)),
        ("clear", logging::plan_clear(router, "home", &admin, true)),
    ];
    for (op, planned) in plans {
        go(
            fixture,
            out,
            (domain, op),
            planned.and_then(|planned_op| logging::change_request(&planned_op)),
        )
        .await?;
    }
    Ok(())
}

/// The management listeners' port, security level and TLS settings.
async fn services_more(fixture: &Fixture, out: &mut Outcomes) -> TestResult {
    let router = fixture.context();
    let domain = DomainId::Services;
    let level = services::SecurityLevel::Private;
    let mut plans = Vec::new();
    for listener in [
        ManagementListener::Http,
        ManagementListener::Ssh,
        ManagementListener::Telnet,
    ] {
        plans.push((
            "management_port",
            services::plan_port(router, listener, 8_080),
        ));
        plans.push((
            "management_security_level",
            services::plan_security_level(router, listener, level),
        ));
    }
    for setting in [
        HttpSslSetting::Enable(true),
        HttpSslSetting::Port(8_443),
        HttpSslSetting::Redirect(true),
        HttpSslSetting::AcmeGet,
    ] {
        plans.push(("http_ssl", services::plan_http_ssl(router, setting)));
    }
    for (op, planned) in plans {
        go(
            fixture,
            out,
            (domain, op),
            planned.and_then(|planned_op| services::change_request(&planned_op)),
        )
        .await?;
    }
    Ok(())
}

/// KeenDNS names, proxy and cloud security level on every name of the replay.
async fn keendns_ops(fixture: &Fixture, out: &mut Outcomes) -> TestResult {
    let router = fixture.context();
    let domain = DomainId::KeenDns;
    let plans = [
        (
            "book_name",
            keendns::plan_book_name(router, "name-31", "example.invalid"),
        ),
        (
            "drop_name",
            keendns::plan_drop_name(router, "name-31", "example.invalid"),
        ),
        ("proxy", keendns::plan_proxy(router, "proxy-31", true)),
        (
            "proxy_upstream",
            keendns::plan_proxy_upstream(router, "proxy-31", "http", "192.0.2.31", 8_080),
        ),
        (
            "cloud_security_level",
            keendns::plan_cloud_security_level(router, keendns::RemoteSecurityLevel::Private),
        ),
    ];
    for (op, planned) in plans {
        go(
            fixture,
            out,
            (domain, op),
            planned.and_then(|planned_op| keendns::change_request(&planned_op)),
        )
        .await?;
    }
    Ok(())
}

/// A start action on every schedule of `rc`.
async fn schedule_actions(fixture: &Fixture, rc: &Value, out: &mut Outcomes) -> TestResult {
    let router = fixture.context();
    let action = schedules::ActionTime::new(schedules::ScheduleAction::Start, 0, 7, 1);
    for name in keys(rc, "/schedule") {
        let planned = schedules::plan_action(router, &name, action)
            .and_then(|planned_op| schedules::change_request(&planned_op));
        go(fixture, out, (DomainId::Schedules, "action"), planned).await?;
    }
    Ok(())
}

/// Every mesh operation on every member of the mesh read.
async fn mesh_ops(fixture: &Fixture, out: &mut Outcomes) -> TestResult {
    let router = fixture.context();
    let domain = DomainId::Mesh;
    for member in mesh::read_members(router).await.unwrap_or_default() {
        let Some(id) = member.id.clone().or_else(|| member.mac.clone()) else {
            continue;
        };
        let plans = [
            ("acquire", mesh::plan_acquire(router, &id)),
            ("update_check", mesh::plan_update_check(router, &id)),
            ("update_start", mesh::plan_update_start(router, &id)),
        ];
        for (op, planned) in plans {
            go(
                fixture,
                out,
                (domain, op),
                planned.and_then(|planned_op| mesh::change_request(&planned_op)),
            )
            .await?;
        }
        let mut changes = fixture.changes().await?;
        let rebooted = mesh::reboot_member(&mut changes, router, &id, &id).await;
        drop(changes);
        let result = match rebooted {
            Ok(_done) => Ok(()),
            Err(mesh::RebootError::Domain(error)) => Err(error),
            Err(mesh::RebootError::Workflow(error)) => Err(error.into()),
            Err(_other) => Err(DomainError::ConfirmationRequired),
        };
        out.push(Replayed::new(domain, "member_reboot", outcome::of(&result)));
    }
    Ok(())
}

/// The components update settings, and an install and a removal of every listed component.
async fn components_ops(fixture: &Fixture, out: &mut Outcomes) -> TestResult {
    let router = fixture.context();
    let domain = DomainId::Components;
    let mut plans = vec![
        ("check_update", components::plan_check_update(router)),
        (
            "auto_update_channel",
            components::plan_auto_update_channel(router, "stable"),
        ),
        (
            "auto_update_schedule",
            components::plan_auto_update_schedule(router, "schedule-1"),
        ),
    ];
    for state in components::read_components(router)
        .await
        .unwrap_or_default()
    {
        if let Some(name) = state.name {
            plans.push((
                "install",
                components::plan_queue(router, components::QueueAction::Install, &name),
            ));
            plans.push((
                "remove",
                components::plan_queue(router, components::QueueAction::Remove, &name),
            ));
        }
    }
    for (op, planned) in plans {
        go(
            fixture,
            out,
            (domain, op),
            planned.and_then(|planned_op| components::change_request(&planned_op)),
        )
        .await?;
    }
    Ok(())
}

/// Every operation of this module.
pub(crate) async fn replay(fixture: &Fixture, rc: &Value, out: &mut Outcomes) -> TestResult {
    system_ops(fixture, out).await?;
    logging_ops(fixture, out).await?;
    services_more(fixture, out).await?;
    keendns_ops(fixture, out).await?;
    schedule_actions(fixture, rc, out).await?;
    mesh_ops(fixture, out).await?;
    components_ops(fixture, out).await
}
