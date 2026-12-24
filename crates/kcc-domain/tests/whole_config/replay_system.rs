//! (B) System, logging, services, KeenDNS, schedules, mesh and components, replayed on
//! the items of the configuration and with synthetic values.

use kcc_app::permissions::built_in_roles;
use kcc_domain::{
    DomainId, components,
    keendns::{
        self,
        access::{entry, options},
    },
    logging, schedules,
    services::{self, HttpSslSetting, ManagementListener},
    system,
};
use serde_json::Value;

use crate::{
    capture::TestResult,
    replay_mesh,
    replay_ops::{Outcomes, Replayed, go, keys, send_rci},
    replay_options::system_options,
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
        (
            "proxy_add",
            entry::plan_entry_add(
                router,
                &entry::EntrySpec::new(
                    "proxy-31".to_owned(),
                    entry::UpstreamTarget::new(
                        entry::UpstreamProtocol::Http,
                        "192.0.2.31".to_owned(),
                        8_080,
                    ),
                ),
            )
            .await,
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
    for entry in keendns::access::read_access(router)
        .await
        .unwrap_or_default()
    {
        let mut wanted = options::EntryOptions::new();
        wanted.ssl_redirect = Some(!entry.ssl_redirect);
        let changed = options::plan_entry_options(router, &entry.name, &wanted).await;
        go(
            fixture,
            out,
            (domain, "proxy_options"),
            changed.and_then(|planned_op| keendns::change_request(&planned_op)),
        )
        .await?;
        for mode in [
            keendns::access::AccessMode::None,
            keendns::access::AccessMode::Unrestricted,
            keendns::access::AccessMode::PasswordProtected,
        ] {
            let planned = keendns::access::plan_access(router, &entry.name, mode).await;
            go(
                fixture,
                out,
                (domain, "proxy_access"),
                planned.and_then(|planned_op| keendns::change_request(&planned_op)),
            )
            .await?;
        }
        let removed = keendns::access::plan_entry_removal(router, &entry.name).await;
        go(
            fixture,
            out,
            (domain, "proxy_remove"),
            removed.and_then(|planned_op| keendns::change_request(&planned_op)),
        )
        .await?;
    }
    Ok(())
}

/// A start action on every schedule of `rc`.
async fn schedule_actions(fixture: &Fixture, rc: &Value, out: &mut Outcomes) -> TestResult {
    let router = fixture.context();
    let action = schedules::ActionTime::new(schedules::ScheduleAction::Start, 0, 7, "1".parse()?);
    for name in keys(rc, "/schedule") {
        let planned = schedules::plan_action(router, &name, &action)
            .and_then(|planned_op| schedules::change_request(&planned_op));
        go(fixture, out, (DomainId::Schedules, "action"), planned).await?;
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
        (
            "auto_update",
            components::auto_update::plan_enabled(router, false),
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
    replay_mesh::mesh_ops(fixture, out).await?;
    components_ops(fixture, out).await
}
