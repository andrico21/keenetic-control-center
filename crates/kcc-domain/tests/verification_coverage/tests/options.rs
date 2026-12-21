//! Real planner inputs of the system option operations for the registry guard.

use kcc_app::workflow::ChangeSet;
use kcc_domain::{
    RouterCtx, interfaces,
    interfaces::port_link::{self, Duplex, Setting, Speed},
    storage::{backup_image, path::FilePath},
    system::{
        backup, buttons, caption,
        conntrack::{self, Kind, Limit},
        indicators::{self, PowerShutdown},
        lockout::{self, Policy, Service},
        performance::{self, CdnMode, Engine, ZramSize},
        setting, usb,
    },
};
use secrecy::{ExposeSecret as _, SecretString};

use crate::{
    support::{Fixture, TestResult, administrator},
    tests::checked,
};

/// A backup password built at run time.
fn coverage_password() -> SecretString {
    SecretString::from(format!("coverage{}pass", 67))
}

/// Whether the system descriptor's write `op` is a system option operation.
pub(super) fn covers(op: &str) -> bool {
    !matches!(
        op,
        "hostname"
            | "domainname"
            | "description"
            | "timezone"
            | "ntp_server"
            | "ntp_master"
            | "ntp_sync_period"
            | "reboot"
            | "factory_reset"
    )
}

/// Plans the option operation `op` with the real planner and hands its request to the
/// verification guard, which refuses a request without a read-back.
pub(super) async fn check(fixture: &Fixture, op: &str) -> TestResult {
    let router = fixture.context();
    let plan = match op {
        "caption" => caption::plan(router, caption::Template::Hostname)?,
        "cdn" => performance::plan_cdn(router, CdnMode::Disable)?,
        "zram" => performance::plan_zram(router, Some(ZramSize::new(50)?)).await?,
        "accelerator" => performance::plan_engine(router, Engine::Hardware).await?,
        "conntrack_max_entries" => {
            conntrack::plan(router, Kind::MaxEntries, Some(Limit::new(4_096)?)).await?
        }
        "conntrack_lockout_disable" => conntrack::plan(router, Kind::LockoutDisable, None).await?,
        "conntrack_lockout_duration" => {
            conntrack::plan(router, Kind::LockoutDuration, Some(Limit::new(60)?)).await?
        }
        "conntrack_lockout_threshold" => {
            conntrack::plan(router, Kind::LockoutThreshold, Some(Limit::new(200)?)).await?
        }
        "conntrack_sweep_threshold" => {
            conntrack::plan(router, Kind::SweepThreshold, Some(Limit::new(2_048)?)).await?
        }
        "led" => indicators::plan_led(router, "FN_1", "BackupWan").await?,
        "led_power" => indicators::plan_power(router, PowerShutdown::Front).await?,
        "button" => buttons::plan_button(router, "FN1", "click", "WifiToggle").await?,
        "button_destructive" => buttons::plan_button(router, "FN1", "hold", "Reboot").await?,
        "usb_mode" => {
            let name = usb::read(router)
                .await?
                .settings
                .first()
                .map(|row| row.name.clone())
                .ok_or("the fixture lists no USB setting")?;
            usb::plan_mode(router, &name, true).await?
        }
        "lockout_http" | "lockout_ssh" | "lockout_telnet" | "lockout_ftp"
        | "lockout_vpn_server" => {
            let service = Service::of_operation(op).ok_or("a lockout operation of no service")?;
            lockout::plan(router, service, Policy::new(5, 600, 300)?).await?
        }
        "backup_password" => backup::plan_password(router, coverage_password()).await?,
        "backup_image" => {
            assert!(fixture.handle().configure(&format!(
                "system backup password set {}",
                coverage_password().expose_secret()
            )));
            let target = FilePath::parse("Media0:/coverage.bin")?;
            let plan = backup_image::plan(router, "router", &administrator(), &target).await?;
            checked(backup_image::change_request(&plan)?)?;
            return Ok(());
        }
        "backup_reset" => {
            fixture.handle().restore_backup("RESTORED");
            backup::plan_reset(router).await?
        }
        _ => return Err("uncovered system option operation".into()),
    };
    assert!(
        !plan.verify.is_empty(),
        "{op}: the planner lost its read-back"
    );
    checked(setting::request(&plan)?)
}

/// Plans the link setting `op` of a port with the real planner and applies it to a router
/// that acknowledges the line and keeps the old state: the change must not read back.
pub(super) async fn port(changes: &mut ChangeSet, router: &RouterCtx, op: &str) -> TestResult {
    let port = "GigabitEthernet0/0".parse()?;
    let plan = match op {
        "speed" => port_link::plan(router, &port, Setting::Speed(Speed::Mbit100)).await?,
        "duplex" => port_link::plan(router, &port, Setting::Duplex(Duplex::Full)).await?,
        "flowcontrol" => port_link::plan(router, &port, Setting::FlowControl).await?,
        "link_group" => port_link::plan(router, &port, Setting::Aggregation).await?,
        _ => return Err("uncovered interface operation".into()),
    };
    assert!(
        !plan.verify.is_empty(),
        "port link planner lost verification"
    );
    let result = interfaces::apply(changes, &port, &plan).await;
    assert!(result.is_err(), "port link no-op escaped verification");
    Ok(())
}
