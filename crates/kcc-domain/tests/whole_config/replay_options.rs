//! (B) The system options (caption, CDN, zRAM, accelerator, conntrack limits, indicators,
//! buttons and USB), replayed on the items of the configuration and with synthetic values.

use kcc_domain::{
    DomainId,
    system::{
        self, buttons, caption,
        conntrack::{self, Kind, Limit},
        indicators::{self, PowerShutdown},
        lockout::{self, Policy, Service},
        performance::{self, CdnMode, Engine, ZramSize},
    },
};

use crate::{
    capture::TestResult,
    replay_ops::{Outcomes, go},
    support::Fixture,
};

/// The system options (caption, CDN, zRAM, accelerator, conntrack limits, indicators,
/// buttons and USB), each planned and sent as the Web form does.
pub(crate) async fn system_options(fixture: &Fixture, out: &mut Outcomes) -> TestResult {
    let router = fixture.context();
    let domain = DomainId::System;
    let limit = Limit::new(4_096)?;
    let usb_name = system::usb::read(router)
        .await
        .ok()
        .and_then(|read| read.settings.first().map(|row| row.name.clone()))
        .unwrap_or_else(|| "usb.synthetic_3".to_owned());
    let policy = Policy::new(5, 600, 300)?;
    let mut plans = Vec::new();
    for service in Service::ALL {
        plans.push((
            service.operation(),
            lockout::plan(router, service, policy).await,
        ));
    }
    plans.extend([
        (
            "caption",
            caption::plan(router, caption::Template::Hostname),
        ),
        ("cdn", performance::plan_cdn(router, CdnMode::Auto)),
        (
            "zram",
            performance::plan_zram(router, Some(ZramSize::new(50)?)).await,
        ),
        (
            "accelerator",
            performance::plan_engine(router, Engine::Hardware).await,
        ),
        (
            "conntrack_max_entries",
            conntrack::plan(router, Kind::MaxEntries, Some(limit)).await,
        ),
        (
            "conntrack_lockout_disable",
            conntrack::plan(router, Kind::LockoutDisable, None).await,
        ),
        (
            "conntrack_lockout_duration",
            conntrack::plan(router, Kind::LockoutDuration, Some(limit)).await,
        ),
        (
            "conntrack_lockout_threshold",
            conntrack::plan(router, Kind::LockoutThreshold, Some(limit)).await,
        ),
        (
            "conntrack_sweep_threshold",
            conntrack::plan(router, Kind::SweepThreshold, Some(limit)).await,
        ),
        (
            "led",
            indicators::plan_led(router, "FN_1", "BackupWan").await,
        ),
        (
            "led_power",
            indicators::plan_power(router, PowerShutdown::Front).await,
        ),
        (
            "button",
            buttons::plan_button(router, "FN1", "click", "WifiToggle").await,
        ),
        (
            "button_destructive",
            buttons::plan_button(router, "FN1", "hold", "Reboot").await,
        ),
        (
            "usb_mode",
            system::usb::plan_mode(router, &usb_name, true).await,
        ),
    ]);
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
