//! A router that acknowledges a system option line and keeps the old state fails the
//! read-back of every add and set plan: no check of a plan is already true before the change.

#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    clippy::tests_outside_test_module,
    reason = "integration tests use assertions and a boxed error result"
)]

extern crate alloc;

mod support;

use alloc::sync::Arc;

use kcc_app::workflow::WorkflowError;
use kcc_domain::{
    ChangeOp,
    interfaces::port_link::{self, Duplex, Setting, Speed},
    system::{
        buttons, caption,
        conntrack::{self, Kind, Limit},
        indicators::{self, PowerShutdown},
        performance::{self, CdnMode, Engine, ZramSize},
        setting, usb,
    },
};
use kcc_rci::ObjectName;
use kcc_testkit::{FaultInjection, model::Firmware};

use crate::support::{Fixture, PROFILES, TestResult};

/// The router acknowledges the line of `plan` and changes nothing: the change must fail its
/// read-back.
async fn is_caught(fixture: &Fixture, plan: &ChangeOp) -> TestResult<bool> {
    let mut changes = fixture.changes().await?;
    let result = changes.apply_cli(setting::request(plan)?).await;
    drop(changes);
    Ok(matches!(
        result,
        Err(WorkflowError::VerificationFailed { field: _ })
    ))
}

/// A KN-1811 on `firmware` that ignores every parser line, holding the old values of the
/// options.
async fn holding_old_values(firmware: Firmware) -> TestResult<Fixture> {
    let fixture = Fixture::spawn_with_faults(
        firmware,
        FaultInjection::default().silent_noop_path("parse"),
    )
    .await?;
    for line in [
        "system caption hostname",
        "cloud webui cdn disable",
        "system zram 500",
        "ip conntrack max-entries 8192",
        "system led FN_1 indicate SelectedWan",
        "system led power shutdown all",
        "system button FN1 on hold do WifiToggle",
        "system set usb.synthetic_3 0",
        "interface GigabitEthernet0/0 speed 10",
        "interface GigabitEthernet0/0 duplex half",
    ] {
        assert!(fixture.handle().configure(line), "the fake took `{line}`");
    }
    Ok(fixture)
}

/// An unsized `system zram` is satisfied by any longer line that begins with the same words.
///
/// The sized line that was configured must also be gone: without it a router that ignored
/// the line would read back fine.
#[tokio::test]
async fn an_unsized_zram_line_fails_while_the_sized_line_is_still_configured() -> TestResult {
    for firmware in PROFILES {
        let fixture = holding_old_values(firmware).await?;

        let plan = performance::plan_zram(fixture.context(), None).await?;

        assert!(is_caught(&fixture, &plan).await?, "{firmware}");
        fixture.shutdown().await?;
    }
    Ok(())
}

/// Every other add and set plan of the system options fails its read-back on a router that
/// keeps the old value.
#[tokio::test]
async fn every_set_plan_fails_its_read_back_on_a_router_that_keeps_the_old_value() -> TestResult {
    let fixture = holding_old_values(Firmware::V5_1).await?;
    let router = fixture.context();
    let usb_name = usb::read(router)
        .await?
        .settings
        .first()
        .map(|row| row.name.clone())
        .ok_or("the fixture lists no USB setting")?;
    let limit = Limit::new(12_000)?;
    let plans = [
        (
            "caption",
            caption::plan(router, caption::Template::Product)?,
        ),
        ("cdn", performance::plan_cdn(router, CdnMode::NonLocal)?),
        (
            "sized zram",
            performance::plan_zram(router, Some(ZramSize::new(64)?)).await?,
        ),
        (
            "accelerator",
            performance::plan_engine(router, Engine::Hardware).await?,
        ),
        (
            "conntrack",
            conntrack::plan(router, Kind::MaxEntries, Some(limit)).await?,
        ),
        (
            "led",
            indicators::plan_led(router, "FN_1", "BackupWan").await?,
        ),
        (
            "power mode",
            indicators::plan_power(router, PowerShutdown::Front).await?,
        ),
        (
            "button",
            buttons::plan_button(router, "FN1", "hold", "WpsStartMainAp").await?,
        ),
        ("usb", usb::plan_mode(router, &usb_name, true).await?),
    ];
    for (what, plan) in &plans {
        assert!(is_caught(&fixture, plan).await?, "{what}");
    }

    let port = ObjectName::try_from("GigabitEthernet0/0".to_owned())?;
    for (what, setting) in [
        ("speed", Setting::Speed(Speed::Mbit100)),
        ("duplex", Setting::Duplex(Duplex::Full)),
    ] {
        let plan = port_link::plan(router, &port, setting).await?;
        let mut changes = fixture.changes().await?;
        let result = changes.apply_cli(port_link::request(&port, &plan)?).await;
        drop(changes);
        assert!(
            matches!(result, Err(WorkflowError::VerificationFailed { field: _ })),
            "{what}"
        );
    }
    fixture.shutdown().await
}

/// The running configuration of a router whose port `GigabitEthernet0/0` holds `lines`.
fn port_text(lines: [&str; 2]) -> String {
    format!(
        "interface GigabitEthernet0/0\n {}\n {}\n!\n",
        lines[0], lines[1]
    )
}

/// A longer line of the same port setting (`flowcontrol on send`, `link-group 3`) is a
/// different state that the written line satisfies by prefix: it must be gone afterwards.
#[tokio::test]
async fn a_port_line_that_stays_longer_than_the_written_one_fails_the_read_back() -> TestResult {
    for firmware in PROFILES {
        let faults = FaultInjection::default()
            .silent_noop_path("parse")
            .config_answers_text(
                "running-config.txt",
                port_text(["flowcontrol on send", "switchport link-group 3"]),
            );
        let fixture = Fixture::spawn_with_faults(firmware, faults).await?;
        let name = ObjectName::try_from("GigabitEthernet0/0".to_owned())?;
        for setting in [Setting::FlowControl, Setting::Aggregation] {
            let plan = port_link::plan(fixture.context(), &name, setting).await?;

            assert!(
                is_caught(&fixture, &plan).await?,
                "{setting:?} ({firmware})"
            );
        }
        fixture.shutdown().await?;
    }
    Ok(())
}

/// The running configuration of a router whose port `GigabitEthernet0/0` holds `target` and
/// whose neighbour `GigabitEthernet0/1` holds `neighbour`.
fn two_ports(target: [&str; 2], neighbour: [&str; 2]) -> String {
    format!(
        "{}{}",
        port_text(target),
        port_text(neighbour).replace("GigabitEthernet0/0", "GigabitEthernet0/1")
    )
}

/// A router that replaced the longer line of the written setting passes the same read-back,
/// while the longer lines of the other setting of that port and of a neighbour port stay.
#[tokio::test]
async fn a_port_line_replaced_by_the_written_one_reads_back() -> TestResult {
    let neighbour = ["flowcontrol on send", "switchport link-group 3"];
    for firmware in PROFILES {
        let before = Fixture::spawn_with_faults(
            firmware,
            FaultInjection::default().config_answers_text(
                "running-config.txt",
                two_ports(
                    ["flowcontrol on send", "switchport link-group 3"],
                    neighbour,
                ),
            ),
        )
        .await?;
        let name = ObjectName::try_from("GigabitEthernet0/0".to_owned())?;
        for (setting, replaced) in [
            (
                Setting::FlowControl,
                ["flowcontrol on", "switchport link-group 3"],
            ),
            (
                Setting::Aggregation,
                ["flowcontrol on send", "switchport link-group"],
            ),
        ] {
            let after = Fixture::spawn_with_faults(
                firmware,
                FaultInjection::default()
                    .config_answers_text("running-config.txt", two_ports(replaced, neighbour)),
            )
            .await?;
            let client = Arc::clone(&after.context().client);
            let plan = port_link::plan(before.context(), &name, setting).await?;

            for spec in &plan.verify {
                spec.check(&client).await?;
            }
            after.shutdown().await?;
        }
        before.shutdown().await?;
    }
    Ok(())
}
