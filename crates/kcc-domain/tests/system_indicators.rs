//! Indicators, buttons and USB options: the LED and button maps and the router's USB
//! settings in the shapes a real KN-1811 on 5.1.10 answers, and the changes and removals
//! that touch only the row they name.

#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    clippy::tests_outside_test_module,
    reason = "integration tests use assertions and a boxed error result"
)]

mod support;

use std::fs;

use kcc_app::permissions::Permission;
use kcc_catalog::Risk;
use kcc_domain::{
    DomainError,
    system::{
        buttons,
        indicators::{self, PowerShutdown},
        setting,
    },
};
use kcc_testkit::model::Firmware;
use serde_json::Value;

use crate::support::{Fixture, PROFILES, TestResult, served};

/// The real-shape fixture of the capture item `name`.
fn captured(name: &str) -> TestResult<Value> {
    let text = fs::read_to_string(format!(
        "{}/../kcc-testkit/fixtures/KN-1811/real-5.1.10/{name}.json",
        env!("CARGO_MANIFEST_DIR")
    ))?;
    Ok(serde_json::from_str(&text)?)
}

/// The captured LED and button maps decode: rows by LED and by press, controls and handlers
/// by name, and the power modes the hardware lists.
#[tokio::test]
async fn the_captured_led_and_button_maps_decode() -> TestResult {
    let (leds, controls, buttons, handlers) = (
        captured("show-led-bindings")?,
        captured("show-led-controls")?,
        captured("show-button-bindings")?,
        captured("show-button-handlers")?,
    );
    let (router, handle) = served(
        Firmware::V5_1,
        |builder| {
            builder
                .show_fixture("led/bindings", leds)
                .show_fixture("led/controls", controls)
                .show_fixture("button/bindings", buttons)
                .show_fixture("button/handlers", handlers)
        },
        "wb5-indicators",
    )
    .await?;
    let answer = indicators::read(&router).await;
    handle.shutdown().await?;
    let read = answer?;

    let first = read.leds.first().ok_or("no LED row")?;
    assert_eq!(first.led, "FN_1");
    assert_eq!(first.active_control.as_deref(), Some("SelectedWan"));
    assert_eq!(first.user_configurable, Some(true));
    assert_eq!(
        read.controls
            .iter()
            .map(|control| control.name.as_str())
            .collect::<Vec<_>>(),
        ["BackupWan", "SystemStatus"]
    );
    let press = read.buttons.get(1).ok_or("no button row")?;
    assert_eq!(
        (
            press.button.as_str(),
            press.action.as_str(),
            press.protected
        ),
        ("RESET", "hold", Some(true))
    );
    assert_eq!(
        read.handlers
            .iter()
            .map(|handler| handler.name.as_str())
            .collect::<Vec<_>>(),
        ["FactoryReset", "WifiToggle"]
    );
    assert_eq!(read.power_modes, ["all", "back", "front"]);
    Ok(())
}

/// A LED is pointed at a control and read back on its own row, then returned to its default
/// while the other LED stays; a LED with nothing of its own to remove is refused.
#[tokio::test]
async fn a_led_control_is_set_and_returned_without_touching_the_other_led() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn(firmware).await?;
        let router = fixture.context();
        let mut changes = fixture.changes().await?;
        assert!(matches!(
            indicators::plan_led_reset(router, "FN_1").await,
            Err(DomainError::ItemAbsent)
        ));

        for (led, control) in [("FN_1", "BackupWan"), ("FN_2", "SelectedSchedule")] {
            drop(
                changes
                    .apply_cli(setting::request(
                        &indicators::plan_led(router, led, control).await?,
                    )?)
                    .await?,
            );
        }
        let read = indicators::read(router).await?;
        let active = |name: &str| {
            read.leds
                .iter()
                .find(|row| row.led == name)
                .and_then(|row| row.active_control.clone())
        };
        assert_eq!(active("FN_1").as_deref(), Some("BackupWan"));
        assert_eq!(active("FN_2").as_deref(), Some("SelectedSchedule"));

        let reset = indicators::plan_led_reset(router, "FN_1").await?;
        drop(changes.apply_cli(setting::request(&reset)?).await?);
        let after = indicators::read(router).await?;
        let control_of = |name: &str| {
            after
                .leds
                .iter()
                .find(|row| row.led == name)
                .and_then(|row| row.active_control.clone())
        };
        assert_eq!(
            control_of("FN_1").as_deref(),
            Some("SelectedWan"),
            "default again"
        );
        assert_eq!(
            control_of("FN_2").as_deref(),
            Some("SelectedSchedule"),
            "the other stays"
        );
        drop(changes);
        fixture.shutdown().await?;
    }
    Ok(())
}

/// A LED or control the catalog does not list is refused before any request.
#[tokio::test]
async fn an_unlisted_led_is_refused_unsent() -> TestResult {
    let fixture = Fixture::spawn(Firmware::V5_1).await?;
    let before = fixture.handle().request_count();

    let refused = indicators::plan_led(fixture.context(), "SYS", "BackupWan").await;

    assert!(matches!(
        refused,
        Err(DomainError::Validation { issues: _ })
    ));
    assert_eq!(fixture.handle().request_count(), before);
    fixture.shutdown().await
}

/// The indicator power mode is set, read from the configuration, and returned to the
/// default.
#[tokio::test]
async fn the_indicator_power_mode_is_set_and_returned() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn(firmware).await?;
        let router = fixture.context();
        let mut changes = fixture.changes().await?;
        assert!(matches!(
            indicators::plan_power_reset(router).await,
            Err(DomainError::ItemAbsent)
        ));
        assert_eq!(indicators::read(router).await?.power, None);

        let set = indicators::plan_power(router, PowerShutdown::Front).await?;
        drop(changes.apply_cli(setting::request(&set)?).await?);
        assert!(
            fixture
                .handle()
                .running_config_text()
                .contains("system led power shutdown front")
        );
        assert_eq!(
            indicators::read(router).await?.power.as_deref(),
            Some("front")
        );

        let reset = indicators::plan_power_reset(router).await?;
        drop(changes.apply_cli(setting::request(&reset)?).await?);
        assert!(
            !fixture
                .handle()
                .running_config_text()
                .contains("system led power shutdown")
        );
        assert_eq!(indicators::read(router).await?.power, None);
        drop(changes);
        fixture.shutdown().await?;
    }
    Ok(())
}

/// A button press is bound and removed on its own row only; a handler that restarts or
/// resets the router needs the destructive permission and risk.
#[tokio::test]
async fn a_button_handler_is_bound_and_removed_by_its_own_press() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn(firmware).await?;
        let router = fixture.context();
        let mut changes = fixture.changes().await?;
        assert!(matches!(
            buttons::plan_button_removal(router, "FN1", "hold").await,
            Err(DomainError::ItemAbsent)
        ));

        for (button, action, handler) in [
            ("FN1", "hold", "WifiToggle"),
            ("FN1", "double-click", "WpsStartMainAp"),
        ] {
            drop(
                changes
                    .apply_cli(setting::request(
                        &buttons::plan_button(router, button, action, handler).await?,
                    )?)
                    .await?,
            );
        }
        let removal = buttons::plan_button_removal(router, "FN1", "hold").await?;
        drop(changes.apply_cli(setting::request(&removal)?).await?);

        let text = fixture.handle().running_config_text();
        assert!(!text.contains("system button FN1 on hold"), "{text}");
        assert!(text.contains("system button FN1 on double-click do WpsStartMainAp"));

        let risky = buttons::plan_button(router, "FN2", "click", "Reboot").await?;
        assert_eq!(risky.permission, Permission::Destructive);
        assert_eq!(risky.risk, Risk::Destructive);
        let plain = buttons::plan_button(router, "FN2", "click", "WifiToggle").await?;
        assert_eq!(plain.permission, Permission::Write);
        assert_eq!(buttons::button_operation("Reboot"), "button_destructive");
        assert_eq!(buttons::button_operation("WifiToggle"), "button");
        drop(changes);
        fixture.shutdown().await?;
    }
    Ok(())
}
