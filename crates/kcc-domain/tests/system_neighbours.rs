//! A system option change is read back together with the lines of its family it must keep.
//!
//! A router that took a neighbour with the change fails the check of that neighbour, and only
//! of that neighbour. Every add, set and return to the default of a family is covered.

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

use kcc_domain::{
    ChangeOp,
    system::{
        buttons,
        conntrack::{self, Kind, Limit},
        indicators::{self, PowerShutdown},
        performance::{self, Engine},
        setting, usb,
    },
};
use kcc_testkit::model::Firmware;

use crate::support::{Fixture, PROFILES, TestResult};

/// Configures each line of `seed` on the router of `fixture`.
fn seed(fixture: &Fixture, lines: &[&str]) {
    for line in lines {
        assert!(fixture.handle().configure(line), "the fake took `{line}`");
    }
}

/// Applies `plan`, then makes the router drop the line `dropped`, and returns the fields of
/// the checks of `plan` that no longer hold.
async fn failing_after_dropping(
    fixture: &Fixture,
    plan: &ChangeOp,
    dropped: &str,
) -> TestResult<Vec<String>> {
    let mut changes = fixture.changes().await?;
    drop(changes.apply_cli(setting::request(plan)?).await?);
    assert!(
        fixture.handle().configure(dropped),
        "the fake took `{dropped}`"
    );
    let client = Arc::clone(&fixture.context().client);
    let mut failed = Vec::new();
    for spec in &plan.verify {
        if spec.check(&client).await.is_err() {
            failed.push(spec.field.clone());
        }
    }
    drop(changes);
    Ok(failed)
}

/// Changing a LED to a control reads back the other LEDs' lines, and so does the power mode.
#[tokio::test]
async fn a_led_change_must_leave_the_other_leds_configured() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn(firmware).await?;
        let router = fixture.context();
        seed(&fixture, &["system led FN_2 indicate UpdatesAvailable"]);

        let led = indicators::plan_led(router, "FN_1", "BackupWan").await?;
        let failed = failing_after_dropping(&fixture, &led, "no system led FN_2 indicate").await?;
        assert_eq!(failed, ["system led FN_2 indicate UpdatesAvailable"], "LED");

        seed(&fixture, &["system led FN_2 indicate UpdatesAvailable"]);
        let power = indicators::plan_power(router, PowerShutdown::Front).await?;
        let failed_2 =
            failing_after_dropping(&fixture, &power, "no system led FN_2 indicate").await?;
        assert_eq!(
            failed_2,
            ["system led FN_2 indicate UpdatesAvailable"],
            "power mode"
        );
        fixture.shutdown().await?;
    }
    Ok(())
}

/// Returning one LED to its default reads back the other LEDs and the power mode.
#[tokio::test]
async fn a_led_return_must_leave_the_other_leds_configured() -> TestResult {
    let fixture = Fixture::spawn(Firmware::V5_1).await?;
    let router = fixture.context();
    seed(
        &fixture,
        &[
            "system led FN_1 indicate BackupWan",
            "system led FN_2 indicate UpdatesAvailable",
            "system led power shutdown front",
        ],
    );

    let reset = indicators::plan_led_reset(router, "FN_1").await?;
    let failed = failing_after_dropping(&fixture, &reset, "no system led FN_2 indicate").await?;

    assert_eq!(failed, ["system led FN_2 indicate UpdatesAvailable"]);
    fixture.shutdown().await
}

/// Binding a press reads back the other presses, and removing one keeps them too.
#[tokio::test]
async fn a_button_change_must_leave_the_other_presses_configured() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn(firmware).await?;
        let router = fixture.context();
        seed(&fixture, &["system button FN1 on click do WifiToggle"]);

        let bind = buttons::plan_button(router, "FN1", "hold", "WpsStartMainAp").await?;
        let failed =
            failing_after_dropping(&fixture, &bind, "no system button FN1 on click").await?;
        assert_eq!(failed, ["system button FN1 on click do WifiToggle"], "bind");

        seed(&fixture, &["system button FN1 on click do WifiToggle"]);
        let removal = buttons::plan_button_removal(router, "FN1", "hold").await?;
        let failed_2 =
            failing_after_dropping(&fixture, &removal, "no system button FN1 on click").await?;
        assert_eq!(
            failed_2,
            ["system button FN1 on click do WifiToggle"],
            "removal"
        );
        fixture.shutdown().await?;
    }
    Ok(())
}

/// Switching one accelerator engine on reads back the other engine.
#[tokio::test]
async fn an_engine_switched_on_must_leave_the_other_engine_configured() -> TestResult {
    let fixture = Fixture::spawn(Firmware::V5_1).await?;
    seed(&fixture, &["ppe software"]);

    let plan = performance::plan_engine(fixture.context(), Engine::Hardware).await?;
    let failed = failing_after_dropping(&fixture, &plan, "no ppe software").await?;

    assert_eq!(failed, ["ppe software"]);
    fixture.shutdown().await
}

/// Setting a conntrack limit reads back the other limits, and returning one keeps them too.
#[tokio::test]
async fn a_conntrack_change_must_leave_the_other_limits_configured() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn(firmware).await?;
        let router = fixture.context();
        seed(&fixture, &["ip conntrack sweep threshold 2048"]);

        let set = conntrack::plan(router, Kind::LockoutDuration, Some(Limit::new(90)?)).await?;
        let failed =
            failing_after_dropping(&fixture, &set, "no ip conntrack sweep threshold").await?;
        assert_eq!(failed, ["ip conntrack sweep threshold 2048"], "set");

        seed(&fixture, &["ip conntrack sweep threshold 2048"]);
        let reset = conntrack::plan_reset(router, Kind::LockoutDuration).await?;
        let failed_2 =
            failing_after_dropping(&fixture, &reset, "no ip conntrack sweep threshold").await?;
        assert_eq!(failed_2, ["ip conntrack sweep threshold 2048"], "reset");
        fixture.shutdown().await?;
    }
    Ok(())
}

/// Changing or returning a USB setting reads back the router's other named settings.
#[tokio::test]
async fn a_usb_change_must_leave_the_other_named_settings_configured() -> TestResult {
    let fixture = Fixture::spawn(Firmware::V5_1).await?;
    let router = fixture.context();
    let name = usb::read(router)
        .await?
        .settings
        .first()
        .map(|row| row.name.clone())
        .ok_or("the fixture lists no USB setting")?;
    seed(&fixture, &["system set vm.synthetic_2 5"]);

    let set = usb::plan_mode(router, &name, true).await?;
    let failed = failing_after_dropping(&fixture, &set, "no system set vm.synthetic_2").await?;
    assert_eq!(failed, ["system set vm.synthetic_2 5"], "set");

    seed(&fixture, &["system set vm.synthetic_2 5"]);
    let reset = usb::plan_mode_reset(router, &name).await?;
    let failed_2 = failing_after_dropping(&fixture, &reset, "no system set vm.synthetic_2").await?;
    assert_eq!(failed_2, ["system set vm.synthetic_2 5"], "reset");
    fixture.shutdown().await
}
