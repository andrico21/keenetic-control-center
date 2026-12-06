//! A button handler that restarts or resets the router is destructive in every letter case
//! the catalog reads, and a name the router lists is accepted only in its own spelling.

#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    clippy::tests_outside_test_module,
    reason = "integration tests use assertions and a boxed error result"
)]

mod support;

use kcc_app::permissions::Permission;
use kcc_catalog::Risk;
use kcc_domain::{
    DomainError,
    system::{buttons, indicators},
};
use kcc_testkit::{
    FakeRouter,
    model::{Model, Profile},
};
use serde_json::json;

use crate::support::{Fixture, PROFILES, TestResult};

/// The letter cases of the two destructive handlers.
const DESTRUCTIVE: [&str; 8] = [
    "Reboot",
    "reboot",
    "REBOOT",
    "rEBOOT",
    "FactoryReset",
    "factoryreset",
    "FACTORYRESET",
    "fACTORYrESET",
];

/// The destructive handlers are told apart whatever their letter case, and no other handler
/// is destructive.
#[test]
fn a_handler_is_destructive_in_every_letter_case() {
    for handler in DESTRUCTIVE {
        assert!(buttons::destructive_handler(handler), "{handler}");
        assert_eq!(
            buttons::button_operation(handler),
            "button_destructive",
            "{handler}"
        );
    }
    for handler in ["WifiToggle", "Reboots", "Reboo", "wifitoggle", ""] {
        assert!(!buttons::destructive_handler(handler), "{handler}");
        assert_eq!(buttons::button_operation(handler), "button", "{handler}");
    }
}

/// A router that lists the destructive handlers in lower case and in upper case takes each
/// spelling as typed, and the plan of every spelling needs the destructive permission and risk.
#[tokio::test]
async fn binding_a_destructive_handler_in_any_letter_case_is_destructive() -> TestResult {
    let handler =
        json!({"protected": true, "short_description": "Synthetic.", "switch_related": false});
    let listed = DESTRUCTIVE
        .iter()
        .map(|name| ((*name).to_owned(), handler.clone()))
        .collect::<serde_json::Map<_, _>>();
    for firmware in PROFILES {
        let builder = FakeRouter::builder(Profile::new(Model::Kn1811, firmware)?)
            .show_fixture("button/handlers", json!({"handler": listed}));
        let fixture = Fixture::spawn_builder(builder, None).await?;

        for spelling in DESTRUCTIVE {
            let plan = buttons::plan_button(fixture.context(), "FN1", "hold", spelling).await?;
            assert_eq!(
                plan.permission,
                Permission::Destructive,
                "{spelling} {firmware}"
            );
            assert_eq!(plan.risk, Risk::Destructive, "{spelling} {firmware}");
        }
        fixture.shutdown().await?;
    }
    Ok(())
}

/// A case variant of a name the router lists is refused before anything is sent.
///
/// The LED, its control, the button, the press and the handler: a name the router does not
/// list at all is the catalog's to judge, and the listed spelling is accepted.
#[tokio::test]
async fn a_case_variant_of_a_listed_name_is_refused_unsent() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn(firmware).await?;
        let router = fixture.context();
        let before = fixture.handle().request_count();

        let refused = [
            indicators::plan_led(router, "fn_1", "BackupWan").await,
            indicators::plan_led(router, "FN_1", "backupwan").await,
            buttons::plan_button(router, "fn1", "hold", "WifiToggle").await,
            buttons::plan_button(router, "FN1", "HOLD", "WifiToggle").await,
            buttons::plan_button(router, "FN1", "hold", "wifitoggle").await,
            buttons::plan_button(router, "FN1", "hold", "reboot").await,
        ];

        for (index, answer) in refused.iter().enumerate() {
            assert!(
                matches!(answer, Err(DomainError::Validation { issues: _ })),
                "{index}: {answer:?}"
            );
        }
        let written = fixture
            .handle()
            .request_log()
            .iter()
            .skip(usize::try_from(before)?)
            .filter(|record| {
                record
                    .commands()
                    .flatten()
                    .any(|line| line.starts_with("system "))
            })
            .count();
        assert_eq!(written, 0, "no refused change was sent");
        drop(indicators::plan_led(router, "FN_1", "BackupWan").await?);
        drop(buttons::plan_button(router, "FN1", "hold", "WifiToggle").await?);
        fixture.shutdown().await?;
    }
    Ok(())
}
