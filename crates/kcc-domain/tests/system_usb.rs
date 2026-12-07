//! The router's USB settings: the rows that name USB, and a change or a return to the
//! default only by a name the router lists.

#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    clippy::tests_outside_test_module,
    reason = "integration tests use assertions and a boxed error result"
)]

mod support;

use std::fs;

use kcc_catalog::Risk;
use kcc_domain::{
    DomainError,
    system::{setting, usb},
};
use kcc_testkit::model::Firmware;
use serde_json::{Value, json};

use crate::support::{Fixture, PROFILES, TestResult, served};

/// The real-shape fixture of the capture item `name`.
fn captured(name: &str) -> TestResult<Value> {
    let text = fs::read_to_string(format!(
        "{}/../kcc-testkit/fixtures/KN-1811/real-5.1.10/{name}.json",
        env!("CARGO_MANIFEST_DIR")
    ))?;
    Ok(serde_json::from_str(&text)?)
}

/// The member `key` of a real-shape `show rc` fixture's root `node`.
fn rc(name: &str, node: &str) -> TestResult<Value> {
    captured(name)?
        .get(node)
        .cloned()
        .ok_or_else(|| format!("{name} has no {node}").into())
}

/// The router's USB settings keep only the rows that name USB, and the ports it lists.
#[tokio::test]
async fn the_usb_options_keep_only_the_settings_that_name_usb() -> TestResult {
    let (named, ports) = (
        rc("show-rc-system-set", "system")?,
        rc("show-rc-system-usb", "system")?,
    );
    let mut system = named;
    if let (Some(members), Some(found)) = (system.as_object_mut(), ports.as_object()) {
        members.extend(found.clone());
    }
    let (router, handle) = served(
        Firmware::V5_1,
        |builder| builder.rc_fixture("/system", system),
        "wb5-usb",
    )
    .await?;
    let answer = usb::read(&router).await;
    handle.shutdown().await?;
    let read = answer?;

    assert_eq!(
        read.settings
            .iter()
            .map(|row| (row.name.as_str(), row.value.as_deref()))
            .collect::<Vec<_>>(),
        [("usb.synthetic_3", Some("0"))]
    );
    assert_eq!(read.ports, ["1", "2"]);
    Ok(())
}

/// A USB setting the router lists is switched and returned by its own name.
///
/// An unlisted name, a name that does not mention USB and a value that is not 0 or 1 are
/// refused unsent, and a change is a management change.
#[tokio::test]
async fn a_usb_setting_is_changed_only_by_a_name_the_router_lists() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn(firmware).await?;
        let router = fixture.context();
        let mut changes = fixture.changes().await?;
        let name = usb::read(router)
            .await?
            .settings
            .first()
            .map(|row| row.name.clone())
            .ok_or("the fixture lists no USB setting")?;
        assert!(matches!(
            usb::plan_mode_reset(router, &name).await,
            Err(DomainError::ItemAbsent)
        ));

        let on = usb::plan_mode(router, &name, true).await?;
        assert_eq!(on.risk, Risk::Management);
        drop(changes.apply_cli(setting::request(&on)?).await?);
        assert!(
            fixture
                .handle()
                .running_config_text()
                .contains(&format!("system set {name} 1"))
        );
        let reset = usb::plan_mode_reset(router, &name).await?;
        assert_eq!(
            reset.risk,
            Risk::Management,
            "a return to the default is a management change too ({firmware})"
        );
        drop(changes.apply_cli(setting::request(&reset)?).await?);
        assert!(
            !fixture
                .handle()
                .running_config_text()
                .contains(&format!("system set {name}"))
        );

        let before = fixture.handle().request_count();
        for refused in ["vm.synthetic_2", "usb.unlisted", "usb bad"] {
            assert!(
                usb::plan_mode(router, refused, true).await.is_err(),
                "{refused}"
            );
        }
        assert_eq!(
            fixture
                .handle()
                .request_log()
                .iter()
                .skip(usize::try_from(before)?)
                .filter(|record| record
                    .command()
                    .is_some_and(|line| line.starts_with("system set")))
                .count(),
            0,
            "no refused change was sent"
        );
        drop(changes);
        fixture.shutdown().await?;
    }
    Ok(())
}

/// A USB setting whose value is neither `0` nor `1` is not the router's switch: it is neither
/// changed nor returned to the default, even when it is configured.
#[tokio::test]
async fn a_usb_setting_with_another_value_is_not_changed() -> TestResult {
    let (router, handle) = served(
        Firmware::V5_1,
        |builder| {
            builder.rc_fixture(
                "/system",
                json!({"set": {"usb.synthetic_9": {"value": "5"}}}),
            )
        },
        "wb5-usb-other",
    )
    .await?;
    assert!(handle.configure("system set usb.synthetic_9 5"));
    let before = handle.request_count();

    let change = usb::plan_mode(&router, "usb.synthetic_9", true).await;
    let reset = usb::plan_mode_reset(&router, "usb.synthetic_9").await;

    let commands = handle
        .request_log()
        .iter()
        .skip(usize::try_from(before)?)
        .filter(|record| record.command().is_some())
        .count();
    handle.shutdown().await?;
    assert!(matches!(change, Err(DomainError::ItemAbsent)), "{change:?}");
    assert!(matches!(reset, Err(DomainError::ItemAbsent)), "{reset:?}");
    assert_eq!(commands, 0, "nothing was sent");
    Ok(())
}
