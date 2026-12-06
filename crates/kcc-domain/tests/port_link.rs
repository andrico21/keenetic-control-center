//! Ethernet port link settings: speed, duplex, flow control and link aggregation. A change
//! names one port, is read back from that port's own line, and leaves every other port's
//! settings configured.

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

use kcc_catalog::Risk;
use kcc_domain::{
    DomainError, interfaces,
    interfaces::port_link::{self, Duplex, Kind, Setting, Speed},
};
use kcc_rci::ObjectName;
use kcc_testkit::model::Firmware;
use serde_json::Value;

use crate::support::{Fixture, PROFILES, TestResult};

/// The Ethernet port `name`.
fn port(name: &str) -> TestResult<ObjectName> {
    Ok(ObjectName::try_from(name.to_owned())?)
}

/// A speed change sends only the line of the port it names, reads it back from that line and
/// updates only that port in `show interface`.
#[tokio::test]
async fn a_port_speed_change_names_only_that_port() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn(firmware).await?;
        let router = fixture.context();
        let (first, second) = (port("GigabitEthernet0/0")?, port("GigabitEthernet0/1")?);
        let mut changes = fixture.changes().await?;

        let plan = port_link::plan(router, &first, Setting::Speed(Speed::Mbit100)).await?;
        let request = port_link::request(&first, &plan)?;
        assert_eq!(
            plan.verify
                .iter()
                .map(|spec| spec.expected.to_string())
                .collect::<Vec<_>>(),
            [r#"["interface","GigabitEthernet0/0","speed","100"]"#],
            "the read-back is the named port's own line ({firmware})"
        );
        drop(changes.apply_cli(request).await?);

        let sent: Vec<String> = fixture
            .handle()
            .request_log()
            .iter()
            .filter_map(|record| record.command().map(str::to_owned))
            .filter(|command| command.contains("speed"))
            .collect();
        assert_eq!(
            sent,
            ["interface GigabitEthernet0/0 speed 100"],
            "{firmware}"
        );
        let shown = interfaces::read_interface(router, &first).await?;
        assert_eq!(
            shown.extra.get("speed").and_then(Value::as_str),
            Some("100")
        );
        let other = interfaces::read_interface(router, &second).await?;
        assert!(
            !other.extra.contains_key("speed"),
            "the neighbour port stays ({firmware})"
        );
        drop(changes);
        fixture.shutdown().await?;
    }
    Ok(())
}

/// The plan of a port names the other ports' link settings that must still be configured
/// afterwards, so a router that changed a neighbour is caught by the read-back.
#[tokio::test]
async fn the_other_ports_link_settings_must_stay_configured() -> TestResult {
    let fixture = Fixture::spawn(Firmware::V5_1).await?;
    let router = fixture.context();
    let (first, second) = (port("GigabitEthernet0/0")?, port("GigabitEthernet0/1")?);
    let mut changes = fixture.changes().await?;
    let neighbour = port_link::plan(router, &second, Setting::Duplex(Duplex::Full)).await?;
    drop(
        changes
            .apply_cli(port_link::request(&second, &neighbour)?)
            .await?,
    );

    let plan = port_link::plan(router, &first, Setting::Speed(Speed::Mbit10)).await?;
    let fields: Vec<&str> = plan.verify.iter().map(|spec| spec.field.as_str()).collect();
    assert_eq!(
        fields,
        [
            "interface speed",
            "interface GigabitEthernet0/1 duplex full"
        ]
    );
    drop(
        changes
            .apply_cli(port_link::request(&first, &plan)?)
            .await?,
    );

    // The router also dropped the neighbour's duplex: its check, and only its check, fails.
    assert!(
        fixture
            .handle()
            .configure("no interface GigabitEthernet0/1 duplex")
    );
    let client = Arc::clone(&router.client);
    let mut failed = Vec::new();
    for spec in &plan.verify {
        if spec.check(&client).await.is_err() {
            failed.push(spec.field.clone());
        }
    }
    assert_eq!(failed, ["interface GigabitEthernet0/1 duplex full"]);
    drop(changes);
    fixture.shutdown().await
}

/// Flow control and link aggregation are set on a port, read back from the port's row and
/// returned to the default.
///
/// A second return is refused; a name that is no port, and a port that cannot join a group,
/// are refused before anything is sent.
#[tokio::test]
async fn flow_control_and_aggregation_are_set_and_returned() -> TestResult {
    let fixture = Fixture::spawn(Firmware::V5_1).await?;
    let router = fixture.context();
    let first = port("GigabitEthernet0/0")?;
    let mut changes = fixture.changes().await?;
    assert!(matches!(
        port_link::plan_reset(router, &first, Kind::Aggregation).await,
        Err(DomainError::ItemAbsent)
    ));

    for setting in [Setting::FlowControl, Setting::Aggregation] {
        let plan = port_link::plan(router, &first, setting).await?;
        drop(
            changes
                .apply_cli(port_link::request(&first, &plan)?)
                .await?,
        );
    }
    let shown = interfaces::read_interface(router, &first).await?;
    assert_eq!(
        shown
            .extra
            .get("link-group")
            .and_then(|group| group.get("enabled"))
            .and_then(Value::as_bool),
        Some(true)
    );

    let reset = port_link::plan_reset(router, &first, Kind::Aggregation).await?;
    drop(
        changes
            .apply_cli(port_link::request(&first, &reset)?)
            .await?,
    );
    let text = fixture.handle().running_config_text();
    assert!(!text.contains("link-group"), "{text}");
    assert!(
        text.contains("flowcontrol on"),
        "the other setting stays: {text}"
    );

    let before = fixture.handle().request_count();
    for name in ["Bridge0", "GigabitEthernet0/4"] {
        let refused = port_link::plan(router, &port(name)?, Setting::Aggregation).await;
        assert!(
            matches!(refused, Err(DomainError::Validation { issues: _ })),
            "{name}: {refused:?}"
        );
    }
    let not_a_port = port_link::plan(router, &port("Bridge0")?, Setting::Speed(Speed::Auto)).await;
    assert!(
        matches!(not_a_port, Err(DomainError::Validation { issues: _ })),
        "a link setting belongs to an Ethernet port: {not_a_port:?}"
    );
    let commands = fixture
        .handle()
        .request_log()
        .iter()
        .skip(usize::try_from(before)?)
        .filter(|record| record.command().is_some())
        .count();
    assert_eq!(commands, 0, "no refused change was sent");
    drop(changes);
    fixture.shutdown().await
}

/// A link change on a router that cannot tell which port carries kcc's own connection is a
/// management change: it fails closed.
#[tokio::test]
async fn a_link_change_fails_closed_when_the_management_port_is_unknown() -> TestResult {
    let unreached = Fixture::spawn_unreached(Firmware::V5_1).await?;
    let name = port("GigabitEthernet0/0")?;

    let plan = port_link::plan(unreached.context(), &name, Setting::Speed(Speed::Auto)).await?;

    assert_eq!(plan.risk, Risk::Management);
    unreached.shutdown().await
}
