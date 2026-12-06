//! The options of a radio: read from the configuration, planned, sent as their line and
//! read back from the running configuration.

#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    clippy::tests_outside_test_module,
    reason = "integration tests use assertions and a boxed error result"
)]

mod support;

use kcc_app::workflow::{PresencePredicate, WorkflowError};
use kcc_config::config_text::{flatten, parse};
use kcc_domain::{
    DomainError, registry,
    wifi::{self, RadioSwitch},
};
use kcc_rci::ObjectName;
use kcc_testkit::{
    FakeRouter, FaultInjection, RequestRecord,
    model::{Firmware, Model, Profile},
};
use serde_json::{Value, json};

use crate::support::{Fixture, PROFILES, TestResult, refused_by_catalog};

/// The real-shape `show rc interface` fixture.
const CONFIGURATION: &str =
    include_str!("../../kcc-testkit/fixtures/KN-1811/real-5.1.10/show-rc-interface.json");

/// The real-shape `show interface` fixture.
const INTERFACES: &str =
    include_str!("../../kcc-testkit/fixtures/KN-1811/real-5.1.10/show-interface.json");

/// The CLI commands the router has been sent, as the parser received them.
fn sent(fixture: &Fixture) -> Vec<String> {
    fixture
        .handle()
        .request_log()
        .iter()
        .flat_map(RequestRecord::commands)
        .map(|line| line.unwrap_or("<secret-bearing line>").to_owned())
        .collect()
}

/// Whether the router's running configuration holds the line `words`.
fn holds(fixture: &Fixture, words: &str) -> TestResult<bool> {
    let ast = parse(&fixture.handle().running_config_text())?;
    Ok(flatten(&ast).iter().any(|line| line.to_string() == words))
}

/// Todo 44: every radio switch names the registry operation and the catalog path of its
/// command, and the name it serializes under is its route, command and tool word.
#[test]
fn every_radio_switch_is_a_registry_write_with_its_catalog_path() -> TestResult {
    let writes = wifi::DESCRIPTOR.write_ops;
    for switch in RadioSwitch::ALL {
        let operation = writes
            .iter()
            .find(|operation| operation.name == switch.operation())
            .ok_or("a registry write per switch")?;
        assert_eq!(operation.catalog_path, switch.path(), "{switch:?}");
        assert_eq!(serde_json::to_value(switch)?, json!(switch.slug()));
        assert_eq!(RadioSwitch::from_slug(switch.slug()), Some(switch));
    }
    assert!(
        registry()
            .iter()
            .any(|domain| domain.id == wifi::DESCRIPTOR.id)
    );
    Ok(())
}

/// Todo 44: a radio's switches, standard and 256-QAM are read from the radio's node of
/// `show rc interface`; a switch the node does not name is not reported.
#[tokio::test]
async fn radio_options_are_read_from_the_real_shape_configuration() -> TestResult {
    for firmware in PROFILES {
        let configuration: Value = serde_json::from_str(CONFIGURATION)?;
        let interfaces: Value = serde_json::from_str(INTERFACES)?;
        let builder = FakeRouter::builder(Profile::new(Model::Kn1811, firmware)?)
            .show_fixture("interface", interfaces)
            .rc_fixture(
                "/interface",
                configuration
                    .get("interface")
                    .cloned()
                    .ok_or("an interface node")?,
            );
        let fixture = Fixture::spawn_builder(builder, None).await?;

        let radios = wifi::read_radios(fixture.context()).await?;
        fixture.shutdown().await?;

        let first = radios.get("WifiMaster0").ok_or("the first radio")?;
        assert_eq!(first.options.qam256, Some(true));
        assert_eq!(first.options.standard.as_deref(), Some("text"));
        assert_eq!(
            first.options.switches.iter().collect::<Vec<_>>(),
            [
                (&RadioSwitch::TxBurst, &true),
                (&RadioSwitch::BeamformingExplicit, &true),
            ]
        );
        let second = radios.get("WifiMaster1").ok_or("the second radio")?;
        assert_eq!(second.options.qam256, None);
        assert_eq!(
            second.options.switches.iter().collect::<Vec<_>>(),
            [
                (&RadioSwitch::TxBurst, &true),
                (&RadioSwitch::BeamformingExplicit, &true),
                (&RadioSwitch::DownlinkMuMimo, &true),
                (&RadioSwitch::UplinkMuMimo, &true),
                (&RadioSwitch::TargetWakeTime, &true),
                (&RadioSwitch::SpatialReuse, &true),
            ]
        );
        let shown = serde_json::to_value(second)?;
        assert_eq!(
            shown.pointer("/options/switches/target-wake-time"),
            Some(&json!(true))
        );
        assert_eq!(shown.pointer("/options/switches/downlink-ofdma"), None);
    }
    Ok(())
}

/// Todo 44: each switch is sent as its own line on its own radio, read back from the
/// running configuration, and turned off again by the `no` form, which leaves no line and
/// no other radio's line changed.
#[tokio::test]
async fn a_radio_switch_is_sent_read_back_and_turned_off_on_its_own_radio() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn(firmware).await?;
        let first = ObjectName::try_from("WifiMaster0".to_owned())?;
        let mut changes = fixture.changes().await?;
        for switch in RadioSwitch::ALL {
            let planned =
                wifi::radio_options::plan_radio_switch(fixture.context(), &first, switch, true)
                    .await;
            let Ok(on) = planned else {
                assert!(refused_by_catalog(&planned), "{firmware:?} {switch:?}");
                continue;
            };
            let line = format!(
                "interface WifiMaster0 {}",
                switch.path().trim_prefix("interface ")
            );
            drop(
                changes
                    .apply_cli(wifi::change_request(&first, &on)?)
                    .await?,
            );
            assert!(holds(&fixture, &line)?, "{firmware:?} {switch:?}");
            let radios = wifi::read_radios(fixture.context()).await?;
            assert_eq!(
                radios
                    .get("WifiMaster0")
                    .and_then(|radio| radio.options.switches.get(&switch)),
                Some(&true),
                "{firmware:?} {switch:?}"
            );
            assert_eq!(
                radios
                    .get("WifiMaster1")
                    .and_then(|radio| radio.options.switches.get(&switch)),
                None,
                "{firmware:?} {switch:?}: the other radio keeps its own state"
            );
            let off =
                wifi::radio_options::plan_radio_switch(fixture.context(), &first, switch, false)
                    .await?;
            drop(
                changes
                    .apply_cli(wifi::change_request(&first, &off)?)
                    .await?,
            );
            assert!(!holds(&fixture, &line)?, "{firmware:?} {switch:?}");
            let cleared = wifi::read_radios(fixture.context()).await?;
            assert_eq!(
                cleared
                    .get("WifiMaster0")
                    .and_then(|radio| radio.options.switches.get(&switch)),
                None,
                "{firmware:?} {switch:?}"
            );
        }
        assert!(
            !sent(&fixture)
                .iter()
                .any(|line| line.contains("WifiMaster1"))
        );
        drop(changes);
        fixture.shutdown().await?;
    }
    Ok(())
}

/// Todo 44: a switch on a name that is not a radio (an access point, a bridge, a name the
/// router lacks) is refused with nothing sent, so a line never lands on a neighbour.
#[tokio::test]
async fn a_radio_switch_on_a_name_that_is_not_a_radio_sends_nothing() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn(firmware).await?;
        for name in ["WifiMaster0/AccessPoint0", "Bridge0", "WifiMaster9"] {
            let target = ObjectName::try_from(name.to_owned())?;
            let refused = wifi::radio_options::plan_radio_switch(
                fixture.context(),
                &target,
                RadioSwitch::TxBurst,
                true,
            )
            .await;
            assert!(
                matches!(refused, Err(DomainError::ItemAbsent)),
                "{firmware:?} {name}: {refused:?}"
            );
            let standard =
                wifi::radio_options::plan_radio_standard(fixture.context(), &target, "N").await;
            assert!(matches!(standard, Err(DomainError::ItemAbsent)), "{name}");
        }
        assert_eq!(sent(&fixture), Vec::<String>::new());
        fixture.shutdown().await?;
    }
    Ok(())
}

/// Todo 44: the standard is one of the annexes the catalog lists, sent as its line and read
/// back from the configuration; another word is refused by the catalog before it is sent.
#[tokio::test]
async fn the_wifi_standard_is_a_catalog_annex_sent_and_read_back() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn(firmware).await?;
        let radio = ObjectName::try_from("WifiMaster1".to_owned())?;
        let refused =
            wifi::radio_options::plan_radio_standard(fixture.context(), &radio, "ac").await;
        assert!(refused_by_catalog(&refused), "{firmware:?}: {refused:?}");
        let mut changes = fixture.changes().await?;
        for annex in ["B", "N"] {
            let plan =
                wifi::radio_options::plan_radio_standard(fixture.context(), &radio, annex).await?;
            drop(
                changes
                    .apply_cli(wifi::change_request(&radio, &plan)?)
                    .await?,
            );
            let radios = wifi::read_radios(fixture.context()).await?;
            assert_eq!(
                radios
                    .get("WifiMaster1")
                    .and_then(|found| found.options.standard.as_deref()),
                Some(annex),
                "{firmware:?}"
            );
            assert_eq!(
                radios
                    .get("WifiMaster0")
                    .and_then(|found| found.options.standard.as_deref()),
                None,
                "{firmware:?}: the other radio is untouched"
            );
        }
        drop(changes);
        fixture.shutdown().await?;
    }
    Ok(())
}

/// Todo 44: a router that ignores a radio option line is not reported as applied.
///
/// A router that acknowledges the line and keeps nothing fails the read-back of the running
/// configuration, for the line turned on and for the line turned off while it still holds it.
#[tokio::test]
async fn a_router_that_ignores_a_radio_option_line_is_not_reported_as_applied() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn_with_faults(
            firmware,
            FaultInjection::default().silent_noop_path("parse"),
        )
        .await?;
        let radio = ObjectName::try_from("WifiMaster0".to_owned())?;
        let mut changes = fixture.changes().await?;
        let on = wifi::radio_options::plan_radio_switch(
            fixture.context(),
            &radio,
            RadioSwitch::TxBurst,
            true,
        )
        .await?;
        let ignored = changes.apply_cli(wifi::change_request(&radio, &on)?).await;
        assert!(
            matches!(ignored, Err(WorkflowError::VerificationFailed { field: _ })),
            "{firmware:?}: {ignored:?}"
        );
        drop(changes);
        assert!(fixture.handle().configure("interface WifiMaster0 tx-burst"));
        let mut retry = fixture.changes().await?;
        let off = wifi::radio_options::plan_radio_switch(
            fixture.context(),
            &radio,
            RadioSwitch::TxBurst,
            false,
        )
        .await?;
        let kept = retry.apply_cli(wifi::change_request(&radio, &off)?).await;
        assert!(
            matches!(kept, Err(WorkflowError::VerificationFailed { field: _ })),
            "{firmware:?}: {kept:?}"
        );
        drop(retry);
        fixture.shutdown().await?;
    }
    Ok(())
}

/// Todo 44: a radio option reads back its own row: the exact line under the exact radio,
/// present when turned on, absent when turned off, and the standard's line with its annex.
#[tokio::test]
async fn each_radio_plan_carries_the_read_back_of_its_own_row() -> TestResult {
    let fixture = Fixture::spawn(Firmware::V5_1).await?;
    let radio = ObjectName::try_from("WifiMaster1".to_owned())?;
    let on = wifi::radio_options::plan_radio_switch(
        fixture.context(),
        &radio,
        RadioSwitch::UplinkOfdma,
        true,
    )
    .await?;
    let off = wifi::radio_options::plan_radio_switch(
        fixture.context(),
        &radio,
        RadioSwitch::BeamformingImplicit,
        false,
    )
    .await?;
    let standard = wifi::radio_options::plan_radio_standard(fixture.context(), &radio, "B").await?;
    for (plan, predicate, words) in [
        (
            on,
            PresencePredicate::ConfigCommand,
            json!(["interface", "WifiMaster1", "uplink-ofdma"]),
        ),
        (
            off,
            PresencePredicate::ConfigCommandAbsent,
            json!(["interface", "WifiMaster1", "beamforming", "implicit"]),
        ),
        (
            standard,
            PresencePredicate::ConfigCommand,
            json!(["interface", "WifiMaster1", "compatibility", "B"]),
        ),
    ] {
        let request = wifi::change_request(&radio, &plan)?;
        let [spec] = request.verify.as_slice() else {
            return Err("one read-back".into());
        };
        assert_eq!((spec.predicate, &spec.expected), (Some(predicate), &words));
    }
    fixture.shutdown().await?;
    Ok(())
}
