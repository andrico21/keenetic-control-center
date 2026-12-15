//! Removing a tunnel connection and bringing one up or down: only a connection the router
//! lists under the exact spelling, read back exactly, and a management change where it carries
//! kcc's own connection.

#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    clippy::tests_outside_test_module,
    reason = "integration tests use assertions and a boxed error result"
)]

mod support;
#[path = "tunnel_support/helpers.rs"]
#[expect(
    dead_code,
    reason = "each integration crate uses only the helpers it needs"
)]
mod tunnel_support;

use kcc_app::{permissions::Permission, workflow::WorkflowError};
use kcc_catalog::Risk;
use kcc_domain::{
    ChangeOp, DomainError,
    vpn_clients::{
        self,
        tunnel::{self, TunnelSwitch},
    },
};
use kcc_testkit::{
    FakeRouter, FaultInjection,
    model::{Firmware, Model, Profile},
    vlan_ports,
};
use serde_json::json;

use crate::{
    support::{Fixture, PROFILES, TestResult},
    tunnel_support::{holds, lines_received, listed},
};

/// Applies `plan` on `fixture` with a fresh change set.
async fn apply(fixture: &Fixture, plan: &ChangeOp) -> TestResult<Result<(), WorkflowError>> {
    let mut changes = fixture.changes().await?;
    let outcome = changes.apply_cli(vpn_clients::change_request(plan)?).await;
    drop(changes);
    Ok(outcome.map(drop))
}

/// The removal of the only connection passes its read-back, however the router answers for
/// the parent node afterwards, and takes nothing beside it.
#[tokio::test]
async fn the_only_connection_is_removed_and_the_read_back_passes() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn(firmware).await?;
        assert!(fixture.handle().configure("interface PPTP0"));
        assert!(
            fixture
                .handle()
                .configure("interface PPTP0 authentication identity user-5")
        );

        let plan = tunnel::plan_remove(fixture.context(), "PPTP0").await?;
        let outcome = apply(&fixture, &plan).await?;
        let rows = listed(&fixture).await?;
        let neighbour = holds(&fixture, "interface Bridge0")?;
        fixture.shutdown().await?;

        assert_eq!(
            (plan.risk, plan.permission),
            (Risk::Destructive, Permission::Write)
        );
        assert!(outcome.is_ok(), "{firmware:?}: {outcome:?}");
        assert!(rows.is_empty(), "{firmware:?}: {rows:?}");
        assert!(neighbour, "{firmware:?}");
    }
    Ok(())
}

/// A name the router does not list in exactly that spelling sends nothing, whatever its case,
/// number or kind.
#[tokio::test]
async fn a_name_the_router_does_not_list_exactly_is_refused_before_a_request() -> TestResult {
    let fixture = Fixture::spawn(Firmware::V5_1).await?;
    assert!(fixture.handle().configure("interface PPTP0"));
    let before = lines_received(&fixture);
    for typed in [
        "pptp0", "PPTP", "PPTP00", "PPTP1", "Bridge0", "", "PPTP0 up",
    ] {
        let removal = tunnel::plan_remove(fixture.context(), typed).await;
        let switch = tunnel::plan_switch(fixture.context(), typed, TunnelSwitch::Up).await;
        for outcome in [removal, switch] {
            assert!(
                matches!(outcome, Err(DomainError::ItemAbsent)),
                "{typed:?}: {outcome:?}"
            );
        }
    }
    let sent = lines_received(&fixture);
    fixture.shutdown().await?;
    assert_eq!(sent, before);
    Ok(())
}

/// A removal reads the neighbours back too: a router that acknowledges it, takes the
/// neighbour with it or keeps the connection fails the read-back.
#[tokio::test]
async fn a_removal_is_read_back_against_the_connection_and_its_neighbours() -> TestResult {
    let fixture = Fixture::spawn(Firmware::V5_1).await?;
    for line in ["interface PPTP0", "interface PPTP1"] {
        assert!(fixture.handle().configure(line));
    }
    let plan = tunnel::plan_remove(fixture.context(), "PPTP0").await?;
    let checks = plan
        .verify
        .iter()
        .map(|check| (check.expected.clone(), format!("{:?}", check.predicate)))
        .collect::<Vec<_>>();
    fixture.shutdown().await?;

    assert!(
        checks.contains(&(
            json!(["interface", "PPTP0"]),
            "Some(ConfigCommandAbsent)".to_owned()
        )),
        "{checks:?}"
    );
    assert!(
        checks.contains(&(
            json!(["interface", "PPTP1"]),
            "Some(ConfigCommand)".to_owned()
        )),
        "{checks:?}"
    );

    let faults = FaultInjection::default().silent_noop_path("parse");
    let kept = Fixture::spawn_with_faults(Firmware::V5_1, faults).await?;
    assert!(kept.handle().configure("interface PPTP0"));
    let removal = tunnel::plan_remove(kept.context(), "PPTP0").await?;
    let acknowledged = apply(&kept, &removal).await?;
    let rows = listed(&kept).await?;
    kept.shutdown().await?;
    assert!(
        matches!(
            acknowledged,
            Err(WorkflowError::VerificationFailed { field: _ })
        ),
        "{acknowledged:?}"
    );
    assert_eq!(rows, ["PPTP0"]);
    Ok(())
}

/// A removal with a neighbour takes only the named connection.
#[tokio::test]
async fn a_removal_takes_only_the_named_connection() -> TestResult {
    let fixture = Fixture::spawn(Firmware::V5_1).await?;
    for line in ["interface PPTP0", "interface PPTP1", "interface PPTP10"] {
        assert!(fixture.handle().configure(line));
    }
    let plan = tunnel::plan_remove(fixture.context(), "PPTP1").await?;
    let outcome = apply(&fixture, &plan).await?;
    let rows = listed(&fixture).await?;
    fixture.shutdown().await?;
    assert!(outcome.is_ok(), "{outcome:?}");
    assert_eq!(rows, ["PPTP0", "PPTP10"]);
    Ok(())
}

/// Bringing a connection up or down is read back as the line present or absent: a router
/// that acknowledges the line and keeps the old state fails it.
#[tokio::test]
async fn bringing_a_connection_up_or_down_is_read_back() -> TestResult {
    for (switch, line, up_after, ok) in [
        (TunnelSwitch::Up, "interface PPTP0", true, true),
        (TunnelSwitch::Down, "interface PPTP0 up", false, true),
    ] {
        let fixture = Fixture::spawn(Firmware::V5_1).await?;
        assert!(fixture.handle().configure("interface PPTP0"));
        assert!(fixture.handle().configure(line));
        let plan = tunnel::plan_switch(fixture.context(), "PPTP0", switch).await?;
        let outcome = apply(&fixture, &plan).await?;
        let rows = tunnel::read(fixture.context()).await?;
        fixture.shutdown().await?;
        assert_eq!(outcome.is_ok(), ok, "{switch:?}: {outcome:?}");
        assert_eq!(rows.first().map(|row| row.up), Some(up_after), "{switch:?}");

        let faults = FaultInjection::default().silent_noop_path("parse");
        let silent = Fixture::spawn_with_faults(Firmware::V5_1, faults).await?;
        assert!(silent.handle().configure("interface PPTP0"));
        assert!(silent.handle().configure(line));
        let kept = tunnel::plan_switch(silent.context(), "PPTP0", switch).await?;
        let acknowledged = apply(&silent, &kept).await?;
        let unchanged = tunnel::read(silent.context()).await?;
        silent.shutdown().await?;
        assert!(
            matches!(
                acknowledged,
                Err(WorkflowError::VerificationFailed { field: _ })
            ),
            "{switch:?}: {acknowledged:?}"
        );
        assert_eq!(
            unchanged.first().map(|row| row.up),
            Some(!up_after),
            "{switch:?}"
        );
    }
    Ok(())
}

/// A connection that owns the address kcc reaches the router on is a management change.
///
/// Removing it or bringing it down is one; removing another one is destructive, as `vpn delete`
/// is. A router whose own connection cannot be placed fails closed.
#[tokio::test]
async fn a_connection_that_carries_kcc_is_a_management_change() -> TestResult {
    let owner = json!({
        "PPTP0": {"id": "PPTP0", "interface-name": "PPTP0", "type": "PPTP", "link": "up",
                  "state": "up", "address": "127.0.0.1", "mask": "255.255.255.0"},
        "PPTP1": {"id": "PPTP1", "interface-name": "PPTP1", "type": "PPTP", "link": "up",
                  "state": "up", "address": "192.0.2.9", "mask": "255.255.255.0"}
    });
    let fixture = Fixture::spawn_with_show(Firmware::V5_1, [("interface", owner)]).await?;
    let mut verdicts = Vec::new();
    for name in ["PPTP0", "PPTP1"] {
        let removal = tunnel::plan_remove(fixture.context(), name).await?;
        let down = tunnel::plan_switch(fixture.context(), name, TunnelSwitch::Down).await?;
        verdicts.push((name, removal.risk, down.risk));
    }
    fixture.shutdown().await?;
    assert_eq!(
        verdicts,
        [
            ("PPTP0", Risk::Management, Risk::Management),
            ("PPTP1", Risk::Destructive, Risk::Write)
        ]
    );

    let unreached = Fixture::spawn_unreached(Firmware::V5_1).await?;
    assert!(unreached.handle().configure("interface PPTP0"));
    let removal = tunnel::plan_remove(unreached.context(), "PPTP0").await?;
    unreached.shutdown().await?;
    assert_eq!(removal.risk, Risk::Management);
    Ok(())
}

/// A connection beside a number-keyed, VLAN-only topology is no management change.
///
/// The router keys its ports by number and its bridge includes VLAN interfaces, never a port:
/// the bridge owns kcc's address and a connection beside it carries nothing; the bridge's own
/// name is no connection and is refused.
#[tokio::test]
async fn a_connection_beside_a_number_keyed_vlan_only_topology_is_no_management_change()
-> TestResult {
    let builder = FakeRouter::builder(Profile::new(Model::Kn3810, Firmware::V5_1)?)
        .show_fixture("interface", vlan_ports::listing())
        .faults(vlan_ports::faults());
    let fixture = Fixture::spawn_builder(builder, None).await?;
    assert!(fixture.handle().configure("interface PPTP0"));

    let removal = tunnel::plan_remove(fixture.context(), "PPTP0").await?;
    let down = tunnel::plan_switch(fixture.context(), "PPTP0", TunnelSwitch::Down).await?;
    let bridge = tunnel::plan_remove(fixture.context(), "Bridge0").await;
    fixture.shutdown().await?;

    assert_eq!((removal.risk, down.risk), (Risk::Destructive, Risk::Write));
    assert!(matches!(bridge, Err(DomainError::ItemAbsent)), "{bridge:?}");
    Ok(())
}

/// Removing or bringing down a connection is classified as `vpn delete` and `vpn enabled` do.
///
/// That holds whatever the connection's kind: a role that may not delete a connection cannot
/// remove it through the tunnel commands either.
#[tokio::test]
async fn removing_a_connection_is_classified_as_vpn_delete_classifies_it() -> TestResult {
    let fixture = Fixture::spawn(Firmware::V5_1).await?;
    for line in ["interface PPTP0", "interface OpenVPN0"] {
        assert!(fixture.handle().configure(line), "{line}");
    }
    for name in ["PPTP0", "OpenVPN0"] {
        let removal = tunnel::plan_remove(fixture.context(), name).await?;
        let down = tunnel::plan_switch(fixture.context(), name, TunnelSwitch::Down).await?;
        let delete = vpn_clients::plan_change(
            fixture.context(),
            &vpn_clients::VpnClientChange::Delete {
                name: name.to_owned(),
            },
        )
        .await?;
        let disable = vpn_clients::plan_change(
            fixture.context(),
            &vpn_clients::VpnClientChange::Enabled {
                name: name.to_owned(),
                enabled: false,
            },
        )
        .await?;
        assert_eq!(
            (removal.risk, removal.permission),
            (delete.risk, delete.permission),
            "{name} removal"
        );
        assert_eq!(
            (down.risk, down.permission),
            (disable.risk, disable.permission),
            "{name} down"
        );
        assert_eq!(removal.risk, Risk::Destructive, "{name}");
    }
    fixture.shutdown().await?;
    Ok(())
}

/// A switch reads the neighbours back too: a router that takes a neighbour while it applies the
/// line fails the read-back, though the line itself took effect.
#[tokio::test]
async fn a_switch_is_read_back_against_the_connections_beside_it() -> TestResult {
    for switch in [TunnelSwitch::Up, TunnelSwitch::Down] {
        let fixture = Fixture::spawn(Firmware::V5_1).await?;
        for line in ["interface PPTP0", "interface PPTP0 up", "interface PPTP1"] {
            assert!(fixture.handle().configure(line), "{line}");
        }
        let plan = tunnel::plan_switch(fixture.context(), "PPTP0", switch).await?;
        let beside = plan
            .verify
            .iter()
            .filter(|check| check.expected == json!(["interface", "PPTP1"]))
            .map(|check| format!("{:?}", check.predicate))
            .collect::<Vec<_>>();
        assert!(fixture.handle().configure("no interface PPTP1"));

        let outcome = apply(&fixture, &plan).await?;
        fixture.shutdown().await?;

        assert_eq!(beside, ["Some(ConfigCommand)"], "{switch:?}");
        assert!(
            matches!(outcome, Err(WorkflowError::VerificationFailed { field: _ })),
            "{switch:?}: {outcome:?}"
        );
    }
    Ok(())
}
