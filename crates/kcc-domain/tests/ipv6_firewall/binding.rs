//! Applying an IPv6 list to an interface and taking it off again.

use kcc_app::workflow::CliCommand;
use kcc_catalog::Risk;
use kcc_domain::{
    DomainError,
    firewall::{
        ipv6::{change, read},
        model::Direction,
    },
};
use kcc_testkit::{
    FakeRouter, FaultInjection,
    model::{Firmware, Model, Profile},
    vlan_ports,
};

use crate::support::{Fixture, TestResult};

/// A KN-1811 whose ports sit behind VLANs and are keyed by number, with the list `Wan6`.
pub(super) async fn behind_vlans() -> TestResult<Fixture> {
    let builder = FakeRouter::builder(Profile::new(Model::Kn1811, Firmware::V5_1)?)
        .show_fixture("interface", vlan_ports::listing())
        .faults(vlan_ports::faults());
    let fixture = Fixture::spawn_builder(builder, None).await?;
    assert!(
        fixture
            .handle()
            .configure("ipv6 access-list Wan6 permit tcp any any port eq 80"),
        "the list was not configured"
    );
    Ok(fixture)
}

/// A bound list is read back as bound, and unbinding takes it off.
#[tokio::test]
async fn a_list_is_bound_and_unbound() -> TestResult {
    let fixture = Fixture::spawn(Firmware::V5_1).await?;
    assert!(
        fixture
            .handle()
            .configure("ipv6 access-list Wan6 permit tcp any any port eq 80")
    );
    let mut changes = fixture.changes().await?;

    let bind = change::plan_bind(fixture.context(), "ISP", "Wan6", Direction::In).await?;
    drop(change::apply(&mut changes, &bind).await?);
    let bound = read::listing(fixture.context()).await?;
    assert_eq!(bound.bindings().len(), 1);
    assert_eq!(
        fixture.commands_sent().last().map(String::as_str),
        Some("interface ISP ipv6 access-group Wan6 in")
    );

    let unbind = change::plan_unbind(fixture.context(), "ISP", "Wan6", Direction::In).await?;
    drop(change::apply(&mut changes, &unbind).await?);
    assert_eq!(
        read::listing(fixture.context()).await?.bindings().len(),
        0,
        "the binding stayed"
    );
    drop(changes);
    fixture.shutdown().await?;
    Ok(())
}

/// A router that acknowledges the binding and keeps the old state fails the read-back.
#[tokio::test]
async fn an_acknowledged_binding_that_changed_nothing_fails_the_read_back() -> TestResult {
    let fixture = Fixture::spawn_with_faults(
        Firmware::V5_1,
        FaultInjection::default().silent_noop_path("parse"),
    )
    .await?;
    assert!(
        fixture
            .handle()
            .configure("ipv6 access-list Wan6 permit tcp any any port eq 80")
    );
    let planned = change::plan_bind(fixture.context(), "ISP", "Wan6", Direction::In).await?;
    let mut changes = fixture.changes().await?;

    let outcome = change::apply(&mut changes, &planned).await;

    assert!(outcome.is_err(), "an ignored binding passed");
    drop(changes);
    fixture.shutdown().await?;
    Ok(())
}

/// An interface or a list is named with the router's exact spelling, or the change is refused
/// before anything is sent; a direction that carries a list is not bound twice.
#[tokio::test]
async fn a_binding_names_listed_things_exactly() -> TestResult {
    let fixture = Fixture::spawn(Firmware::V5_1).await?;
    assert!(
        fixture
            .handle()
            .configure("ipv6 access-list Wan6 permit tcp any any port eq 80")
    );
    assert!(
        fixture
            .handle()
            .configure("interface ISP ipv6 access-group Wan6 in")
    );
    let before = fixture.commands_sent().len();

    let case_interface = change::plan_bind(fixture.context(), "isp", "Wan6", Direction::In).await;
    let case_list = change::plan_bind(fixture.context(), "ISP", "wan6", Direction::Out).await;
    let unlisted = change::plan_bind(fixture.context(), "ISP", "Nope", Direction::Out).await;
    let taken = change::plan_bind(fixture.context(), "ISP", "Wan6", Direction::In).await;
    let not_bound = change::plan_unbind(fixture.context(), "ISP", "Wan6", Direction::Out).await;
    let unbind_case = change::plan_unbind(fixture.context(), "isp", "Wan6", Direction::In).await;

    assert!(matches!(case_interface, Err(DomainError::ItemAbsent)));
    assert!(matches!(case_list, Err(DomainError::ItemAbsent)));
    assert!(matches!(unlisted, Err(DomainError::ItemAbsent)));
    assert!(matches!(taken, Err(DomainError::ItemExists)));
    assert!(matches!(not_bound, Err(DomainError::ItemAbsent)));
    assert!(matches!(unbind_case, Err(DomainError::ItemAbsent)));
    assert_eq!(fixture.commands_sent().len(), before);
    fixture.shutdown().await?;
    Ok(())
}

/// The segment that carries kcc's connection asks for confirmation, and so does a port or a
/// row key of it on a router that keys its ports by number; another interface does not.
#[tokio::test]
async fn a_binding_on_kccs_own_path_is_a_management_change() -> TestResult {
    let fixture = Fixture::spawn(Firmware::V5_1).await?;
    assert!(
        fixture
            .handle()
            .configure("ipv6 access-list Wan6 permit tcp any any port eq 80")
    );
    let own = change::plan_bind(fixture.context(), "Bridge0", "Wan6", Direction::In).await?;
    assert_eq!(own.risk, Risk::Management);
    drop(
        fixture
            .context()
            .client
            .parse("interface Bridge0 ipv6 access-group Wan6 in")
            .await?,
    );
    let rule = super::web_rule("2001:db8::1", 8080)?;
    let on_bound = change::plan_add_rule(fixture.context(), "Wan6", &rule).await?;
    assert_eq!(
        on_bound.risk,
        Risk::Management,
        "a rule of a list bound to the segment"
    );
    fixture.shutdown().await?;

    let ports = behind_vlans().await?;
    let port =
        change::plan_bind(ports.context(), "GigabitEthernet0/2", "Wan6", Direction::In).await?;
    assert_eq!(
        port.risk,
        Risk::Management,
        "{}",
        ports.handle().running_config_text()
    );
    let typed_as_key = change::plan_bind(ports.context(), "2", "Wan6", Direction::In).await?;
    assert_eq!(
        typed_as_key.risk,
        Risk::Management,
        "a port typed as its row key"
    );
    assert_eq!(
        typed_as_key
            .commands
            .first()
            .map(CliCommand::expose_for_send)
            .transpose()?
            .as_deref()
            .map(String::as_str),
        Some("interface GigabitEthernet0/2 ipv6 access-group Wan6 in"),
        "the key spelling reached the router"
    );
    ports.shutdown().await?;
    Ok(())
}
