//! The guards of IPv6 list changes that keep them off the wrong item and above the wrong risk.
//!
//! An addition a longer listed rule hides, an unbinding or removal on kcc's own path and the
//! interface an unbinding names.

use kcc_app::workflow::CliCommand;
use kcc_catalog::Risk;
use kcc_domain::{
    ChangeOp, DomainError,
    firewall::{
        ipv6::{
            change,
            model::{Endpoint, Ports, Protocol, Rule},
        },
        model::{Action, Direction},
    },
};
use kcc_testkit::model::Firmware;

use super::{binding::behind_vlans, web_rule};
use crate::support::{Fixture, TestResult};

/// The line a plan sends first.
fn first_line(planned: &ChangeOp) -> TestResult<String> {
    Ok(planned
        .commands
        .first()
        .map(CliCommand::expose_for_send)
        .transpose()?
        .map_or_else(String::new, |line| line.as_str().to_owned()))
}

/// A rule that a longer listed rule begins with cannot be told from it by a read-back: the
/// addition is refused and nothing is sent.
#[tokio::test]
async fn a_rule_that_a_listed_rule_extends_is_not_added() -> TestResult {
    let fixture = Fixture::spawn(Firmware::V5_1).await?;
    assert!(
        fixture
            .handle()
            .configure("ipv6 access-list Wan6 permit tcp any any port eq 22")
    );
    let broader = Rule::new(
        (Action::Permit, Protocol::Tcp),
        (Endpoint::Any, Ports::Any),
        (Endpoint::Any, Ports::Any),
    )?;
    let before = fixture.commands_sent().len();

    let refused = change::plan_add_rule(fixture.context(), "Wan6", &broader).await;

    assert!(matches!(refused, Err(DomainError::ItemHidden)));
    assert_eq!(fixture.commands_sent().len(), before);
    fixture.shutdown().await?;
    Ok(())
}

/// Taking a list off a port of kcc's own segment is a management change, as binding it is.
#[tokio::test]
async fn an_unbinding_on_kccs_own_path_is_a_management_change() -> TestResult {
    let ports = behind_vlans().await?;
    assert!(
        ports
            .handle()
            .configure("interface GigabitEthernet0/2 ipv6 access-group Wan6 in")
    );

    let planned =
        change::plan_unbind(ports.context(), "GigabitEthernet0/2", "Wan6", Direction::In).await?;

    assert_eq!(planned.risk, Risk::Management);
    ports.shutdown().await?;
    Ok(())
}

/// Removing a rule of a list bound to a port of kcc's own segment is a management change.
#[tokio::test]
async fn a_removal_from_a_list_bound_on_kccs_own_path_is_a_management_change() -> TestResult {
    let ports = behind_vlans().await?;
    assert!(
        ports
            .handle()
            .configure("interface GigabitEthernet0/2 ipv6 access-group Wan6 in")
    );

    let planned = change::plan_remove_rule(ports.context(), "Wan6", &web_rule("any", 80)?).await?;

    assert_eq!(planned.risk, Risk::Management);
    ports.shutdown().await?;
    Ok(())
}

/// A list bound on two interfaces is taken off the one that is named.
#[tokio::test]
async fn an_unbinding_names_the_interface_it_takes_the_list_off() -> TestResult {
    let fixture = Fixture::spawn(Firmware::V5_1).await?;
    for line in [
        "ipv6 access-list Wan6 permit tcp any any port eq 80",
        "interface ISP ipv6 access-group Wan6 in",
        "interface Bridge0 ipv6 access-group Wan6 in",
    ] {
        assert!(fixture.handle().configure(line), "{line}");
    }

    for interface in ["Bridge0", "ISP"] {
        let planned =
            change::plan_unbind(fixture.context(), interface, "Wan6", Direction::In).await?;

        assert_eq!(
            first_line(&planned)?,
            format!("no interface {interface} ipv6 access-group Wan6 in")
        );
    }
    fixture.shutdown().await?;
    Ok(())
}

/// A rule is refused only when a listed rule begins with its WORDS: port 2 is added beside a
/// listed port 22, where a text prefix would refuse it.
#[tokio::test]
async fn a_rule_whose_last_word_starts_a_longer_listed_word_is_added() -> TestResult {
    let fixture = Fixture::spawn(Firmware::V5_1).await?;
    assert!(
        fixture
            .handle()
            .configure("ipv6 access-list Wan6 permit tcp any any port eq 22")
    );

    let planned = change::plan_add_rule(fixture.context(), "Wan6", &web_rule("any", 2)?).await?;

    assert_eq!(
        first_line(&planned)?,
        "ipv6 access-list Wan6 permit tcp any any port eq 2"
    );
    fixture.shutdown().await?;
    Ok(())
}

/// An unbinding names the list as well: a list that is not the one bound on the interface is
/// absent, and nothing is sent.
#[tokio::test]
async fn an_unbinding_names_the_list_it_takes_off() -> TestResult {
    let fixture = Fixture::spawn(Firmware::V5_1).await?;
    for line in [
        "ipv6 access-list Wan6 permit tcp any any port eq 80",
        "ipv6 access-list Other permit tcp any any port eq 80",
        "interface ISP ipv6 access-group Wan6 in",
    ] {
        assert!(fixture.handle().configure(line), "{line}");
    }
    let before = fixture.commands_sent().len();

    let other = change::plan_unbind(fixture.context(), "ISP", "Other", Direction::In).await;

    assert!(matches!(other, Err(DomainError::ItemAbsent)));
    assert_eq!(fixture.commands_sent().len(), before);
    fixture.shutdown().await?;
    Ok(())
}
