//! The removal of an IPv6 rule: exactly the rule named, whatever the list holds beside it.

use kcc_domain::{
    DomainError,
    firewall::{
        ipv6::{
            change,
            model::{Endpoint, Ports, Protocol, Rule},
        },
        model::Action,
    },
};
use kcc_testkit::{FaultInjection, model::Firmware};

use super::{stored, web_rule};
use crate::support::{Fixture, TestResult};

/// One of two rules goes; the other stays, and the removal read back each of them.
#[tokio::test]
async fn a_removal_takes_the_named_rule_and_leaves_its_neighbour() -> TestResult {
    let fixture = Fixture::spawn(Firmware::V5_1).await?;
    for line in [
        "ipv6 access-list Wan6 permit tcp any any port eq 22",
        "ipv6 access-list Wan6 permit tcp any any port eq 80",
    ] {
        assert!(fixture.handle().configure(line));
    }
    let planned =
        change::plan_remove_rule(fixture.context(), "Wan6", &web_rule("any", 80)?).await?;
    let neighbour = planned.verify.iter().any(|spec| {
        spec.expected
            .as_array()
            .is_some_and(|words| words.last().and_then(|word| word.as_str()) == Some("22"))
    });
    assert!(neighbour, "the neighbour is not read back as staying");
    let mut changes = fixture.changes().await?;
    drop(change::apply(&mut changes, &planned).await?);

    assert_eq!(
        stored(&fixture, "Wan6").await?,
        ["permit tcp any any port eq 22"]
    );
    assert_eq!(
        fixture.commands_sent().last().map(String::as_str),
        Some("no ipv6 access-list Wan6 permit tcp any any port eq 80")
    );
    drop(changes);
    fixture.shutdown().await?;
    Ok(())
}

/// The only rule of a list goes, and the list node may go with it: the read-back accepts the
/// list as absent or empty.
#[tokio::test]
async fn the_sole_rule_of_a_list_is_removed() -> TestResult {
    let fixture = Fixture::spawn(Firmware::V5_1).await?;
    assert!(
        fixture
            .handle()
            .configure("ipv6 access-list Wan6 permit tcp any any port eq 80")
    );
    let planned =
        change::plan_remove_rule(fixture.context(), "Wan6", &web_rule("any", 80)?).await?;
    let mut changes = fixture.changes().await?;

    drop(change::apply(&mut changes, &planned).await?);

    assert_eq!(stored(&fixture, "Wan6").await?, Vec::<String>::new());
    drop(changes);
    fixture.shutdown().await?;
    Ok(())
}

/// A router that acknowledges the removal and keeps the rule fails the read-back.
#[tokio::test]
async fn an_acknowledged_removal_that_changed_nothing_fails_the_read_back() -> TestResult {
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
    let planned =
        change::plan_remove_rule(fixture.context(), "Wan6", &web_rule("any", 80)?).await?;
    let mut changes = fixture.changes().await?;

    let outcome = change::apply(&mut changes, &planned).await;

    assert!(outcome.is_err(), "an ignored removal passed");
    assert_eq!(stored(&fixture, "Wan6").await?.len(), 1);
    drop(changes);
    fixture.shutdown().await?;
    Ok(())
}

/// A rule the router does not list, a list in another case and a rule another rule extends
/// are refused, and nothing is sent.
#[tokio::test]
async fn a_removal_that_names_no_single_rule_is_refused() -> TestResult {
    let fixture = Fixture::spawn(Firmware::V5_1).await?;
    for line in [
        "ipv6 access-list Wan6 permit tcp any any",
        "ipv6 access-list Wan6 permit tcp any any port eq 80",
    ] {
        assert!(fixture.handle().configure(line));
    }
    let before = fixture.commands_sent().len();
    let absent = change::plan_remove_rule(fixture.context(), "Wan6", &web_rule("any", 8080)?).await;
    let case = change::plan_remove_rule(fixture.context(), "wan6", &web_rule("any", 80)?).await;
    let unknown = change::plan_remove_rule(fixture.context(), "Other", &web_rule("any", 80)?).await;
    let bare = Rule::new(
        (Action::Permit, Protocol::Tcp),
        (Endpoint::Any, Ports::Any),
        (Endpoint::Any, Ports::Any),
    )?;
    let extended = change::plan_remove_rule(fixture.context(), "Wan6", &bare).await;

    assert!(matches!(absent, Err(DomainError::ItemAbsent)));
    assert!(matches!(case, Err(DomainError::ItemAbsent)));
    assert!(matches!(unknown, Err(DomainError::ItemAbsent)));
    assert!(matches!(extended, Err(DomainError::ItemAmbiguous)));
    assert_eq!(fixture.commands_sent().len(), before);
    fixture.shutdown().await?;
    Ok(())
}
