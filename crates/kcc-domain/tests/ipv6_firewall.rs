//! IPv6 access-list rules: added, read back by their whole identity and refused before
//! anything is sent when they are listed already, named in another case or malformed.

#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    clippy::tests_outside_test_module,
    reason = "integration tests use assertions and a boxed error result"
)]

#[path = "ipv6_firewall/binding.rs"]
mod binding;
#[path = "ipv6_firewall/guards.rs"]
mod guards;
#[path = "ipv6_firewall/removal.rs"]
mod removal;
mod support;

use kcc_domain::{
    DomainError,
    firewall::{
        ipv6::{
            change,
            model::{Endpoint, Ports, Protocol, Rule},
            read,
        },
        model::Action,
    },
};
use kcc_testkit::{FaultInjection, model::Firmware};

use crate::support::{Fixture, PROFILES, TestResult, refused_by_catalog};

/// A TCP rule from `source` to `destination` ports `port`, permitting.
pub(crate) fn web_rule(source: &str, port: u16) -> TestResult<Rule> {
    Ok(Rule::new(
        (Action::Permit, Protocol::Tcp),
        (Endpoint::parse("source", source)?, Ports::Any),
        (Endpoint::Any, Ports::new("destination-port", port, None)?),
    )?)
}

/// The rules of `list` as stored, one text per rule.
pub(crate) async fn stored(fixture: &Fixture, list: &str) -> TestResult<Vec<String>> {
    let listing = read::listing(fixture.context()).await?;
    Ok(listing.list(list).map_or_else(Vec::new, |found| {
        found
            .entries()
            .iter()
            .map(|entry| entry.rule().words().join(" "))
            .collect()
    }))
}

/// The router lists the rule after the change, at the end of its list, and the request names the
/// whole line.
#[tokio::test]
async fn an_added_rule_is_listed_and_read_back() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn(firmware).await?;
        let rule = web_rule("2001:db8::/32", 443)?;
        let outcome = change::plan_add_rule(fixture.context(), "Wan6", &rule).await;
        if firmware == Firmware::V4_3 {
            assert!(
                refused_by_catalog(&outcome),
                "{firmware}: 4.3 has no IPv6 lists"
            );
            fixture.shutdown().await?;
            continue;
        }
        let planned = outcome?;
        let mut changes = fixture.changes().await?;
        drop(change::apply(&mut changes, &planned).await?);
        assert_eq!(
            stored(&fixture, "Wan6").await?,
            ["permit tcp 2001:db8::/32 any port eq 443"],
            "{firmware}"
        );
        assert_eq!(
            fixture.commands_sent().last().map(String::as_str),
            Some("ipv6 access-list Wan6 permit tcp 2001:db8::/32 any port eq 443"),
            "{firmware}"
        );
        drop(changes);
        fixture.shutdown().await?;
    }
    Ok(())
}

/// A second rule is added beside the first, which stays; a router that acknowledges the line
/// and keeps the old state fails the read-back.
#[tokio::test]
async fn an_acknowledged_addition_that_changed_nothing_fails_the_read_back() -> TestResult {
    for firmware in PROFILES {
        if firmware == Firmware::V4_3 {
            continue;
        }
        let fixture = Fixture::spawn_with_faults(
            firmware,
            FaultInjection::default().silent_noop_path("parse"),
        )
        .await?;
        let rule = web_rule("2001:db8::1", 80)?;
        let planned = change::plan_add_rule(fixture.context(), "Wan6", &rule).await?;
        let mut changes = fixture.changes().await?;
        let outcome = change::apply(&mut changes, &planned).await;
        assert!(outcome.is_err(), "{firmware}: an ignored addition passed");
        assert!(stored(&fixture, "Wan6").await?.is_empty(), "{firmware}");
        drop(changes);
        fixture.shutdown().await?;
    }
    Ok(())
}

/// The addition plans the rows beside its own: the rule already in the list must stay.
#[tokio::test]
async fn an_addition_reads_back_the_rules_beside_it() -> TestResult {
    let fixture = Fixture::spawn(Firmware::V5_1).await?;
    assert!(
        fixture
            .handle()
            .configure("ipv6 access-list Wan6 permit tcp any any port eq 22")
    );
    let rule = web_rule("2001:db8::1", 80)?;
    let planned = change::plan_add_rule(fixture.context(), "Wan6", &rule).await?;
    let kept = planned.verify.iter().any(|spec| {
        spec.expected
            .as_array()
            .is_some_and(|words| words.last().and_then(|word| word.as_str()) == Some("22"))
    });
    assert!(kept, "the first rule is not read back as staying");
    let request = change::request(&planned)?;
    assert!(
        request.verify.len() >= 2,
        "the line and its neighbour are both read back"
    );
    fixture.shutdown().await?;
    Ok(())
}

/// A rule that is listed is not added again, and nothing is sent for it.
#[tokio::test]
async fn a_rule_that_is_listed_is_not_added_twice() -> TestResult {
    let fixture = Fixture::spawn(Firmware::V5_1).await?;
    let rule = web_rule("2001:db8::1", 80)?;
    let first = change::plan_add_rule(fixture.context(), "Wan6", &rule).await?;
    let mut changes = fixture.changes().await?;
    drop(change::apply(&mut changes, &first).await?);
    let before = fixture.commands_sent().len();

    let again = change::plan_add_rule(fixture.context(), "Wan6", &rule).await;

    assert!(matches!(again, Err(DomainError::ItemExists)));
    assert_eq!(fixture.commands_sent().len(), before);
    drop(changes);
    fixture.shutdown().await?;
    Ok(())
}

/// A list the router has under another case is not extended under a new name.
#[tokio::test]
async fn a_list_named_in_another_case_is_refused() -> TestResult {
    let fixture = Fixture::spawn(Firmware::V5_1).await?;
    assert!(
        fixture
            .handle()
            .configure("ipv6 access-list Wan6 permit tcp any any port eq 22")
    );
    let rule = web_rule("2001:db8::1", 80)?;

    let refused = change::plan_add_rule(fixture.context(), "wan6", &rule).await;

    assert!(matches!(refused, Err(DomainError::ItemExists)));
    fixture.shutdown().await?;
    Ok(())
}

/// A hostile list name or address is refused before a request is made.
#[tokio::test]
async fn hostile_values_are_refused_before_anything_is_sent() -> TestResult {
    let fixture = Fixture::spawn(Firmware::V5_1).await?;
    let rule = web_rule("2001:db8::1", 80)?;
    for name in ["Wan6 permit ip any any", "a;b", "a|b", "a\"b", "a\nb"] {
        let refused = change::plan_add_rule(fixture.context(), name, &rule).await;
        assert!(
            matches!(refused, Err(DomainError::InvalidCliToken)),
            "{name:?}"
        );
    }
    for text in [
        "any any",
        "2001:db8::1; reboot",
        "2001:db8::1/129",
        "2001:db8::1/0",
        "2001:db8::1/32",
        "host",
    ] {
        assert!(
            matches!(
                Endpoint::parse("source", text),
                Err(DomainError::Validation { issues: _ })
            ),
            "{text:?}"
        );
    }
    assert!(
        Rule::new(
            (Action::Permit, Protocol::Icmp),
            (Endpoint::Any, Ports::One(1)),
            (Endpoint::Any, Ports::Any),
        )
        .is_err(),
        "a port on ICMP"
    );
    assert!(
        Ports::new("port", 90, Some(80)).is_err(),
        "a reversed range"
    );
    assert!(Ports::new("port", 0, None).is_err(), "port 0");
    assert!(
        fixture.commands_sent().is_empty(),
        "a refusal sent a command: {:?}",
        fixture.commands_sent()
    );
    fixture.shutdown().await?;
    Ok(())
}

/// A line the router refuses is a failure and leaves nothing on the router, for a rule and for
/// a binding.
#[tokio::test]
async fn a_line_the_router_refuses_leaves_nothing_behind() -> TestResult {
    let fixture = Fixture::spawn_with_faults(
        Firmware::V5_1,
        FaultInjection::default().fail_parse_matching("ipv6 access-list", 1),
    )
    .await?;
    let rule = web_rule("2001:db8::1", 80)?;
    let planned = change::plan_add_rule(fixture.context(), "Wan6", &rule).await?;
    let mut changes = fixture.changes().await?;

    let refused = change::apply(&mut changes, &planned).await;

    assert!(refused.is_err(), "a refused line was reported applied");
    assert!(
        stored(&fixture, "Wan6").await?.is_empty(),
        "the list holds a rule"
    );
    assert!(
        read::listing(fixture.context())
            .await?
            .bindings()
            .is_empty(),
        "a binding appeared"
    );
    drop(changes);
    fixture.shutdown().await?;
    Ok(())
}

/// A router that drops a rule beside the added one while it applies the change fails the
/// read-back of that neighbour.
#[tokio::test]
async fn a_neighbour_that_is_gone_after_an_addition_fails_the_read_back() -> TestResult {
    let fixture = Fixture::spawn(Firmware::V5_1).await?;
    assert!(
        fixture
            .handle()
            .configure("ipv6 access-list Wan6 permit tcp any any port eq 22")
    );
    let planned =
        change::plan_add_rule(fixture.context(), "Wan6", &web_rule("2001:db8::1", 80)?).await?;
    assert!(
        fixture
            .handle()
            .configure("no ipv6 access-list Wan6 permit tcp any any port eq 22")
    );
    let mut changes = fixture.changes().await?;

    let outcome = change::apply(&mut changes, &planned).await;

    assert!(outcome.is_err(), "the lost neighbour went unnoticed");
    drop(changes);
    fixture.shutdown().await?;
    Ok(())
}

/// Keywords are read in any letter case: the router's catalog is case-blind about them.
#[test]
fn keywords_are_read_in_any_case() -> TestResult {
    assert_eq!(Endpoint::parse("source", "ANY")?, Endpoint::Any);
    assert_eq!(Protocol::named("TCP"), Some(Protocol::Tcp));
    assert_eq!(Protocol::named("Sctp"), Some(Protocol::Sctp));
    assert_eq!(
        Endpoint::parse("source", "2001:DB8::1")?,
        Endpoint::parse("source", "2001:db8::1")?
    );
    Ok(())
}
