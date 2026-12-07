//! Adding an IPv6 subnet in two verified changes, and what a refused line leaves behind.
//!
//! The router runs every line of a batch whatever an earlier line did, so a subnet sent as one
//! batch can end bound to its segment with half of its members. The subnet is built and read
//! back first, bound second, and a subnet this call created is removed again when either
//! change fails; one that was there before the call is never removed.

use kcc_domain::segments::options::{
    self,
    error::OptionError,
    model::{Ipv6Mode, SegmentOption},
};
use kcc_i18n::keys;
use kcc_testkit::FaultInjection;

use crate::{
    lines_of, removals, subnet,
    support::{Fixture, PROFILES, TestResult},
};

/// What adding the subnet `Home` against a router with `faults` ended in.
struct Added {
    /// The error the addition ended in.
    error: OptionError,
    /// The lines of the router's `ipv6` configuration afterwards.
    left: Vec<String>,
    /// The `no` lines the router was sent.
    removals: Vec<String>,
    /// The `ipv6 subnet` lines the router was sent, one inner list per request.
    batches: Vec<Vec<String>>,
}

/// Adds `Home` (slaac, prefix length 64, on `Bridge0`) to a router that has `before`
/// configured and refuses once each of the lines containing a word of `refused`.
async fn add(refused: &[&str], before: &[&str], bare: bool) -> TestResult<Added> {
    let faults = refused
        .iter()
        .fold(FaultInjection::default(), |faults, word| {
            faults.fail_parse_matching(*word, 1)
        });
    let fixture = Fixture::spawn_with_faults(PROFILES[1], faults).await?;
    for line in before {
        assert!(fixture.handle().configure(line), "{line}");
    }
    let mut changes = fixture.changes().await?;
    let mut home = subnet(Ipv6Mode::Slaac)?;
    if bare {
        home.mode = None;
        home.prefix_length = None;
    }
    let outcome = options::apply(
        &mut changes,
        fixture.context(),
        &SegmentOption::Ipv6Subnet(home),
    )
    .await;
    let error = outcome.err().ok_or("the addition was refused no line")?;
    let batches = fixture
        .handle()
        .request_log()
        .iter()
        .map(|record| {
            record
                .commands()
                .flatten()
                .filter(|line| line.contains("ipv6 subnet"))
                .map(str::to_owned)
                .collect::<Vec<_>>()
        })
        .filter(|lines| !lines.is_empty())
        .collect();
    let added = Added {
        error,
        left: lines_of(&fixture.handle().running_config_text(), &["ipv6"]),
        removals: removals(&fixture),
        batches,
    };
    drop(changes);
    fixture.shutdown().await?;
    Ok(added)
}

/// Lesson 1: each refused line of the add, the context, a member or the bind, leaves no subnet
/// behind: it was created and removed again, and the bind is never sent after a refused member.
#[tokio::test]
async fn a_refused_line_of_a_subnet_add_is_undone_and_says_so() -> TestResult {
    for (refused, bind_sent) in [
        ("ipv6 subnet Home", false),
        ("ipv6 subnet Home mode", false),
        ("ipv6 subnet Home prefix", false),
        ("ipv6 subnet Home bind", true),
    ] {
        let added = add(&[refused], &[], false).await?;

        assert!(
            matches!(&added.error, OptionError::Removed { name, source: _ } if name == "Home"),
            "{refused}: {:?}",
            added.error
        );
        assert_eq!(
            added.error.left().map(|(key, name)| (key, name.to_owned())),
            Some((keys::DOMAINS_IPV6_SUBNET_REMOVED, "Home".to_owned())),
            "{refused}"
        );
        assert_eq!(added.left, Vec::<String>::new(), "{refused}");
        assert_eq!(added.removals, ["no ipv6 subnet Home"], "{refused}");
        let sent: Vec<_> = added.batches.concat();
        assert_eq!(
            sent.iter().any(|line| line.contains("bind")),
            bind_sent,
            "{refused}: {sent:?}"
        );
    }
    Ok(())
}

/// Lesson 1: the dangerous bind to the segment is a change of its own, sent only after the
/// subnet is built and read back.
#[tokio::test]
async fn the_bind_of_a_subnet_add_is_sent_as_a_second_change() -> TestResult {
    let fixture = Fixture::spawn(PROFILES[1]).await?;
    let mut changes = fixture.changes().await?;
    let added = SegmentOption::Ipv6Subnet(subnet(Ipv6Mode::Slaac)?);

    drop(options::apply(&mut changes, fixture.context(), &added).await?);

    let batches: Vec<Vec<String>> = fixture
        .handle()
        .request_log()
        .iter()
        .map(|record| {
            record
                .commands()
                .flatten()
                .filter(|line| line.starts_with("ipv6 subnet"))
                .map(str::to_owned)
                .collect::<Vec<_>>()
        })
        .filter(|lines| !lines.is_empty())
        .collect();
    assert_eq!(
        batches,
        [
            vec![
                "ipv6 subnet Home".to_owned(),
                "ipv6 subnet Home mode slaac".to_owned(),
                "ipv6 subnet Home prefix length 64".to_owned()
            ],
            vec!["ipv6 subnet Home bind Bridge0".to_owned()]
        ]
    );
    drop(changes);
    fixture.shutdown().await?;
    Ok(())
}

/// Lesson 1: a router that holds no subnet of that name after the refusal says it was not
/// created, and nothing is removed.
#[tokio::test]
async fn a_subnet_the_router_never_made_is_reported_as_not_created() -> TestResult {
    let added = add(&["ipv6 subnet Home"], &[], true).await?;

    assert!(
        matches!(&added.error, OptionError::NotCreated { name, source: _ } if name == "Home"),
        "{:?}",
        added.error
    );
    assert_eq!(
        added.error.left().map(|(key, _name)| key),
        Some(keys::DOMAINS_IPV6_SUBNET_NOT_CREATED)
    );
    assert_eq!(added.left, Vec::<String>::new());
    assert_eq!(added.removals, Vec::<String>::new());
    assert_eq!(added.batches.concat(), ["ipv6 subnet Home"]);
    Ok(())
}

/// Lessons 1 and 7: when the removal is refused too, the subnet is left unbound and the
/// error says to remove it by hand.
#[tokio::test]
async fn a_subnet_that_cannot_be_removed_is_left_unbound_and_reported() -> TestResult {
    let added = add(
        &["ipv6 subnet Home bind", "no ipv6 subnet Home"],
        &[],
        false,
    )
    .await?;

    assert!(
        matches!(&added.error, OptionError::NotRemoved { name, source: _, removal: _ } if name == "Home"),
        "{:?}",
        added.error
    );
    assert_eq!(
        added.error.left().map(|(key, _name)| key),
        Some(keys::DOMAINS_IPV6_SUBNET_NOT_REMOVED)
    );
    assert_eq!(
        added.left,
        ["ipv6 subnet Home", "mode slaac", "prefix length 64"],
        "built, never bound"
    );
    Ok(())
}

/// Lesson 6: a subnet that was there before the call is a change, not a creation: a refused
/// line removes nothing, the error says so, and the segment it was bound to is not changed by
/// a refused member.
#[tokio::test]
async fn a_subnet_that_was_there_before_the_call_is_never_removed() -> TestResult {
    let before = ["ipv6 subnet Home bind Bridge1"];
    for (refused, bound) in [
        ("ipv6 subnet Home mode", "bind Bridge1"),
        ("ipv6 subnet Home bind", "bind Bridge1"),
    ] {
        let added = add(&[refused], &before, false).await?;

        assert!(
            matches!(&added.error, OptionError::Existing { name, source: _ } if name == "Home"),
            "{refused}: {:?}",
            added.error
        );
        assert_eq!(
            added.error.left().map(|(key, _name)| key),
            Some(keys::DOMAINS_IPV6_SUBNET_EXISTING),
            "{refused}"
        );
        assert_eq!(added.removals, Vec::<String>::new(), "{refused}");
        assert!(
            added.left.iter().any(|line| line == bound),
            "{refused}: {:?}",
            added.left
        );
    }
    let changed = add(&["ipv6 subnet Home mode"], &before, false).await?;
    assert!(
        !changed
            .batches
            .concat()
            .iter()
            .any(|line| line.contains("bind")),
        "a refused member stops the change before the bind: {:?}",
        changed.batches
    );
    Ok(())
}
