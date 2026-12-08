//! A failed IPv6 subnet addition removes a subnet only when the addition made it and it still
//! holds what the addition set, whoever else acts on the router meanwhile.
//!
//! The foreign change lands when the request that is named shows in the router's log: before
//! that request's effect. The numbering of the requests is that of the clean addition (the
//! reads of the change set: #1 and #2 are its two conflict checks, #3 the refresh after the
//! build's read-backs, #4 the check of the bind) and of a refused line (the compensation's
//! adoption of the state follows, and then the removal's own check).

use kcc_domain::segments::options::{error::OptionError, model::Ipv6Mode};
use kcc_i18n::keys;
use kcc_testkit::FaultInjection;

use crate::{
    foreign::{
        EDITS, FOREIGN_HOME, add_while, add_with, backup, is_conflict, last_change, meddled,
        slow_router,
    },
    subnet,
    support::TestResult,
};

/// A subnet somebody else creates while the addition prepares is not the addition's: the
/// change that is refused as a conflict sent nothing, so nothing is removed.
///
/// The conflict is raised before the first line is sent: while the startup configuration is
/// downloaded for the backup, and at the second conflict check.
#[tokio::test]
async fn a_subnet_created_by_somebody_else_while_the_add_prepares_is_left_alone() -> TestResult {
    for (moment, before) in [
        (backup(1), &[][..]),
        (last_change(2), &[][..]),
        (backup(1), &["ipv6 subnet Home bind Bridge2"][..]),
    ] {
        let fixture = slow_router(FaultInjection::default(), before).await?;
        let seen = add_while(&fixture, &moment, &FOREIGN_HOME).await?;
        fixture.shutdown().await?;

        assert!(seen.accepted, "{moment:?}");
        assert!(
            matches!(&seen.outcome, Err(OptionError::NotCreated { name, source }) if name == "Home" && is_conflict(source)),
            "{moment:?} {before:?}: {:?}",
            seen.outcome
        );
        assert_eq!(
            seen.outcome
                .as_ref()
                .err()
                .and_then(OptionError::left)
                .map(|(key, _name)| key),
            Some(keys::DOMAINS_IPV6_SUBNET_NOT_CREATED)
        );
        assert_eq!(seen.sent, Vec::<String>::new(), "{moment:?}: nothing sent");
        assert_eq!(seen.removals, Vec::<String>::new(), "{moment:?}");
        for held in ["prefix length 56", "bind Bridge1"] {
            assert!(
                seen.left.iter().any(|line| line == held),
                "{moment:?}: the foreign {held} stays: {:?}",
                seen.left
            );
        }
    }
    Ok(())
}

/// A subnet somebody else made with the values the addition would set is not removed.
///
/// Nothing in the router tells it from the addition's own, so it is the conflict raised before
/// the first line was sent that protects it.
#[tokio::test]
async fn a_subnet_somebody_else_made_with_the_same_values_is_not_removed_when_nothing_was_sent()
-> TestResult {
    let same = [
        "ipv6 subnet Home",
        "ipv6 subnet Home mode slaac",
        "ipv6 subnet Home prefix length 64",
    ];
    for moment in [backup(1), last_change(2)] {
        let fixture = slow_router(FaultInjection::default(), &[]).await?;
        let seen = add_while(&fixture, &moment, &same).await?;
        fixture.shutdown().await?;

        assert!(seen.accepted, "{moment:?}");
        assert!(
            matches!(&seen.outcome, Err(OptionError::NotCreated { name, source }) if name == "Home" && is_conflict(source)),
            "{moment:?}: {:?}",
            seen.outcome
        );
        assert_eq!(seen.sent, Vec::<String>::new(), "{moment:?}: nothing sent");
        assert_eq!(seen.removals, Vec::<String>::new(), "{moment:?}");
        for held in ["mode slaac", "prefix length 64"] {
            assert!(
                seen.left.iter().any(|line| line == held),
                "{moment:?}: the foreign {held} stays: {:?}",
                seen.left
            );
        }
    }
    Ok(())
}

/// A subnet somebody else changed after kcc built it no longer holds what the addition set:
/// it is left alone, and the outcome says so.
///
/// The edit lands at the bind's conflict check, which refuses the bind; the compensation then
/// reads a subnet with another prefix, mode or segment.
#[tokio::test]
async fn a_subnet_somebody_else_changed_after_it_was_built_is_left_alone() -> TestResult {
    for (line, held) in EDITS {
        let seen = meddled(&[], &last_change(4), &[line]).await?;

        assert!(
            matches!(&seen.outcome, Err(OptionError::NotOurs { name, source }) if name == "Home" && is_conflict(source)),
            "{line}: {:?}",
            seen.outcome
        );
        assert_eq!(
            seen.outcome
                .as_ref()
                .err()
                .and_then(OptionError::left)
                .map(|(key, _name)| key),
            Some(keys::DOMAINS_IPV6_SUBNET_NOT_OURS),
            "{line}"
        );
        assert_eq!(seen.removals, Vec::<String>::new(), "{line}");
        assert!(
            seen.left.iter().any(|kept| kept == held),
            "{line}: the foreign edit stays: {:?}",
            seen.left
        );
    }
    Ok(())
}

/// A foreign change that spares what the build set does not stop the compensation: the
/// subnet kcc built is removed, and the other subnet stays.
#[tokio::test]
async fn a_foreign_change_to_another_subnet_still_removes_the_built_subnet() -> TestResult {
    let seen = meddled(&[], &last_change(4), &["ipv6 subnet Other mode dhcp"]).await?;

    assert!(
        matches!(&seen.outcome, Err(OptionError::Removed { name, source }) if name == "Home" && is_conflict(source)),
        "{:?}",
        seen.outcome
    );
    assert_eq!(seen.removals, ["no ipv6 subnet Home"]);
    assert_eq!(seen.left, ["ipv6 subnet Other", "mode dhcp"]);
    Ok(())
}

/// The number and the delegated prefix are members the addition may set, and a subnet that holds
/// another value of either was changed after it was built; one that still holds them is kcc's.
///
/// The refused `mode` line makes the compensation run, the edit lands at its adoption of the
/// router's state.
#[tokio::test]
async fn a_subnet_whose_number_or_delegation_somebody_else_changed_is_left_alone() -> TestResult {
    for (edit, held) in [
        (None, None),
        (Some("ipv6 subnet Home number 4"), Some("number 4")),
        (
            Some("ipv6 subnet Home prefix delegate 48"),
            Some("prefix delegate 48"),
        ),
    ] {
        let refused = FaultInjection::default().fail_parse_matching("ipv6 subnet Home mode", 1);
        let fixture = slow_router(refused, &[]).await?;
        let mut home = subnet(Ipv6Mode::Slaac)?;
        home.number = Some(3);
        home.delegate = Some(56);

        let seen = add_with(&fixture, home, &last_change(3), edit.as_slice()).await?;
        fixture.shutdown().await?;

        assert!(seen.accepted, "{edit:?}");
        if let Some(kept) = held {
            assert!(
                matches!(&seen.outcome, Err(OptionError::NotOurs { name, source: _ }) if name == "Home"),
                "{edit:?}: {:?}",
                seen.outcome
            );
            assert_eq!(seen.removals, Vec::<String>::new(), "{edit:?}");
            assert!(
                seen.left.iter().any(|line| line == kept),
                "{edit:?}: {:?}",
                seen.left
            );
        } else {
            assert!(
                matches!(&seen.outcome, Err(OptionError::Removed { name, source: _ }) if name == "Home"),
                "untouched: {:?}",
                seen.outcome
            );
            assert_eq!(seen.removals, ["no ipv6 subnet Home"]);
        }
    }
    Ok(())
}
