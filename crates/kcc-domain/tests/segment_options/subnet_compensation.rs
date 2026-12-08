//! What the compensation of a failed IPv6 subnet addition does when somebody else acts.
//!
//! It covers the order in which the compensation takes the router's state and proves the subnet
//! is the addition's, the removal's own conflict check, the bind that is read back against the
//! build, and a subnet bound before the addition bound it.
//!
//! The numbering of the router's state reads is that of `subnet_foreign`: #1 and #2 are the
//! two conflict checks, #3 the refresh after the build's read-backs, #4 the check of the bind;
//! after a refused line the compensation's adoption of the state follows, and then the
//! removal's own check.

use kcc_domain::segments::options::error::OptionError;

use crate::{
    foreign::{EDITS, FOREIGN_HOME, Moment, is_conflict, last_change, meddled, refused_addition},
    support::TestResult,
};

/// A foreign edit that lands before the compensation takes the router's state is read, not
/// swallowed: ownership is proved after the state is taken.
///
/// Each refused line makes the compensation run: the build's `mode` (the adoption is the third
/// read of the router's state), and the bind (the fifth). A foreign edit of the prefix, the mode
/// or the segment at that read ends with the subnet left alone.
#[tokio::test]
async fn a_subnet_somebody_else_edits_before_the_compensation_takes_its_state_is_left_alone()
-> TestResult {
    for (refused, adoption) in [("ipv6 subnet Home mode", 3), ("ipv6 subnet Home bind", 5)] {
        for (line, held) in EDITS {
            let seen = meddled(&[refused], &last_change(adoption), &[line]).await?;

            assert!(
                matches!(&seen.outcome, Err(OptionError::NotOurs { name, source: _ }) if name == "Home"),
                "{refused} / {line}: {:?}",
                seen.outcome
            );
            assert_eq!(seen.removals, Vec::<String>::new(), "{refused} / {line}");
            assert!(
                seen.left.iter().any(|kept| kept == held),
                "{refused} / {line}: {:?}",
                seen.left
            );
        }
    }
    Ok(())
}

/// A foreign edit that lands at the removal's own conflict check is refused by that check:
/// nothing is removed, and the removal's error says why.
#[tokio::test]
async fn a_subnet_somebody_else_edits_at_the_removals_own_check_is_not_removed() -> TestResult {
    for (refused, check) in [("ipv6 subnet Home mode", 4), ("ipv6 subnet Home bind", 6)] {
        let edit = "ipv6 subnet Home prefix length 56";
        let seen = meddled(&[refused], &last_change(check), &[edit]).await?;

        assert!(
            matches!(&seen.outcome, Err(OptionError::NotRemoved { name, source: _, removal }) if name == "Home" && is_conflict(removal)),
            "{refused}: {:?}",
            seen.outcome
        );
        assert_eq!(seen.removals, Vec::<String>::new(), "{refused}");
        assert!(
            seen.left.iter().any(|kept| kept == "prefix length 56"),
            "{refused}: {:?}",
            seen.left
        );
    }
    Ok(())
}

/// A subnet that is bound before the addition sent its bind is not the one it built: a bind that
/// is found there, even to the segment the addition binds to, is somebody else's.
///
/// The build never binds, so the bind is somebody else's after a refused build line; and a bind
/// that was refused before it was sent (the router changed since kcc took its state) never
/// went out, so the bind found is somebody else's too.
#[tokio::test]
async fn a_subnet_that_is_bound_before_the_addition_binds_it_is_left_alone() -> TestResult {
    for (refused, moment) in [
        (&["ipv6 subnet Home mode"][..], last_change(3)),
        (&[][..], last_change(4)),
    ] {
        let seen = meddled(refused, &moment, &["ipv6 subnet Home bind Bridge0"]).await?;

        assert!(
            matches!(&seen.outcome, Err(OptionError::NotOurs { name, source: _ }) if name == "Home"),
            "{refused:?} {moment:?}: {:?}",
            seen.outcome
        );
        assert_eq!(seen.removals, Vec::<String>::new(), "{refused:?}");
        assert!(
            seen.left.iter().any(|kept| kept == "bind Bridge0"),
            "{refused:?}: {:?}",
            seen.left
        );
    }
    Ok(())
}

/// A foreign edit made while the build is read back is not reported as built.
///
/// The refresh that follows the read-backs adopts the edit, so the bind is read back against
/// everything the build set, and a subnet that no longer holds it is left alone. The edit lands
/// at the refresh; kcc's own bind line was sent by then, so the subnet stays bound, with the
/// foreign value, and the outcome says it was left alone.
#[tokio::test]
async fn a_subnet_somebody_else_edited_while_the_build_was_read_back_is_not_reported_as_built()
-> TestResult {
    let [prefix, mode, _bind] = EDITS;
    for (line, held) in [prefix, mode] {
        let seen = meddled(&[], &last_change(3), &[line]).await?;

        assert!(
            matches!(&seen.outcome, Err(OptionError::NotOurs { name, source: _ }) if name == "Home"),
            "{line}: {:?}",
            seen.outcome
        );
        assert_eq!(seen.removals, Vec::<String>::new(), "{line}");
        assert!(
            seen.left.iter().any(|kept| kept == held),
            "{line}: {:?}",
            seen.left
        );
        assert!(
            seen.sent.iter().any(|sent| sent.contains("bind Bridge0")),
            "{line}: kcc's own bind was sent: {:?}",
            seen.sent
        );
    }
    Ok(())
}

/// What somebody else does while the compensation runs.
struct Meddling {
    /// The lines they make on the router.
    lines: &'static [&'static str],
    /// The line of theirs that is on the router afterwards, if any.
    kept: Option<&'static str>,
    /// Whether they spare the subnet kcc built, which may then still be removed.
    spares: bool,
}

/// The things somebody else can do to the subnet kcc built, and to another one.
const MEDDLINGS: [Meddling; 6] = [
    Meddling {
        lines: &["ipv6 subnet Home prefix length 56"],
        kept: Some("prefix length 56"),
        spares: false,
    },
    Meddling {
        lines: &["ipv6 subnet Home mode dhcp"],
        kept: Some("mode dhcp"),
        spares: false,
    },
    Meddling {
        lines: &["ipv6 subnet Home bind Bridge1"],
        kept: Some("bind Bridge1"),
        spares: false,
    },
    Meddling {
        lines: &FOREIGN_HOME,
        kept: Some("bind Bridge1"),
        spares: false,
    },
    Meddling {
        lines: &["no ipv6 subnet Home"],
        kept: None,
        spares: false,
    },
    Meddling {
        lines: &["ipv6 subnet Other mode dhcp"],
        kept: Some("mode dhcp"),
        spares: true,
    },
];

/// Runs the addition with `refused` refused once and `meddling` done at `moment` of the
/// compensation, and checks what was removed.
async fn row(refused: &str, moment: &Moment, meddling: &Meddling) -> TestResult {
    let seen = meddled(&[refused], moment, meddling.lines).await?;
    let at = format!(
        "{refused} / {moment:?} / {:?}: {:?}",
        meddling.lines, seen.outcome
    );

    assert!(
        seen.accepted,
        "{at}: the router refused somebody else's change"
    );
    let left_alone = matches!(
        &seen.outcome,
        Err(OptionError::NotOurs { name: _, source: _ }
            | OptionError::NotCreated { name: _, source: _ })
    );
    let refused_as_changed = matches!(
        &seen.outcome,
        Err(OptionError::NotRemoved { name: _, source: _, removal }) if is_conflict(removal)
    );
    let removed = matches!(
        &seen.outcome,
        Err(OptionError::Removed { name: _, source: _ })
    );
    assert!(left_alone || refused_as_changed || removed, "{at}");
    if removed {
        assert!(meddling.spares, "{at}: the subnet was not kcc's to remove");
        assert_eq!(seen.removals, ["no ipv6 subnet Home"], "{at}");
    } else {
        assert_eq!(seen.removals, Vec::<String>::new(), "{at}");
    }
    if let Some(kept) = meddling.kept {
        assert!(
            seen.left.iter().any(|line| line == kept),
            "{at}: {:?}",
            seen.left
        );
    }
    Ok(())
}

/// Somebody else acts at every request of the compensation, between the refused line and the
/// removal, and loses nothing that is theirs.
///
/// Whatever they do to the subnet, no subnet that is not kcc's is removed, and one that is
/// kcc's is removed only when nothing of it changed. The removal's own request is left out: a change that lands while it is on its way is
/// removed with the subnet, a window no client can close.
#[tokio::test]
async fn somebody_else_acting_at_every_request_of_the_compensation_loses_nothing_that_is_theirs()
-> TestResult {
    for refused in [
        "ipv6 subnet Home",
        "ipv6 subnet Home mode",
        "ipv6 subnet Home prefix",
        "ipv6 subnet Home bind",
    ] {
        let clean = refused_addition(refused).await?;
        let [.., failed, removal] = clean.changes.as_slice() else {
            return Err("the compensation sends a removal".into());
        };
        let compensation: Vec<&Moment> = clean
            .moments
            .iter()
            .take(*removal)
            .skip(failed.saturating_add(1))
            .collect();
        assert!(
            compensation.len() >= 3,
            "{refused}: the adoption, the read and the removal's check: {compensation:?}"
        );
        for moment in compensation {
            let [prefix, mode, bind, create, delete, other] = &MEDDLINGS;
            tokio::try_join!(
                row(refused, moment, prefix),
                row(refused, moment, mode),
                row(refused, moment, bind),
                row(refused, moment, create),
                row(refused, moment, delete),
                row(refused, moment, other),
            )?;
        }
    }
    Ok(())
}
