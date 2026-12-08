//! Somebody else acting at every request of an IPv6 subnet addition, and a router that cannot
//! be read after the addition failed.
//!
//! A clean addition lists the requests it makes. For each of them, and for each thing somebody
//! else can do (create the subnet, edit what the addition set, bind it elsewhere, delete it,
//! change another subnet), the addition runs again with that done when the request shows in
//! the router's log. Whatever happens, a subnet that is not the addition's is not removed.

use core::cmp::Ordering;

use kcc_domain::segments::options::error::OptionError;
use kcc_i18n::keys;
use kcc_testkit::FaultInjection;

use crate::{
    foreign::{FOREIGN_HOME, Moment, add, add_while, clean_addition, slow_router},
    support::TestResult,
};

/// What somebody else does.
struct Meddling {
    /// The lines they make on the router.
    lines: &'static [&'static str],
    /// The line their change leaves on the router, which nothing of the addition writes again
    /// once its build was sent.
    kept: Option<&'static str>,
    /// Whether they delete the subnet: there is nothing to delete before the build.
    deletes: bool,
}

/// The things somebody else can do to the addition of `Home`.
const MEDDLINGS: [Meddling; 6] = [
    Meddling {
        lines: &FOREIGN_HOME,
        kept: Some("prefix length 56"),
        deletes: false,
    },
    Meddling {
        lines: &["ipv6 subnet Home prefix length 56"],
        kept: Some("prefix length 56"),
        deletes: false,
    },
    Meddling {
        lines: &["ipv6 subnet Home mode dhcp"],
        kept: Some("mode dhcp"),
        deletes: false,
    },
    Meddling {
        lines: &["ipv6 subnet Home bind Bridge1"],
        kept: None,
        deletes: false,
    },
    Meddling {
        lines: &["no ipv6 subnet Home"],
        kept: None,
        deletes: true,
    },
    Meddling {
        lines: &["ipv6 subnet Other mode dhcp"],
        kept: Some("mode dhcp"),
        deletes: false,
    },
];

/// Where a request is in the addition.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Phase {
    /// Before the build is sent: nothing of the addition is on the router.
    Before,
    /// The build itself: somebody else's change lands before the router runs it.
    Build,
    /// After the build was sent.
    After,
}

impl Phase {
    /// The phase of the `index`th request of an addition whose build is the `build`th.
    fn of(index: usize, build: usize) -> Self {
        match index.cmp(&build) {
            Ordering::Less => Self::Before,
            Ordering::Equal => Self::Build,
            Ordering::Greater => Self::After,
        }
    }
}

/// Runs the addition with `meddling` done at `moment` and checks what it left.
async fn row(
    meddling: &Meddling,
    (moment, phase): (&Moment, Phase),
    before: &[&str],
) -> TestResult {
    let existing = !before.is_empty();
    let fixture = slow_router(FaultInjection::default(), before).await?;
    let seen = add_while(&fixture, moment, meddling.lines).await?;
    fixture.shutdown().await?;
    let at = format!(
        "{moment:?} {phase:?} {:?} existing={existing}",
        meddling.lines
    );
    if meddling.deletes && !existing && phase == Phase::Before {
        return Ok(());
    }
    if existing {
        assert_eq!(
            seen.removals,
            Vec::<String>::new(),
            "{at}: it was there before"
        );
    }
    match phase {
        // Nothing of the addition is on the router yet, and no line of it was refused: whatever
        // lands between the second conflict check and the build is overwritten by the build
        // (a window no client can close), and a change that lands earlier is a conflict that
        // sent nothing.
        Phase::Before | Phase::Build => {
            assert_eq!(seen.removals, Vec::<String>::new(), "{at}");
            if let Err(error) = &seen.outcome {
                assert!(
                    matches!(
                        error,
                        OptionError::NotCreated { name: _, source: _ } | OptionError::Workflow(_)
                    ) && seen.sent.is_empty(),
                    "{at}: {error:?} {:?}",
                    seen.sent
                );
            }
        }
        Phase::After => {
            assert!(seen.accepted || meddling.deletes, "{at}");
            if let Some(kept) = meddling.kept {
                assert!(
                    seen.left.iter().any(|line| line == kept),
                    "{at}: {kept} is not somebody else's to lose: {:?} {:?}",
                    seen.left,
                    seen.outcome
                );
            }
            // Only a change to another subnet, or the subnet's deletion, leaves the subnet
            // kcc built to be removed; every other change makes it somebody else's.
            let spares = meddling.lines.iter().all(|line| line.contains("Other"));
            if !spares && !meddling.deletes {
                assert_eq!(
                    seen.removals,
                    Vec::<String>::new(),
                    "{at}: {:?}",
                    seen.outcome
                );
            }
        }
    }
    Ok(())
}

/// Somebody else acts at every request of the addition: at none of them is a subnet that the
/// addition did not make, or that no longer holds what it set, removed.
#[tokio::test]
async fn somebody_else_acting_at_every_request_of_the_addition_loses_nothing_that_is_theirs()
-> TestResult {
    for before in [
        &[][..],
        &[
            "ipv6 subnet Home",
            "ipv6 subnet Home bind Bridge2",
            "ipv6 subnet Home prefix length 48",
        ][..],
    ] {
        let clean = clean_addition(before).await?;
        let build = *clean.changes.first().ok_or("the addition has a build")?;
        for (index, moment) in clean.moments.iter().enumerate() {
            let at = (moment, Phase::of(index, build));
            let [create, prefix, mode, bind, delete, other] = &MEDDLINGS;
            tokio::try_join!(
                row(create, at, before),
                row(prefix, at, before),
                row(mode, at, before),
                row(bind, at, before),
                row(delete, at, before),
                row(other, at, before),
            )?;
        }
    }
    Ok(())
}

/// A router that cannot be read after the failure keeps whatever it holds, and the outcome
/// says only what is known.
///
/// The router answers HTTP 500 from the change that fails on, so the compensation cannot read
/// the router's state to see whether the subnet is the addition's: it removes nothing. The
/// build and the bind are each the change that fails.
#[tokio::test]
async fn a_router_that_cannot_be_read_after_a_failure_is_left_as_it_is_and_the_outcome_says_so()
-> TestResult {
    let clean = clean_addition(&[]).await?;
    for change in &clean.changes {
        let healthy = u64::try_from(clean.before.saturating_add(*change))?;
        let faults = FaultInjection::default().fail_after_requests(healthy);
        let fixture = slow_router(faults, &[]).await?;
        let seen = add(&fixture).await?;
        fixture.shutdown().await?;

        assert!(
            matches!(&seen.outcome, Err(OptionError::Unread { name, source: _ }) if name == "Home"),
            "change at {change}: {:?}",
            seen.outcome
        );
        assert_eq!(
            seen.outcome
                .as_ref()
                .err()
                .and_then(OptionError::left)
                .map(|(key, _name)| key),
            Some(keys::DOMAINS_IPV6_SUBNET_UNREAD)
        );
        assert_eq!(seen.removals, Vec::<String>::new(), "change at {change}");
    }
    Ok(())
}
