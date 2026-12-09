//! A change whose line the router accepted but whose read-back could not be read is told from
//! one the router refused: the entry is looked at, and what kcc set is named.
//!
//! The router accepts the first line and then fails the download that reads it back, for each of
//! the twelve changes, and the entry is never more exposed than it was or than the mode asks.

#[expect(
    dead_code,
    reason = "the shared entry helpers; this suite needs part of them"
)]
#[path = "neighbour_race/entry.rs"]
mod entry;
#[expect(
    dead_code,
    reason = "the shared race helpers; this suite needs part of them"
)]
#[path = "neighbour_race/race.rs"]
mod race;
mod support;

#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    reason = "integration assertions define the compensation contract"
)]
mod tests {
    use kcc_domain::keendns::access::apply::apply_access;
    use kcc_testkit::{FaultInjection, model::Firmware};

    use crate::{
        entry::{MODES, Reference, STATES, held, plant},
        race::ended,
        support::{Fixture, TestResult},
    };

    /// How far an entry reaches: private, public behind its authentication, public.
    const fn exposure((public, auth): (bool, bool)) -> u8 {
        match (public, auth) {
            (false, _) => 0,
            (true, true) => 1,
            (true, false) => 2,
        }
    }

    /// Where each change ends when its first line was applied and not read back: a no-op is
    /// unchanged, a change of one line is applied, an opening is put back, and a closing stays
    /// private.
    #[tokio::test]
    async fn a_first_line_that_applied_and_was_not_read_back_is_named_for_what_it_left()
    -> TestResult {
        for from in STATES {
            for (mode, to) in MODES {
                let steps = Reference::of(from, mode).await?.carriers().len();
                let (kind, state) = match (from == to, steps, to.0) {
                    (true, _, _) => ("unchanged", from),
                    (false, 1, _) => ("applied", to),
                    (false, _, true) => ("restored", from),
                    (false, _, false) => ("left private", (false, from.1)),
                };
                let faults = FaultInjection::default().fail_read_matching("running-config.txt", 1);
                let fixture = Fixture::spawn_with_faults(Firmware::V5_1, faults).await?;
                plant(&fixture, from);
                let mut changes = fixture.changes().await?;

                let outcome = apply_access(&mut changes, fixture.context(), "app-1", mode)
                    .await
                    .map(drop);

                drop(changes);
                let now = held(&fixture)?.ok_or("the entry is gone")?;
                let case = format!("{from:?} -> {mode:?}: {outcome:?}, left {now:?}");
                assert_eq!(ended(&outcome), Some(kind), "{case}");
                assert_eq!(now, state, "{case}");
                assert!(
                    exposure(now) <= exposure(from).max(exposure(to)),
                    "{case}: more exposed than before or than asked"
                );
                fixture.shutdown().await?;
            }
        }
        Ok(())
    }
}
