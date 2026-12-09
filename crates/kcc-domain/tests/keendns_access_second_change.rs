//! A second change of an access mode is sent only to an entry that still holds what the first
//! change made: an edit that lands while the first change is read back stops it.
//!
//! The central refresh that follows a change's read-backs takes the router's state as it is, so
//! the second change's own conflict check cannot see an edit made meanwhile. The entry is read
//! again right before the second change is sent. The moments of the edits are found in the
//! request log of a reference run, between the two changes.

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
    use kcc_domain::keendns::access::{AccessMode, apply::apply_access};
    use kcc_testkit::{FaultInjection, model::Firmware};
    use tokio::task::JoinSet;

    use crate::{
        entry::{EDITS, MODES, Reference, STATES, Wire, after, held, plant, sent},
        race::{Moment, ended, slow_router, while_meddling},
        support::{Fixture, TestResult},
    };

    /// Runs the change with `edit` made as `at` arrives, between its two changes; says what went
    /// wrong, if anything did.
    async fn run(
        (from, mode): (Wire, AccessMode),
        (first, at, edit): (&str, Moment, &'static [&'static str]),
    ) -> TestResult<Option<String>> {
        let fixture = slow_router(FaultInjection::default()).await?;
        plant(&fixture, from);
        let mut changes = fixture.changes().await?;
        let work = apply_access(&mut changes, fixture.context(), "app-1", mode);
        let outcome = Box::pin(while_meddling(&fixture, at, edit, async {
            work.await.map(drop)
        }))
        .await?;
        drop(changes);
        let (kind, state, lines) = (ended(&outcome), held(&fixture)?, sent(&fixture));
        fixture.shutdown().await?;
        let middle = after(from, &[first]).await?;
        let expected = after(from, &[&[first][..], edit].concat()).await?;
        let stopped = state == expected && lines.iter().all(|line| line == first) && kind.is_some();
        Ok((expected != middle && !stopped).then(|| {
            format!(
                "{from:?} -> {mode:?}, {edit:?} after {first:?}: ended {kind:?}, entry {state:?} \
                 (somebody else left {expected:?}), sent {lines:?}"
            )
        }))
    }

    /// Every edit at every request between the two changes of one change.
    async fn transition(from: Wire, mode: AccessMode) -> TestResult<Vec<String>> {
        let reference = Reference::of(from, mode).await?;
        let (Some(first_at), Some(second_at)) =
            (reference.carriers().first(), reference.carriers().get(1))
        else {
            return Ok(Vec::new());
        };
        let first = reference.line(0)?;
        let moments = reference.moments(*first_at, second_at.saturating_sub(1))?;
        let mut runs = JoinSet::new();
        for at in moments {
            let line = first.clone();
            drop(runs.spawn(async move {
                let mut wrong = Vec::new();
                for edit in EDITS {
                    wrong.extend(run((from, mode), (&line, at, edit)).await?);
                }
                TestResult::Ok(wrong)
            }));
        }
        let mut wrong = Vec::new();
        while let Some(done) = runs.join_next().await {
            wrong.extend(done??);
        }
        Ok(wrong)
    }

    /// An entry that somebody else changed after the first change is not sent the second.
    ///
    /// Every change of two lines, with each edit landing at every request between them: where the
    /// edit leaves the entry other than the first change made it, the second line is never sent
    /// and the entry stays as the edit left it.
    #[tokio::test(flavor = "multi_thread")]
    async fn an_edit_made_while_the_first_change_is_read_back_stops_the_second_change() -> TestResult
    {
        let mut changes = JoinSet::new();
        for from in STATES {
            for (mode, _) in MODES {
                drop(changes.spawn(transition(from, mode)));
            }
        }
        let mut wrong = Vec::new();
        while let Some(done) = changes.join_next().await {
            wrong.extend(done??);
        }

        assert!(wrong.is_empty(), "{wrong:#?}");
        Ok(())
    }

    /// An entry that cannot be read right before the second change is not sent the second change.
    ///
    /// The router stops answering at the entry's re-read, found in the request log of a reference
    /// run: the change ends as unread, with its first line sent and nothing after the failed read.
    #[tokio::test]
    async fn an_entry_that_cannot_be_read_again_is_not_sent_the_second_change() -> TestResult {
        let from = (false, false);
        let mode = AccessMode::PasswordProtected;
        let reference = Reference::of(from, mode).await?;
        let reread = reference.last_read_before(1)?;
        let fixture = Fixture::spawn_with_faults(
            Firmware::V5_1,
            FaultInjection::default().fail_after_requests(u64::try_from(reread)?),
        )
        .await?;
        plant(&fixture, from);
        let mut changes = fixture.changes().await?;

        let outcome = apply_access(&mut changes, fixture.context(), "app-1", mode)
            .await
            .map(drop);

        assert_eq!(ended(&outcome), Some("unread"), "{outcome:?}");
        assert_eq!(sent(&fixture), vec![reference.line(0)?]);
        assert_eq!(fixture.handle().request_log().len(), reread + 1);
        drop(changes);
        fixture.shutdown().await?;
        Ok(())
    }
}
