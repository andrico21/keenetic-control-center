//! A refused first line leaves nothing of kcc's on the entry: what somebody else makes of the
//! entry meanwhile is never taken for the first change, and never put back.
//!
//! The router refuses the first line of each of the twelve changes while somebody else edits
//! the entry. The moments of the edits are found in the request log of a reference run, from
//! the conflict check to the refused line's own request, not written down here.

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
    use kcc_testkit::FaultInjection;
    use tokio::task::JoinSet;

    use crate::{
        entry::{EDITS, MODES, Reference, STATES, Wire, after, held, plant, sent},
        race::{Moment, ended, slow_router, while_meddling},
        support::TestResult,
    };

    /// Refuses `first` while somebody else makes `edit` as `at` arrives; says what went wrong,
    /// if anything did.
    async fn run(
        (from, mode): (Wire, AccessMode),
        first: &str,
        at: Moment,
        edit: &'static [&'static str],
    ) -> TestResult<Option<String>> {
        let fixture = slow_router(FaultInjection::default().fail_parse_matching(first, 1)).await?;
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
        let expected = after(from, edit).await?;
        let clean = kind == Some("unchanged")
            && state == expected
            && lines.iter().all(|line| line == first);
        Ok((!clean).then(|| {
            format!(
                "{from:?} -> {mode:?}, {first:?} refused, {edit:?}: ended {kind:?}, entry {state:?} \
                 (somebody else left {expected:?}), sent {lines:?}"
            )
        }))
    }

    /// Every edit at the refused line's own request, and one at each request before it, for one
    /// change.
    async fn transition(from: Wire, mode: AccessMode) -> TestResult<Vec<String>> {
        let reference = Reference::of(from, mode).await?;
        let first = reference.line(0)?;
        let carrier = *reference
            .carriers()
            .first()
            .ok_or("the change sent no line")?;
        let moments = reference.moments(reference.last_read_before(0)?, carrier)?;
        let own = moments.len().saturating_sub(1);
        let mut runs = JoinSet::new();
        for (index, at) in moments.into_iter().enumerate() {
            let (line, edits) = (first.clone(), if index == own { EDITS.len() } else { 1 });
            drop(runs.spawn(async move {
                let mut wrong = Vec::new();
                for edit in EDITS.iter().take(edits) {
                    wrong.extend(run((from, mode), &line, at, edit).await?);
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

    /// A refused first line means kcc set nothing: the outcome is "unchanged", the line that was
    /// refused is the only one sent, and the entry is as somebody else left it.
    ///
    /// Twelve changes, each with the edit landing at every request from the conflict check to the
    /// refused line: a state that happens to equal what the first line would have made is never
    /// taken for kcc's, so no restoring line is sent over it.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_refused_first_line_leaves_nothing_of_ours_whatever_somebody_else_does() -> TestResult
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
}
