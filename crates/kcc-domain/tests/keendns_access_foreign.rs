//! Somebody else changes an entry while the compensation of a failed access change takes its
//! state or sends its restoring change: kcc touches nothing it did not set, and never publishes
//! an entry to make up for a failure.
//!
//! A reference run of each failure finds the moments of the compensation in the router's own
//! request log, so the sweep follows the code rather than numbers written down here.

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
    use kcc_config::config_text::{flatten, parse};
    use kcc_domain::keendns::access::{AccessMode, apply::apply_access};
    use kcc_testkit::FaultInjection;

    use crate::{
        race::{ended, last_change, logged, slow_router, while_meddling},
        support::{Fixture, TestResult},
    };

    /// What an entry holds: `security-level public` and `auth`.
    type Wire = (bool, bool);

    /// The lines that make `app-1` hold `wire`.
    fn plant(fixture: &Fixture, (public, auth): Wire) {
        let mut lines = vec!["ip http proxy app-1"];
        if public {
            lines.push("ip http proxy app-1 security-level public");
        }
        if auth {
            lines.push("ip http proxy app-1 auth");
        }
        for line in lines {
            assert!(fixture.handle().configure(line), "{line}");
        }
    }

    /// What `app-1` holds on the router now; none when the router lists no such entry.
    fn held(fixture: &Fixture) -> TestResult<Option<Wire>> {
        let ast = parse(&fixture.handle().running_config_text())?;
        let lines: Vec<String> = flatten(&ast).iter().map(ToString::to_string).collect();
        let has = |prefix: &str| lines.iter().any(|line| line.starts_with(prefix));
        Ok(has("ip http proxy app-1").then(|| {
            (
                has("ip http proxy app-1 security-level public"),
                has("ip http proxy app-1 auth"),
            )
        }))
    }

    /// The configuration lines kcc sent.
    fn sent(fixture: &Fixture) -> Vec<String> {
        fixture
            .handle()
            .request_log()
            .iter()
            .flat_map(|record| record.commands().flatten().map(str::to_owned))
            .filter(|line| !line.starts_with("show "))
            .collect()
    }

    /// One failing change: where the entry starts, what is asked, which line is refused.
    #[derive(Clone, Copy)]
    struct Failing {
        from: Wire,
        mode: AccessMode,
        refused: &'static str,
    }

    /// Runs the failing change on a slow router, with `meddling` made as the `moment` of the
    /// compensation comes, and returns how it ended with the router afterwards.
    async fn run(
        failing: Failing,
        moment: Option<(usize, &[&str])>,
    ) -> TestResult<(Option<&'static str>, Option<Wire>, Vec<String>)> {
        let faults = FaultInjection::default().fail_parse_matching(failing.refused, 1);
        let fixture = slow_router(faults).await?;
        plant(&fixture, failing.from);
        let mut changes = fixture.changes().await?;
        let work = apply_access(&mut changes, fixture.context(), "app-1", failing.mode);
        let outcome = match moment {
            Some((nth, lines)) => {
                Box::pin(while_meddling(&fixture, last_change(nth), lines, async {
                    work.await.map(drop)
                }))
                .await?
            }
            None => work.await.map(drop),
        };
        drop(changes);
        let result = (ended(&outcome), held(&fixture)?, sent(&fixture));
        fixture.shutdown().await?;
        Ok(result)
    }

    /// The moments of the compensation in the reference run of `failing`: the read of the
    /// router's state after the refused line, and the conflict check after the read of the entry.
    async fn moments(failing: Failing) -> TestResult<(usize, usize)> {
        let faults = FaultInjection::default().fail_parse_matching(failing.refused, 1);
        let fixture = slow_router(faults).await?;
        plant(&fixture, failing.from);
        let mut changes = fixture.changes().await?;
        let baseline = logged(&fixture, last_change(1));
        drop(apply_access(&mut changes, fixture.context(), "app-1", failing.mode).await);
        drop(changes);
        let log = fixture.handle().request_log();
        let refused_at = log
            .iter()
            .position(|record| {
                record
                    .commands()
                    .flatten()
                    .any(|line| line.contains(failing.refused))
            })
            .ok_or("the refused line was sent")?;
        let is_check = |record: &kcc_testkit::RequestRecord| {
            record.method().as_str() == "GET" && record.path() == "/rci/show/last-change"
        };
        let adoption = log
            .iter()
            .enumerate()
            .skip(refused_at.saturating_add(1))
            .find(|(_, record)| is_check(record))
            .map(|(index, _)| index)
            .ok_or("the compensation took the state")?;
        let before_adoption = log
            .iter()
            .take(adoption.saturating_add(1))
            .filter(|record| is_check(record))
            .count();
        fixture.shutdown().await?;
        let adopt = before_adoption.saturating_sub(baseline);
        Ok((adopt, adopt.saturating_add(1)))
    }

    /// The opening of a private entry whose second line is refused: the compensation puts it back.
    const OPENING: Failing = Failing {
        from: (false, false),
        mode: AccessMode::PasswordProtected,
        refused: "security-level public",
    };

    /// The closing of a protected entry whose second line is refused: never published again.
    const CLOSING: Failing = Failing {
        from: (true, true),
        mode: AccessMode::None,
        refused: "no ip http proxy app-1 auth",
    };

    /// What somebody else does, what it ends as, and what the entry holds afterwards.
    type Case = (&'static [&'static str], &'static str, Option<Wire>);

    /// An edit that lands before the compensation took the router's state is seen by its read.
    ///
    /// The restoring change is sent only for an entry that holds what the first change made.
    #[tokio::test]
    async fn an_edit_before_the_compensation_takes_the_state_is_seen_by_its_read() -> TestResult {
        let opening: [Case; 4] = [
            (
                &["no ip http proxy app-1 auth"],
                "unchanged",
                Some((false, false)),
            ),
            (
                &["ip http proxy app-1 security-level public"],
                "applied",
                Some((true, true)),
            ),
            (
                &[
                    "ip http proxy app-1 security-level public",
                    "no ip http proxy app-1 auth",
                ],
                "not ours",
                Some((true, false)),
            ),
            (&["no ip http proxy app-1"], "not ours", None),
        ];
        let closing: [Case; 2] = [
            (
                &["ip http proxy app-1 security-level public"],
                "unchanged",
                Some((true, true)),
            ),
            (&["no ip http proxy app-1"], "not ours", None),
        ];
        for (failing, cases) in [(OPENING, &opening[..]), (CLOSING, &closing[..])] {
            let (adopt, _check) = moments(failing).await?;
            for (lines, expected, left) in cases {
                let (kind, state, lines_sent) =
                    Box::pin(run(failing, Some((adopt, lines)))).await?;

                assert_eq!(kind, Some(*expected), "{lines:?}");
                assert_eq!(state, *left, "{lines:?}");
                assert!(
                    lines_sent.iter().all(
                        |line| line != "no ip http proxy app-1 auth" || failing.refused == line
                    ),
                    "{lines:?}: a restoring change was sent: {lines_sent:?}"
                );
                assert!(
                    !lines_sent
                        .iter()
                        .any(|line| line.contains("security-level public")
                            && failing.refused != "security-level public"),
                    "{lines:?}: the compensation published the entry: {lines_sent:?}"
                );
            }
        }
        Ok(())
    }

    /// An edit that lands after the compensation took the state is refused by the restoring
    /// change's own conflict check: the entry keeps the edit and nothing is sent over it.
    #[tokio::test]
    async fn an_edit_at_the_restoring_changes_own_check_is_not_overwritten() -> TestResult {
        let (_adopt, check) = moments(OPENING).await?;
        for lines in [
            &["ip http proxy app-1 security-level public"][..],
            &["no ip http proxy app-1 auth"],
            &["no ip http proxy app-1"],
        ] {
            let (kind, _state, lines_sent) = Box::pin(run(OPENING, Some((check, lines)))).await?;

            assert_eq!(kind, Some("not restored"), "{lines:?}");
            assert!(
                !lines_sent
                    .iter()
                    .any(|line| line == "no ip http proxy app-1 auth"),
                "{lines:?}: the restoring change was sent over the edit: {lines_sent:?}"
            );
        }
        Ok(())
    }

    /// A change somebody else makes before the first line is sent is the workflow's own conflict.
    ///
    /// Nothing of ours is on the router: the outcome is "unchanged", and nothing is read or sent.
    #[tokio::test]
    async fn a_conflict_before_the_first_line_leaves_nothing_of_ours_to_undo() -> TestResult {
        let failing = Failing {
            refused: "a line that is never sent",
            ..OPENING
        };
        // The first change's own conflict check is the second read of `show last-change`: the
        // first is the preparation before it.
        let (kind, state, lines_sent) = Box::pin(run(
            failing,
            Some((2, &["ip http proxy app-1 security-level public"])),
        ))
        .await?;

        assert_eq!(kind, Some("unchanged"));
        assert_eq!(state, Some((true, false)), "the edit is kept");
        assert_eq!(lines_sent, Vec::<String>::new(), "nothing of ours was sent");
        Ok(())
    }

    /// With nobody else acting, the same failures end as the compensation's design says.
    #[tokio::test]
    async fn without_anybody_else_the_failures_end_restored_and_left_private() -> TestResult {
        let (opened, opened_state, _opened_lines) = Box::pin(run(OPENING, None)).await?;
        assert_eq!(
            (opened, opened_state),
            (Some("restored"), Some((false, false)))
        );
        let (closed, closed_state, _closed_lines) = Box::pin(run(CLOSING, None)).await?;
        assert_eq!(
            (closed, closed_state),
            (Some("left private"), Some((false, true)))
        );
        Ok(())
    }
}
