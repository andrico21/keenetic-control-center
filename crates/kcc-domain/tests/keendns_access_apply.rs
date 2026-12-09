//! Changing the remote-access mode of a published entry as two changes: an entry is protected
//! before it is published, a refused line never leaves it more exposed than it was or than the
//! requested mode makes it, and what is left is named.

mod support;

#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    reason = "integration assertions define the KeenDNS access contract"
)]
mod tests {
    use kcc_app::workflow::{CliChangeResult, WorkflowError};
    use kcc_config::config_text::{flatten, parse};
    use kcc_domain::keendns::access::{
        AccessMode,
        apply::{AccessError, apply_access},
    };
    use kcc_i18n::keys;
    use kcc_testkit::{FaultInjection, model::Firmware};

    use crate::support::{Fixture, PROFILES, TestResult};

    /// What an entry holds: `security-level public` and `auth`.
    type Wire = (bool, bool);

    /// The four states an entry can start in, with the lines that make each.
    const STATES: [(&str, Wire); 4] = [
        ("private", (false, false)),
        ("private with auth", (false, true)),
        ("unrestricted", (true, false)),
        ("password", (true, true)),
    ];

    /// The three modes a change can ask for, with the state each makes.
    const MODES: [(AccessMode, Wire); 3] = [
        (AccessMode::None, (false, false)),
        (AccessMode::Unrestricted, (true, false)),
        (AccessMode::PasswordProtected, (true, true)),
    ];

    /// How `outcome` ended, as a word; none for a refusal before anything was sent.
    fn kind(outcome: &Result<CliChangeResult, AccessError>) -> Option<&'static str> {
        Some(match outcome.as_ref().err()? {
            AccessError::Unchanged { source: _ } => "unchanged",
            AccessError::Applied { source: _ } => "applied",
            AccessError::Restored { source: _ } => "restored",
            AccessError::LeftPrivate { source: _ } => "left private",
            AccessError::NotRestored {
                source: _,
                restore: _,
            } => "not restored",
            AccessError::NotOurs { source: _ } => "not ours",
            AccessError::Unread { source: _ } => "unread",
            AccessError::Domain(_) | _ => return None,
        })
    }

    /// How far an entry reaches: private, public behind its authentication, public.
    const fn exposure((public, auth): Wire) -> u8 {
        match (public, auth) {
            (false, _) => 0,
            (true, true) => 1,
            (true, false) => 2,
        }
    }

    /// Makes the entry `app-1` hold `wire` on `fixture`, beside a private neighbour.
    fn plant(fixture: &Fixture, (public, auth): Wire) {
        let mut lines = vec![
            "ip http proxy app-1".to_owned(),
            "ip http proxy app-2".to_owned(),
        ];
        if public {
            lines.push("ip http proxy app-1 security-level public".to_owned());
        }
        if auth {
            lines.push("ip http proxy app-1 auth".to_owned());
        }
        for line in lines {
            assert!(fixture.handle().configure(&line), "{line}");
        }
    }

    /// What `app-1` holds on the router now.
    fn held(fixture: &Fixture) -> TestResult<Wire> {
        let ast = parse(&fixture.handle().running_config_text())?;
        let lines: Vec<String> = flatten(&ast).iter().map(ToString::to_string).collect();
        let has = |prefix: &str| lines.iter().any(|line| line.starts_with(prefix));
        Ok((
            has("ip http proxy app-1 security-level public"),
            has("ip http proxy app-1 auth"),
        ))
    }

    /// The configuration lines the router was sent after `before` requests.
    fn sent(fixture: &Fixture, before: usize) -> Vec<String> {
        fixture
            .handle()
            .request_log()
            .iter()
            .skip(before)
            .flat_map(|record| record.commands().flatten().map(str::to_owned))
            .collect()
    }

    /// The lines each change of `from` to `mode` sends, in order.
    fn plan_lines(from: Wire, to: Wire) -> Vec<&'static str> {
        const AUTH: &str = "ip http proxy app-1 auth";
        const NO_AUTH: &str = "no ip http proxy app-1 auth";
        const PUBLIC: &str = "ip http proxy app-1 security-level public";
        const PRIVATE: &str = "ip http proxy app-1 security-level private";
        let auth = if to.1 { AUTH } else { NO_AUTH };
        let level = if to.0 { PUBLIC } else { PRIVATE };
        let mut steps = Vec::new();
        let order = if to.0 { [true, false] } else { [false, true] };
        for protecting in order {
            match (protecting, from.1 != to.1, from.0 != to.0) {
                (true, true, _) => steps.push(auth),
                (false, _, true) => steps.push(level),
                (true | false, _, _) => {}
            }
        }
        if steps.is_empty() {
            steps.push(level);
        }
        steps
    }

    /// Every one of the twelve changes is applied, in the order that protects first, and the
    /// neighbour keeps its own lines.
    #[tokio::test]
    async fn each_change_applies_its_lines_in_the_order_that_protects_first() -> TestResult {
        for firmware in PROFILES {
            for (state, from) in STATES {
                for (mode, to) in MODES {
                    let fixture = Fixture::spawn(firmware).await?;
                    plant(&fixture, from);
                    let before = fixture.handle().request_log().len();
                    let mut changes = fixture.changes().await?;

                    let outcome =
                        apply_access(&mut changes, fixture.context(), "app-1", mode).await;

                    drop(changes);
                    assert!(
                        outcome.is_ok(),
                        "{firmware:?} {state} -> {mode:?}: {outcome:?}"
                    );
                    assert_eq!(held(&fixture)?, to, "{firmware:?} {state} -> {mode:?}");
                    assert_eq!(
                        sent(&fixture, before),
                        plan_lines(from, to),
                        "{firmware:?} {state} -> {mode:?}"
                    );
                    fixture.shutdown().await?;
                }
            }
        }
        Ok(())
    }

    /// The outcome and the state left, for each refused line of each change.
    ///
    /// A refused line of a closing leaves the entry private; a refused second line of an
    /// opening puts the first back; and no refusal leaves an entry more exposed than it was
    /// or than the mode asked for.
    #[tokio::test]
    async fn a_refused_line_never_leaves_the_entry_more_exposed() -> TestResult {
        for (state, from) in STATES {
            for (mode, to) in MODES {
                let lines = plan_lines(from, to);
                for (index, refused) in lines.iter().enumerate() {
                    let faults = FaultInjection::default().fail_parse_matching(*refused, 1);
                    let fixture = Fixture::spawn_with_faults(Firmware::V5_1, faults).await?;
                    plant(&fixture, from);
                    let mut changes = fixture.changes().await?;

                    let outcome =
                        apply_access(&mut changes, fixture.context(), "app-1", mode).await;

                    drop(changes);
                    let now = held(&fixture)?;
                    let case = format!("{state} -> {mode:?}, refused {refused}: {outcome:?}");
                    assert!(
                        exposure(now) <= exposure(from).max(exposure(to)),
                        "{case}: left {now:?}"
                    );
                    let (expected_kind, expected_state) = match (index, !to.0) {
                        (0, _) => ("unchanged", from),
                        (_, false) => ("restored", from),
                        (_, true) => ("left private", (false, from.1)),
                    };
                    assert_eq!(kind(&outcome), Some(expected_kind), "{case}");
                    assert_eq!(now, expected_state, "{case}");
                    fixture.shutdown().await?;
                }
            }
        }
        Ok(())
    }

    /// The outcome of each failure names what it left, as a message key per kind.
    #[tokio::test]
    async fn each_outcome_names_what_it_left() -> TestResult {
        let cases = [
            (
                (false, false),
                AccessMode::PasswordProtected,
                "ip http proxy app-1 auth",
                keys::DOMAINS_KEENDNS_ACCESS_UNCHANGED,
            ),
            (
                (false, false),
                AccessMode::PasswordProtected,
                "security-level public",
                keys::DOMAINS_KEENDNS_ACCESS_RESTORED,
            ),
            (
                (true, true),
                AccessMode::None,
                "no ip http proxy app-1 auth",
                keys::DOMAINS_KEENDNS_ACCESS_LEFT_PRIVATE,
            ),
        ];
        for (from, mode, refused, message) in cases {
            let faults = FaultInjection::default().fail_parse_matching(refused, 1);
            let fixture = Fixture::spawn_with_faults(Firmware::V5_1, faults).await?;
            plant(&fixture, from);
            let mut changes = fixture.changes().await?;

            let outcome = apply_access(&mut changes, fixture.context(), "app-1", mode).await;

            drop(changes);
            assert_eq!(
                outcome.as_ref().err().and_then(AccessError::left),
                Some(message),
                "{refused}: {outcome:?}"
            );
            let Err(error) = outcome else {
                return Err("the refused line was applied".into());
            };
            assert!(
                matches!(WorkflowError::from(error), WorkflowError::Rci(_)),
                "{refused}"
            );
            fixture.shutdown().await?;
        }
        Ok(())
    }

    /// An opening whose first change could not be put back says so, and the entry stays
    /// private with the authentication the first change set.
    #[tokio::test]
    async fn a_first_change_that_cannot_be_put_back_is_named() -> TestResult {
        let faults = FaultInjection::default()
            .fail_parse_matching("security-level public", 1)
            .fail_parse_matching("no ip http proxy app-1 auth", 1);
        let fixture = Fixture::spawn_with_faults(Firmware::V5_1, faults).await?;
        plant(&fixture, (false, false));
        let mut changes = fixture.changes().await?;

        let outcome = apply_access(
            &mut changes,
            fixture.context(),
            "app-1",
            AccessMode::PasswordProtected,
        )
        .await;

        drop(changes);
        assert!(
            matches!(
                outcome,
                Err(AccessError::NotRestored {
                    source: _,
                    restore: _
                })
            ),
            "{outcome:?}"
        );
        assert_eq!(held(&fixture)?, (false, true));
        fixture.shutdown().await?;
        Ok(())
    }
}
