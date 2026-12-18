//! A failed addition of a published web application: the entry is removed again only when it
//! holds what the addition made, and what is left on the router is said.

#[path = "keendns_entry/helpers.rs"]
mod helpers;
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
    reason = "integration assertions define the published entry compensation contract"
)]
mod tests {
    use kcc_app::workflow::CliChangeResult;
    use kcc_domain::keendns::access::{
        AccessMode,
        entry::apply::{EntryAddError, apply_entry_add},
    };
    use kcc_testkit::FaultInjection;

    use crate::{
        helpers::{listed, sent, spec},
        race::{BEFORE_THE_SEND, FIRST_READ_BACK, last_change, slow_router, while_meddling},
        support::{Fixture, PROFILES, TestResult},
    };

    /// How `outcome` ended, as a word; none for a refusal before anything was sent.
    fn kind(outcome: &Result<CliChangeResult, EntryAddError>) -> Option<&'static str> {
        Some(match outcome.as_ref().err()? {
            EntryAddError::NotCreated { source: _ } => "not created",
            EntryAddError::Removed { source: _ } => "removed",
            EntryAddError::NotRemoved {
                source: _,
                removal: _,
                may_be_public: _,
            } => "not removed",
            EntryAddError::NotOurs {
                source: _,
                may_be_public: _,
            } => "not ours",
            EntryAddError::Unread {
                source: _,
                may_be_public: _,
            } => "unread",
            EntryAddError::Domain(_) | _ => return None,
        })
    }

    /// Lesson 1: every refused line of an addition ends with the entry removed again, and a
    /// refused publishing never leaves the entry public.
    #[tokio::test]
    async fn a_refused_line_leaves_no_entry_behind() -> TestResult {
        for firmware in PROFILES {
            for refused in [
                "ent-1 upstream",
                "ent-1 ssl redirect",
                "ent-1 domain ndns",
                "ent-1 auth",
                "ent-1 security-level private",
                "ent-1 security-level public",
            ] {
                let faults = FaultInjection::default().fail_parse_matching(refused, 1);
                let fixture = Fixture::spawn_with_faults(firmware, faults).await?;
                let mut changes = fixture.changes().await?;
                let outcome = apply_entry_add(
                    &mut changes,
                    fixture.context(),
                    &spec(AccessMode::PasswordProtected),
                )
                .await;
                drop(changes);
                assert_eq!(
                    kind(&outcome),
                    Some("removed"),
                    "{firmware:?} {refused}: {outcome:?}"
                );
                assert_eq!(listed(&fixture).await?, Vec::new(), "{refused}");
                assert_eq!(
                    sent(&fixture).last().map(String::as_str),
                    Some("no ip http proxy ent-1"),
                    "{refused}"
                );
                if !refused.ends_with("public") {
                    assert!(
                        !sent(&fixture)
                            .iter()
                            .any(|line| line.contains("security-level public")),
                        "{refused}: a refused build is never followed by the publishing"
                    );
                }
                if refused.ends_with("public") {
                    let public = sent(&fixture)
                        .iter()
                        .filter(|line| line.contains("security-level public"))
                        .count();
                    assert_eq!(public, 1, "{refused}: sent the publishing once");
                }
                fixture.shutdown().await?;
            }
        }
        Ok(())
    }

    /// A removal that is refused too says so, and what is left is the entry the addition made.
    #[tokio::test]
    async fn a_removal_that_fails_leaves_the_entry_and_says_so() -> TestResult {
        let faults = FaultInjection::default()
            .fail_parse_matching("ent-1 security-level public", 1)
            .fail_parse_matching("no ip http proxy ent-1", 1);
        let fixture = Fixture::spawn_with_faults(PROFILES[1], faults).await?;
        let mut changes = fixture.changes().await?;
        let outcome = apply_entry_add(
            &mut changes,
            fixture.context(),
            &spec(AccessMode::Unrestricted),
        )
        .await;
        drop(changes);
        assert!(
            matches!(
                outcome,
                Err(EntryAddError::NotRemoved {
                    source: _,
                    removal: _,
                    may_be_public: true
                })
            ),
            "{outcome:?}"
        );
        assert_eq!(listed(&fixture).await?.len(), 1);
        fixture.shutdown().await?;
        Ok(())
    }

    /// Lesson 13: an entry somebody else creates under the name while the backup downloads is
    /// not ours: the addition stops before it sends a line and removes nothing.
    #[tokio::test]
    async fn an_entry_created_during_the_backup_is_never_removed() -> TestResult {
        let fixture = slow_router(FaultInjection::default()).await?;
        let mut changes = fixture.changes().await?;
        let wanted = spec(AccessMode::None);
        let work = apply_entry_add(&mut changes, fixture.context(), &wanted);
        let outcome = Box::pin(while_meddling(
            &fixture,
            BEFORE_THE_SEND,
            &[
                "ip http proxy ent-1",
                "ip http proxy ent-1 upstream http 192.0.2.99 80",
            ],
            work,
        ))
        .await?;
        drop(changes);
        assert_eq!(kind(&outcome), Some("not created"), "{outcome:?}");
        let entries = listed(&fixture).await?;
        let [entry] = entries.as_slice() else {
            return Err(format!("{entries:?}").into());
        };
        assert_eq!(
            entry
                .upstream
                .as_ref()
                .and_then(|upstream| upstream.host.as_deref()),
            Some("192.0.2.99")
        );
        assert_eq!(sent(&fixture), Vec::<String>::new());
        fixture.shutdown().await?;
        Ok(())
    }

    /// Lesson 13: an entry changed after the build is not published, removed or overwritten.
    ///
    /// It is no longer what the addition built, so the publishing is not sent, nothing is
    /// removed, and the router keeps what the other actor made. The edit lands as the third read
    /// of `show last-change` arrives, after the build's read-backs and before the entry is read
    /// again.
    #[tokio::test]
    async fn an_entry_changed_after_the_build_is_left_alone() -> TestResult {
        let faults = FaultInjection::default();
        let fixture = slow_router(faults).await?;
        let mut changes = fixture.changes().await?;
        let wanted = spec(AccessMode::Unrestricted);
        let work = apply_entry_add(&mut changes, fixture.context(), &wanted);
        let outcome = Box::pin(while_meddling(
            &fixture,
            last_change(3),
            &["ip http proxy ent-1 upstream http 192.0.2.99 80"],
            work,
        ))
        .await?;
        drop(changes);
        assert_eq!(kind(&outcome), Some("not ours"), "{outcome:?}");
        let sent = sent(&fixture);
        assert!(
            !sent.iter().any(|line| {
                line.starts_with("no ip http proxy") || line.contains("security-level public")
            }),
            "{sent:?}"
        );
        let entries = listed(&fixture).await?;
        let [entry] = entries.as_slice() else {
            return Err(format!("{entries:?}").into());
        };
        assert_eq!(
            entry
                .upstream
                .as_ref()
                .and_then(|upstream| upstream.host.as_deref()),
            Some("192.0.2.99")
        );
        fixture.shutdown().await?;
        Ok(())
    }

    /// Lesson 13: a partly built entry that somebody changed is left alone.
    ///
    /// A build refused part-way leaves what the router ran; an entry somebody else changed
    /// meanwhile holds another upstream than the addition set, so nothing is removed. The edit
    /// lands as the third read of `show last-change` arrives: the one that takes the state before
    /// the removal.
    #[tokio::test]
    async fn a_partly_built_entry_somebody_changed_is_left_alone() -> TestResult {
        let faults = FaultInjection::default().fail_parse_matching("ent-1 ssl redirect", 1);
        let fixture = slow_router(faults).await?;
        let mut changes = fixture.changes().await?;
        let wanted = spec(AccessMode::None);
        let work = apply_entry_add(&mut changes, fixture.context(), &wanted);
        let outcome = Box::pin(while_meddling(
            &fixture,
            last_change(3),
            &["ip http proxy ent-1 upstream http 192.0.2.99 80"],
            work,
        ))
        .await?;
        drop(changes);
        assert_eq!(kind(&outcome), Some("not ours"), "{outcome:?}");
        assert!(
            !sent(&fixture)
                .iter()
                .any(|line| line.starts_with("no ip http proxy")),
            "{:?}",
            sent(&fixture)
        );
        let entries = listed(&fixture).await?;
        let [entry] = entries.as_slice() else {
            return Err(format!("{entries:?}").into());
        };
        assert_eq!(
            entry
                .upstream
                .as_ref()
                .and_then(|upstream| upstream.host.as_deref()),
            Some("192.0.2.99")
        );
        fixture.shutdown().await?;
        Ok(())
    }

    /// Lesson 13: an entry that lost its `auth` after the build is never published.
    ///
    /// The edit lands as the third read of `show last-change` arrives, before the publishing is
    /// sent: the entry is not what the build made, so no `security-level public` follows it
    /// and nothing is removed.
    #[tokio::test]
    async fn an_entry_that_lost_its_auth_is_not_published() -> TestResult {
        let fixture = slow_router(FaultInjection::default()).await?;
        let mut changes = fixture.changes().await?;
        let wanted = spec(AccessMode::PasswordProtected);
        let work = apply_entry_add(&mut changes, fixture.context(), &wanted);
        let outcome = Box::pin(while_meddling(
            &fixture,
            last_change(3),
            &["no ip http proxy ent-1 auth"],
            work,
        ))
        .await?;
        drop(changes);
        assert_eq!(kind(&outcome), Some("not ours"), "{outcome:?}");
        let sent = sent(&fixture);
        assert!(
            !sent
                .iter()
                .any(|line| line.contains("security-level public")
                    || line.starts_with("no ip http proxy")),
            "{sent:?}"
        );
        fixture.shutdown().await?;
        Ok(())
    }

    /// Lesson 13: an entry somebody else published after the build is not published again by
    /// the addition, even when the addition asks for the same exposure: it is theirs.
    #[tokio::test]
    async fn an_entry_somebody_published_after_the_build_is_not_ours() -> TestResult {
        let fixture = slow_router(FaultInjection::default()).await?;
        let mut changes = fixture.changes().await?;
        let wanted = spec(AccessMode::Unrestricted);
        let work = apply_entry_add(&mut changes, fixture.context(), &wanted);
        let outcome = Box::pin(while_meddling(
            &fixture,
            last_change(3),
            &["ip http proxy ent-1 security-level public"],
            work,
        ))
        .await?;
        drop(changes);
        assert_eq!(kind(&outcome), Some("not ours"), "{outcome:?}");
        let sent = sent(&fixture);
        assert!(
            !sent
                .iter()
                .any(|line| line.contains("security-level public")
                    || line.starts_with("no ip http proxy")),
            "{sent:?}"
        );
        fixture.shutdown().await?;
        Ok(())
    }

    /// Lesson 13: a half built entry somebody else published is left alone and not removed.
    #[tokio::test]
    async fn a_partly_built_entry_somebody_published_is_left_alone() -> TestResult {
        let faults = FaultInjection::default().fail_parse_matching("ent-1 ssl redirect", 1);
        let fixture = slow_router(faults).await?;
        let mut changes = fixture.changes().await?;
        let wanted = spec(AccessMode::None);
        let work = apply_entry_add(&mut changes, fixture.context(), &wanted);
        let outcome = Box::pin(while_meddling(
            &fixture,
            last_change(3),
            &["ip http proxy ent-1 security-level public"],
            work,
        ))
        .await?;
        drop(changes);
        assert!(
            matches!(
                outcome,
                Err(EntryAddError::NotOurs {
                    may_be_public: _,
                    source: _
                })
            ),
            "{outcome:?}"
        );
        assert!(
            !sent(&fixture)
                .iter()
                .any(|line| line.starts_with("no ip http proxy")),
            "{:?}",
            sent(&fixture)
        );
        assert!(
            listed(&fixture)
                .await?
                .iter()
                .any(|entry| entry.mode != AccessMode::None),
            "the entry stays published"
        );
        fixture.shutdown().await?;
        Ok(())
    }

    /// Lesson 13: a half built entry that somebody pointed at another host of the same
    /// protocol and port is left alone: only the host tells it from the addition's.
    #[tokio::test]
    async fn a_partly_built_entry_on_another_host_is_left_alone() -> TestResult {
        let faults = FaultInjection::default().fail_parse_matching("ent-1 ssl redirect", 1);
        let fixture = slow_router(faults).await?;
        let mut changes = fixture.changes().await?;
        let wanted = spec(AccessMode::None);
        let work = apply_entry_add(&mut changes, fixture.context(), &wanted);
        let outcome = Box::pin(while_meddling(
            &fixture,
            last_change(3),
            &["ip http proxy ent-1 upstream http 192.0.2.99 8080"],
            work,
        ))
        .await?;
        drop(changes);
        assert_eq!(kind(&outcome), Some("not ours"), "{outcome:?}");
        assert!(
            !sent(&fixture)
                .iter()
                .any(|line| line.starts_with("no ip http proxy")),
            "{:?}",
            sent(&fixture)
        );
        fixture.shutdown().await?;
        Ok(())
    }

    /// Lesson 6: a router that drops or changes an entry beside the new one while the build is
    /// read back fails the addition: the other entries must keep their lines.
    #[tokio::test]
    async fn a_neighbour_the_build_drops_or_changes_fails_the_addition() -> TestResult {
        for lines in [
            &["no ip http proxy app-2 auth"][..],
            &["no ip http proxy app-2 security-level public"][..],
            &["no ip http proxy app-2"][..],
            &["ip http proxy app-3 security-level public"][..],
        ] {
            let fixture = slow_router(FaultInjection::default()).await?;
            for line in [
                "ip http proxy app-2",
                "ip http proxy app-2 security-level public",
                "ip http proxy app-2 auth",
                "ip http proxy app-3",
            ] {
                assert!(fixture.handle().configure(line), "{line}");
            }
            let mut changes = fixture.changes().await?;
            let wanted = spec(AccessMode::None);
            let work = apply_entry_add(&mut changes, fixture.context(), &wanted);
            let outcome = Box::pin(while_meddling(&fixture, FIRST_READ_BACK, lines, work)).await?;
            drop(changes);
            assert!(outcome.is_err(), "{lines:?}: {outcome:?}");
            fixture.shutdown().await?;
        }
        Ok(())
    }
}
