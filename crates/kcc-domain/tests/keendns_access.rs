//! The remote-access table of KeenDNS: published web applications with their access mode, and
//! the mode and the removal of one entry read back as that entry's own lines.

mod support;

#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    reason = "integration assertions define the KeenDNS access contract"
)]
mod tests {
    use kcc_app::workflow::WorkflowError;
    use kcc_catalog::Risk;
    use kcc_domain::{
        DomainError,
        keendns::{
            self,
            access::{self, AccessMode},
        },
    };
    use kcc_testkit::{FaultInjection, capture::replay::Replay, model::Firmware};

    use crate::support::{Fixture, PROFILES, TestResult};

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

    #[tokio::test]
    async fn the_captured_entries_decode_with_their_modes() -> TestResult {
        let fixture = Fixture::spawn_builder(Replay::committed()?.builder()?, None).await?;

        let entries = access::read_access(fixture.context()).await?;

        let rows: Vec<(&str, AccessMode, bool, Option<&str>)> = entries
            .iter()
            .map(|entry| {
                (
                    entry.name.as_str(),
                    entry.mode,
                    entry.ndns_domain,
                    entry
                        .upstream
                        .as_ref()
                        .and_then(|upstream| upstream.port.as_deref()),
                )
            })
            .collect();
        assert_eq!(
            rows,
            [
                ("host-1", AccessMode::PasswordProtected, true, Some("443")),
                ("host-2", AccessMode::Unrestricted, false, Some("8080")),
                ("host-3", AccessMode::None, false, Some("80")),
            ]
        );
        fixture.shutdown().await?;
        Ok(())
    }

    #[tokio::test]
    async fn a_router_without_published_entries_lists_none() -> TestResult {
        for firmware in PROFILES {
            let fixture = Fixture::spawn(firmware).await?;
            assert_eq!(access::read_access(fixture.context()).await?, []);
            fixture.shutdown().await?;
        }
        Ok(())
    }

    /// Each mode is its two lines under the entry's own name; the neighbour entry keeps its own.
    #[tokio::test]
    async fn each_mode_is_written_as_its_two_lines_and_read_back() -> TestResult {
        for firmware in PROFILES {
            let fixture = Fixture::spawn(firmware).await?;
            assert!(fixture.handle().configure("ip http proxy app-1"));
            assert!(fixture.handle().configure("ip http proxy app-2"));
            assert!(fixture.handle().configure("ip http proxy app-2 auth"));
            for (mode, lines) in [
                (
                    AccessMode::PasswordProtected,
                    [
                        "ip http proxy app-1 security-level public",
                        "ip http proxy app-1 auth",
                    ],
                ),
                (
                    AccessMode::Unrestricted,
                    [
                        "ip http proxy app-1 security-level public",
                        "no ip http proxy app-1 auth",
                    ],
                ),
                (
                    AccessMode::None,
                    [
                        "ip http proxy app-1 security-level private",
                        "no ip http proxy app-1 auth",
                    ],
                ),
            ] {
                let before = fixture.handle().request_log().len();
                let operation = access::plan_access(fixture.context(), "app-1", mode).await?;
                assert_eq!(operation.risk, Risk::Management, "{mode:?}");
                let mut changes = fixture.changes().await?;
                drop(
                    changes
                        .apply_cli(keendns::change_request(&operation)?)
                        .await?,
                );
                drop(changes);
                let entries = access::read_access(fixture.context()).await?;
                let modes: Vec<(&str, AccessMode)> = entries
                    .iter()
                    .map(|entry| (entry.name.as_str(), entry.mode))
                    .collect();
                assert_eq!(
                    modes,
                    [("app-1", mode), ("app-2", AccessMode::None)],
                    "{firmware:?} {mode:?}: the neighbour keeps its own mode"
                );
                let written = sent(&fixture, before);
                for line in lines {
                    assert!(written.contains(&line.to_owned()), "{mode:?}: {written:?}");
                }
                assert!(
                    !written.iter().any(|line| line.contains("app-2")),
                    "{written:?}"
                );
            }
            fixture.shutdown().await?;
        }
        Ok(())
    }

    #[tokio::test]
    async fn an_unlisted_entry_or_a_hostile_name_is_refused_unsent() -> TestResult {
        let fixture = Fixture::spawn(Firmware::V5_1).await?;
        assert!(fixture.handle().configure("ip http proxy app-1"));
        let before = fixture.handle().request_log().len();
        assert!(matches!(
            access::plan_access(fixture.context(), "ghost", AccessMode::Unrestricted).await,
            Err(DomainError::ItemAbsent)
        ));
        assert!(matches!(
            access::plan_entry_removal(fixture.context(), "ghost").await,
            Err(DomainError::ItemAbsent)
        ));
        for name in ["app 1", "app\nip http proxy x", ""] {
            assert!(
                matches!(
                    access::plan_access(fixture.context(), name, AccessMode::None).await,
                    Err(DomainError::InvalidCliToken)
                ),
                "{name:?}"
            );
        }
        assert_eq!(sent(&fixture, before), Vec::<String>::new());
        fixture.shutdown().await?;
        Ok(())
    }

    /// A neighbour entry that already has the written mode never satisfies the read-back of a
    /// write the router ignored.
    #[tokio::test]
    async fn a_neighbour_entrys_lines_never_verify_the_written_one() -> TestResult {
        let fixture = Fixture::spawn_with_faults(
            Firmware::V5_1,
            FaultInjection::default().silent_noop_path("parse"),
        )
        .await?;
        for line in [
            "ip http proxy app-1",
            "ip http proxy app-2",
            "ip http proxy app-2 security-level public",
        ] {
            assert!(fixture.handle().configure(line));
        }
        let operation =
            access::plan_access(fixture.context(), "app-1", AccessMode::Unrestricted).await?;
        let mut changes = fixture.changes().await?;

        let outcome = changes
            .apply_cli(keendns::change_request(&operation)?)
            .await;

        assert!(
            matches!(outcome, Err(WorkflowError::VerificationFailed { field: _ })),
            "{outcome:?}"
        );
        drop(changes);
        fixture.shutdown().await?;
        Ok(())
    }

    #[tokio::test]
    async fn an_entry_is_removed_by_its_own_name_and_the_neighbour_stays() -> TestResult {
        let fixture = Fixture::spawn(Firmware::V5_1).await?;
        for line in ["ip http proxy app-1", "ip http proxy app-2"] {
            assert!(fixture.handle().configure(line));
        }
        let before = fixture.handle().request_log().len();
        let removal = access::plan_entry_removal(fixture.context(), "app-1").await?;
        let mut changes = fixture.changes().await?;
        drop(
            changes
                .apply_cli(keendns::change_request(&removal)?)
                .await?,
        );
        drop(changes);

        let names: Vec<String> = access::read_access(fixture.context())
            .await?
            .into_iter()
            .map(|entry| entry.name)
            .collect();
        assert_eq!(names, ["app-2"]);
        assert_eq!(sent(&fixture, before), ["no ip http proxy app-1"]);
        fixture.shutdown().await?;
        Ok(())
    }
}
