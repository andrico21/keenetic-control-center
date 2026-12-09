//! A change that touches one row of a family reads back that the other rows stay as they were.
//!
//! The neighbour is dropped or changed by somebody else while the change waits for its
//! read-back (the router is slow and the fake logs a request before it sleeps), and the control
//! run without that shows the same change succeeds, so the failure is the neighbour's.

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
    reason = "integration assertions define the read-back contract"
)]
mod tests {
    use core::iter::once;

    use kcc_app::workflow::{CliChangeRequest, PresencePredicate, WorkflowError};
    use kcc_domain::{
        dns::{self, DnsChange},
        keendns::{
            self,
            access::{
                self, AccessMode,
                apply::{AccessError, apply_access},
            },
        },
        mesh::{self, settings::MeshSetting},
    };
    use kcc_testkit::FaultInjection;
    use serde_json::json;

    use crate::{
        race::{BEFORE_THE_SEND, FIRST_READ_BACK, Moment, slow_router, while_meddling},
        support::{Fixture, PROFILES, TestResult},
    };

    /// The change `request` of `fixture` with the lines of `meddling` made meanwhile, or none.
    async fn changed_while(
        fixture: &Fixture,
        (moment, request): (Moment, CliChangeRequest),
        meddling: &[&str],
    ) -> TestResult<Result<(), WorkflowError>> {
        let mut changes = fixture.changes().await?;
        let outcome = while_meddling(fixture, moment, meddling, async {
            changes.apply_cli(request).await.map(drop)
        })
        .await?;
        drop(changes);
        Ok(outcome)
    }

    /// Asserts that `request` succeeds on a quiet router and fails its read-back when the
    /// neighbour is dropped or changed meanwhile; `make` builds the request on a router
    /// where `plant` was made.
    async fn guards_its_neighbour<F>(
        moment: Moment,
        planted: &[&str],
        edits: &[&[&str]],
        make: F,
    ) -> TestResult
    where
        F: AsyncFn(&Fixture) -> TestResult<CliChangeRequest>,
    {
        for meddling in once(&[][..]).chain(edits.iter().copied()) {
            let fixture = slow_router(FaultInjection::default()).await?;
            for line in planted {
                assert!(fixture.handle().configure(line), "{line}");
            }
            let request = make(&fixture).await?;

            let outcome = changed_while(&fixture, (moment, request), meddling).await?;

            if meddling.is_empty() {
                assert!(outcome.is_ok(), "the control run: {outcome:?}");
            } else {
                assert!(
                    matches!(outcome, Err(WorkflowError::VerificationFailed { field: _ })),
                    "{meddling:?}: {outcome:?}"
                );
            }
            fixture.shutdown().await?;
        }
        Ok(())
    }

    #[tokio::test]
    async fn a_member_channel_change_reads_back_the_other_members_channels() -> TestResult {
        let neighbour = "mws member Extender9 update channel stable";
        for channel in [Some("preview"), None] {
            let planted: Vec<&str> = if channel.is_some() {
                vec![neighbour]
            } else {
                vec![neighbour, "mws member Extender0 update channel stable"]
            };
            guards_its_neighbour(
                FIRST_READ_BACK,
                &planted,
                &[
                    &["no mws member Extender9 update channel"],
                    &["mws member Extender9 update channel preview"],
                ],
                async |fixture| {
                    let wanted = MeshSetting::MemberChannel {
                        member: "Extender0".to_owned(),
                        channel: channel.map(str::to_owned),
                    };
                    let operation =
                        mesh::settings::plan_setting(fixture.context(), &wanted).await?;
                    Ok(mesh::change_request(&operation)?)
                },
            )
            .await?;
        }
        Ok(())
    }

    /// The channel a member held before is read back as gone: a router that keeps the old line
    /// beside the new one has not changed the channel.
    #[tokio::test]
    async fn a_member_channel_change_reads_back_that_the_old_channel_is_gone() -> TestResult {
        for firmware in PROFILES {
            let fixture = Fixture::spawn(firmware).await?;
            assert!(
                fixture
                    .handle()
                    .configure("mws member Extender0 update channel stable")
            );
            let wanted = MeshSetting::MemberChannel {
                member: "Extender0".to_owned(),
                channel: Some("preview".to_owned()),
            };

            let operation = mesh::settings::plan_setting(fixture.context(), &wanted).await?;

            let stale = json!(["mws", "member", "Extender0", "update", "channel", "stable"]);
            assert!(
                operation.verify.iter().any(|spec| {
                    spec.predicate == Some(PresencePredicate::ConfigCommandAbsent)
                        && spec.expected == stale
                }),
                "{firmware:?}: {:?}",
                operation.verify
            );
            fixture.shutdown().await?;
        }
        Ok(())
    }

    #[tokio::test]
    async fn an_entry_removal_reads_back_the_other_entries() -> TestResult {
        guards_its_neighbour(
            FIRST_READ_BACK,
            &[
                "ip http proxy app-1",
                "ip http proxy app-2",
                "ip http proxy app-2 security-level public",
                "ip http proxy app-2 auth",
            ],
            &[
                &["no ip http proxy app-2"],
                &["no ip http proxy app-2 auth"],
                &["ip http proxy app-2 security-level private"],
            ],
            async |fixture| {
                let operation = access::plan_entry_removal(fixture.context(), "app-1").await?;
                Ok(keendns::change_request(&operation)?)
            },
        )
        .await
    }

    #[tokio::test]
    async fn a_client_filter_removal_reads_back_the_other_clients_rows() -> TestResult {
        let first = "dns-proxy filter assign host preset 02:00:00:00:25:01 preset-1";
        let second = "dns-proxy filter assign host preset 02:00:00:00:25:02 preset-1";
        guards_its_neighbour(
            BEFORE_THE_SEND,
            &[first, second],
            &[
                &["no dns-proxy filter assign host preset 02:00:00:00:25:02"],
                &["dns-proxy filter assign host preset 02:00:00:00:25:02 preset-2"],
            ],
            async |fixture| {
                let change = DnsChange::RemoveAssignHostPreset {
                    host: "02:00:00:00:25:01".to_owned(),
                    preset: "preset-1".to_owned(),
                };
                let operation = dns::listed::plan(fixture.context(), &change).await?;
                Ok(dns::change_request(&operation)?)
            },
        )
        .await
    }

    /// The mode of an entry is read back with the other entries' lines: a neighbour that is
    /// dropped meanwhile fails the first change, and the entry the change touched is put back.
    #[tokio::test]
    async fn an_access_change_reads_back_the_other_entries_and_puts_its_own_back() -> TestResult {
        for meddling in [
            &["no ip http proxy app-2"][..],
            &["ip http proxy app-2 security-level private"],
        ] {
            let fixture = slow_router(FaultInjection::default()).await?;
            for line in [
                "ip http proxy app-1",
                "ip http proxy app-2",
                "ip http proxy app-2 security-level public",
            ] {
                assert!(fixture.handle().configure(line), "{line}");
            }
            let mut changes = fixture.changes().await?;

            let outcome = while_meddling(&fixture, FIRST_READ_BACK, meddling, async {
                apply_access(
                    &mut changes,
                    fixture.context(),
                    "app-1",
                    AccessMode::PasswordProtected,
                )
                .await
                .map(drop)
            })
            .await?;

            drop(changes);
            assert!(
                matches!(
                    &outcome,
                    Err(AccessError::Restored { source })
                        if matches!(**source, WorkflowError::VerificationFailed { field: _ })
                ),
                "{meddling:?}: {outcome:?}"
            );
            let config = fixture.handle().running_config_text();
            assert!(!config.contains("app-1 auth"), "{config}");
            assert!(!config.contains("app-1 security-level public"), "{config}");
            fixture.shutdown().await?;
        }
        Ok(())
    }
}
