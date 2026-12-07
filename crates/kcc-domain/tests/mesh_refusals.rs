//! Mesh setting refusals: hostile words never reach the router, and a neighbour member that
//! holds the same channel never satisfies the read-back of a write the router ignored.

mod support;

#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    reason = "integration assertions define the mesh settings contract"
)]
mod tests {
    use kcc_app::workflow::WorkflowError;
    use kcc_domain::{
        DomainError,
        mesh::{self, settings::MeshSetting},
    };
    use kcc_testkit::FaultInjection;

    use crate::support::{Fixture, PROFILES, TestResult};

    /// A member or channel that is more than one word, or carries a control character, never
    /// becomes a second command.
    #[tokio::test]
    async fn hostile_words_are_refused_before_any_request() -> TestResult {
        for firmware in PROFILES {
            let fixture = Fixture::spawn(firmware).await?;
            let before = fixture.handle().request_count();
            for (member, channel) in [
                (
                    "Extender0 update channel x\nmws backhaul shutdown",
                    "stable",
                ),
                ("Extender0", "stable\nmws backhaul shutdown"),
                ("Extender0", "two words"),
                ("", "stable"),
            ] {
                let setting = MeshSetting::MemberChannel {
                    member: member.to_owned(),
                    channel: Some(channel.to_owned()),
                };
                assert!(
                    matches!(
                        mesh::settings::plan_setting(fixture.context(), &setting).await,
                        Err(DomainError::InvalidCliToken)
                    ),
                    "{member:?} {channel:?}"
                );
            }
            assert_eq!(fixture.handle().request_count(), before);
            fixture.shutdown().await?;
        }
        Ok(())
    }

    /// A neighbour member that already holds the same channel never satisfies the read-back
    /// of a write the router silently ignored.
    #[tokio::test]
    async fn a_neighbour_member_row_never_verifies_the_written_one() -> TestResult {
        for firmware in PROFILES {
            let fixture = Fixture::spawn_with_faults(
                firmware,
                FaultInjection::default().silent_noop_path("parse"),
            )
            .await?;
            assert!(
                fixture
                    .handle()
                    .configure("mws member Neighbour update channel stable")
            );
            let set = MeshSetting::MemberChannel {
                member: "Extender0".to_owned(),
                channel: Some("stable".to_owned()),
            };
            let operation = mesh::settings::plan_setting(fixture.context(), &set).await?;
            let mut changes = fixture.changes().await?;

            let outcome = changes.apply_cli(mesh::change_request(&operation)?).await;

            assert!(
                matches!(outcome, Err(WorkflowError::VerificationFailed { field: _ })),
                "{outcome:?}"
            );
            drop(changes);
            fixture.shutdown().await?;
        }
        Ok(())
    }
}
