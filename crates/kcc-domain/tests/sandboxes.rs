//! The update channels the router offers (`components list-sandboxes`, an assumed answer): the
//! command is sent as an audited change, never as a read, its answer is read for the channel
//! words whatever its shape, and a catalog without the command sends nothing.

mod support;

#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    reason = "integration assertions define the sandbox contract"
)]
mod tests {
    use kcc_app::{
        audit::read_entries,
        permissions::{Permission, Role},
        workflow::WorkflowError,
    };
    use kcc_domain::{DomainError, components::sandboxes};
    use kcc_testkit::{RequestRecord, model::Firmware};
    use serde_json::{Value, json};

    use crate::support::{Fixture, PROFILES, TestResult};

    /// The channel words the catalog accepts.
    fn words() -> Vec<String> {
        ["draft", "preview", "stable"].map(str::to_owned).to_vec()
    }

    /// The command line that lists the channels.
    const LINE: &str = "components list-sandboxes";

    /// How many requests carry the command.
    fn asked(fixture: &Fixture) -> usize {
        fixture
            .handle()
            .request_log()
            .iter()
            .filter(|record| record.commands().flatten().any(|line| line == LINE))
            .count()
    }

    #[tokio::test]
    async fn the_default_fake_offers_stable_and_preview() -> TestResult {
        for firmware in PROFILES {
            let fixture = Fixture::spawn(firmware).await?;
            let mut changes = fixture.changes().await?;

            let found = sandboxes::offered(&mut changes, fixture.context(), &words()).await;

            match found {
                Ok(channels) => assert_eq!(channels, ["stable", "preview"], "{firmware:?}"),
                Err(DomainError::Validation { issues: _ }) => assert!(
                    fixture.context().catalog.lookup(LINE).is_none(),
                    "{firmware:?}: refused although the catalog has the command"
                ),
                Err(other) => return Err(other.into()),
            }
            drop(changes);
            fixture.shutdown().await?;
        }
        Ok(())
    }

    /// Rows, a name-keyed object, a wrapper member and plain text all name the same channels.
    #[tokio::test]
    async fn rows_a_keyed_object_a_wrapper_and_text_name_the_same_channels() -> TestResult {
        let shapes: [Value; 5] = [
            json!([{"name": "stable", "version": "5.1.10"}, {"name": "draft"}]),
            json!({"stable": {"version": "5.1.10"}, "draft": {}}),
            json!({"sandbox": {"stable": {"version": "5.1.10"}, "draft": {}}}),
            json!({"sandbox": [{"name": "stable", "version": "5.1.10"}, {"name": "draft"}]}),
            json!("sandboxes: Stable, draft (5.1.10)"),
        ];
        for shape in shapes {
            let fixture = Fixture::spawn_with_show(
                Firmware::V5_1,
                [("components/list-sandboxes", shape.clone())],
            )
            .await?;
            let mut changes = fixture.changes().await?;

            let mut found = sandboxes::offered(&mut changes, fixture.context(), &words()).await?;

            found.sort();
            assert_eq!(found, ["draft", "stable"], "{shape}");
            drop(changes);
            fixture.shutdown().await?;
        }
        Ok(())
    }

    /// An answer that names no channel the catalog accepts offers none: a word that only
    /// contains one, a version and a number are not channels.
    #[tokio::test]
    async fn an_answer_that_names_no_channel_offers_none() -> TestResult {
        for shape in [
            json!("unstable"),
            json!(7_u8),
            json!([1_u8, 2_u8]),
            json!({"version": "5.1.10"}),
        ] {
            let fixture = Fixture::spawn_with_show(
                Firmware::V5_1,
                [("components/list-sandboxes", shape.clone())],
            )
            .await?;
            let mut changes = fixture.changes().await?;

            let found = sandboxes::offered(&mut changes, fixture.context(), &words()).await?;

            assert!(found.is_empty(), "{shape}: {found:?}");
            drop(changes);
            fixture.shutdown().await?;
        }
        Ok(())
    }

    /// The command is sent as a change: one parser line, audited, never the typed read, and a
    /// role without `Write` sends nothing at all.
    #[tokio::test]
    async fn the_command_is_sent_as_an_audited_change_and_needs_write() -> TestResult {
        let fixture = Fixture::spawn(Firmware::V5_1).await?;
        let mut changes = fixture.changes().await?;
        drop(sandboxes::offered(&mut changes, fixture.context(), &words()).await?);
        drop(changes);

        assert_eq!(asked(&fixture), 1);
        assert!(
            fixture
                .handle()
                .request_log()
                .iter()
                .all(|record| !record.path().ends_with("components/list-sandboxes")),
            "the typed read was sent"
        );
        assert!(
            read_entries(&fixture.state_dir())?.iter().any(|entry| {
                entry.action == "router.change_cli_terminal"
                    && entry.target.as_deref() == Some(LINE)
            }),
            "the send is audited"
        );

        let reader = Role::new(
            "reader".to_owned(),
            [Permission::Read],
            vec!["*".to_owned()],
        );
        let mut refused = fixture.changes_as(&reader).await?;
        let before = fixture.handle().request_log().len();

        let outcome = sandboxes::offered(&mut refused, fixture.context(), &words()).await;

        assert!(
            matches!(
                outcome,
                Err(DomainError::Workflow(WorkflowError::PermissionDenied {
                    router: _
                }))
            ),
            "{outcome:?}"
        );
        assert!(
            fixture
                .handle()
                .request_log()
                .iter()
                .skip(before)
                .all(|record: &RequestRecord| record.commands().flatten().all(|line| line != LINE)),
            "a role without Write sent the command"
        );
        drop(refused);
        fixture.shutdown().await?;
        Ok(())
    }

    /// A catalog that has no such command sends nothing: the refusal comes before any request,
    /// and a catalog that has it sends the command once.
    #[tokio::test]
    async fn a_catalog_without_the_command_sends_nothing() -> TestResult {
        let mut lacking = 0_usize;
        for firmware in PROFILES {
            let fixture = Fixture::spawn(firmware).await?;
            let has = fixture.context().catalog.lookup(LINE).is_some();
            let mut changes = fixture.changes().await?;
            let before = fixture.handle().request_count();

            let outcome = sandboxes::offered(&mut changes, fixture.context(), &words()).await;

            let sent = fixture.handle().request_count().saturating_sub(before);
            if has {
                assert!(outcome.is_ok(), "{firmware:?}: {outcome:?}");
                assert_eq!(asked(&fixture), 1, "{firmware:?}");
            } else {
                lacking += 1;
                assert!(
                    matches!(outcome, Err(DomainError::Validation { issues: _ })),
                    "{firmware:?}: {outcome:?}"
                );
                assert_eq!(sent, 0, "{firmware:?}: the refusal sent a request");
            }
            drop(changes);
            fixture.shutdown().await?;
        }
        assert!(lacking > 0, "a profile lacks the command");
        Ok(())
    }
}
