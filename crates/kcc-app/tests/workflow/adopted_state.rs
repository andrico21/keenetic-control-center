//! A change set refuses a change after its own partly applied change until it adopts the
//! router's state.
#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    reason = "integration assertions establish the conflict rule"
)]
mod tests {
    use core::error::Error;

    use kcc_app::{
        permissions::Permission,
        workflow::{CliChangeRequest, CliCommand, WorkflowError},
    };
    use kcc_catalog::{Catalog, HttpMethod};
    use kcc_testkit::FaultInjection;
    use serde_json::{Value, json};

    use crate::Fixture;

    /// The CLI command `line`, the catalog command `path` with `body`.
    fn command(
        catalog: &Catalog,
        (line, path, body): (&str, &str, Value),
    ) -> Result<CliCommand, Box<dyn Error>> {
        let validated = catalog
            .validate(path, HttpMethod::Post, &body)
            .map_err(|issues| format!("catalog rejected {line}: {issues:?}"))?;
        Ok(CliCommand::new(line.to_owned(), validated)
            .map_err(|error| format!("{line}: {error}"))?)
    }

    /// A request of `commands`.
    fn request(commands: Vec<CliCommand>) -> CliChangeRequest {
        CliChangeRequest::new(
            commands,
            Vec::new(),
            Permission::Write,
            json!({"validated": true}),
        )
    }

    /// The change set's own partly applied change moved the router's state.
    ///
    /// Its next change is a conflict until it adopts the state, and then goes through.
    // NOT cancel-safe: the fixture owns router tasks and writes.
    #[tokio::test]
    async fn a_change_set_adopts_the_state_its_own_partial_change_left()
    -> Result<(), Box<dyn Error>> {
        let fixture =
            Fixture::spawn(FaultInjection::default().fail_parse_matching("description", 1)).await?;
        let info = fixture.registry.poll_info("router").await?;
        let catalog = Catalog::for_router(&info)?;
        let country = |code: &str| {
            command(
                &catalog,
                (
                    &format!("system country {code}"),
                    "system country",
                    json!({"country": code}),
                ),
            )
        };
        let description = command(
            &catalog,
            (
                "system description refused",
                "system description",
                json!({"description": "refused"}),
            ),
        )?;
        let partly = request(vec![country("DE")?, description]);
        let next = request(vec![country("FR")?]);
        let mut changes = fixture.begin().await?;

        let first = changes.apply_cli(partly).await;
        let before = changes.apply_cli(next.clone()).await;
        changes.adopt_current_state().await?;
        let after = changes.apply_cli(next).await;

        assert!(matches!(first, Err(WorkflowError::Rci(_))), "{first:?}");
        assert!(
            matches!(before, Err(WorkflowError::Conflict { agent: _ })),
            "{before:?}"
        );
        assert!(after.is_ok(), "{after:?}");
        drop(changes);
        fixture.shutdown().await?;
        Ok(())
    }
}
