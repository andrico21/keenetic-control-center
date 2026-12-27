//! Todo 56: a read-back below `show rc` asks for the subtree its expectation points into.
#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    reason = "integration assertions establish the read-back contract"
)]
mod tests {
    use core::error::Error;

    use kcc_app::workflow::{PresencePredicate, VerificationSpec, WorkflowError};
    use kcc_testkit::{FakeRouter, model::Profile};
    use serde_json::json;

    use crate::Fixture;

    fn whole() -> Vec<String> {
        vec!["show".to_owned(), "rc".to_owned()]
    }

    fn presence(field: &str, predicate: PresencePredicate) -> VerificationSpec {
        VerificationSpec::presence(whole(), field.to_owned(), predicate)
    }

    /// An account the configuration holds reads back as present and not as removed; one it
    /// lacks reads back as removed, and so does a member of a node the router answers
    /// "not found".
    // NOT cancel-safe: the fixture owns router tasks until shutdown.
    #[tokio::test]
    async fn a_pointer_into_the_whole_configuration_is_read() -> Result<(), Box<dyn Error>> {
        let accounts = FakeRouter::builder(Profile::default())
            .rc_fixture("/user", json!({"admin": {"tag": ["cli"]}}));
        let fixture = Fixture::spawn_router(accounts).await?;
        let client = fixture.registry.client("router").await?;

        presence("/user/admin", PresencePredicate::Present)
            .check(&client)
            .await?;
        let kept = presence("/user/admin", PresencePredicate::Absent)
            .check(&client)
            .await;
        assert!(
            matches!(kept, Err(WorkflowError::VerificationFailed { field: _ })),
            "{kept:?}"
        );
        presence("/user/nobody", PresencePredicate::Absent)
            .check(&client)
            .await?;
        presence("/unconfigured/name", PresencePredicate::Absent)
            .check(&client)
            .await?;
        fixture.shutdown().await?;
        Ok(())
    }

    /// An expectation that names no subtree, or an answer that neither holds the node nor
    /// refuses it, proves no removal.
    // NOT cancel-safe: the fixture owns router tasks until shutdown.
    #[tokio::test]
    async fn an_unproven_absence_fails_closed() -> Result<(), Box<dyn Error>> {
        let silent = FakeRouter::builder(Profile::default()).replayed();
        for (builder, spec) in [
            (
                FakeRouter::builder(Profile::default()),
                presence("", PresencePredicate::Absent),
            ),
            (silent, presence("/user/nobody", PresencePredicate::Absent)),
        ] {
            let fixture = Fixture::spawn_router(builder).await?;
            let client = fixture.registry.client("router").await?;

            let checked = spec.check(&client).await;

            assert!(
                matches!(checked, Err(WorkflowError::VerificationFailed { field: _ })),
                "{spec:?}: {checked:?}"
            );
            fixture.shutdown().await?;
        }
        Ok(())
    }
}
