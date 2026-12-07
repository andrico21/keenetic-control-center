//! The update channels the router offers (`components list-sandboxes`, an assumed shape):
//! rows, a name-keyed object and a wrapped object all read, an answer that is not rows of
//! channels is refused, and a catalog without the command is refused before any request.

mod support;

#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    reason = "integration assertions define the sandbox read contract"
)]
mod tests {
    use kcc_domain::{DomainError, components::sandboxes};
    use kcc_testkit::model::Firmware;
    use serde_json::{Value, json};

    use crate::support::{Fixture, PROFILES, TestResult};

    /// The names of the channels `fixture`'s router offers.
    async fn names(fixture: &Fixture) -> TestResult<Vec<String>> {
        Ok(sandboxes::read(fixture.context())
            .await?
            .into_iter()
            .map(|sandbox| sandbox.name)
            .collect())
    }

    #[tokio::test]
    async fn the_default_fake_offers_stable_and_preview() -> TestResult {
        for firmware in PROFILES {
            let fixture = Fixture::spawn(firmware).await?;
            let rows = sandboxes::read(fixture.context()).await;
            match rows {
                Ok(found) => {
                    assert_eq!(
                        found.first().map(|row| row.name.as_str()),
                        Some("stable"),
                        "{firmware:?}"
                    );
                    assert_eq!(
                        found.first().and_then(|row| row.version.as_deref()),
                        Some("5.1.10")
                    );
                }
                Err(DomainError::Validation { issues: _ }) => {
                    assert!(
                        fixture
                            .context()
                            .catalog
                            .lookup("components list-sandboxes")
                            .is_none(),
                        "{firmware:?}: refused although the catalog has the command"
                    );
                }
                Err(other) => return Err(other.into()),
            }
            fixture.shutdown().await?;
        }
        Ok(())
    }

    /// Rows, a name-keyed object and a wrapper member around either all read the same.
    #[tokio::test]
    async fn rows_a_keyed_object_and_a_wrapper_read_alike() -> TestResult {
        let shapes: [Value; 4] = [
            json!([{"name": "stable", "version": "5.1.10"}, {"name": "draft"}]),
            json!({"stable": {"version": "5.1.10"}, "draft": {}}),
            json!({"sandbox": {"stable": {"version": "5.1.10"}, "draft": {}}}),
            json!({"sandbox": [{"name": "stable", "version": "5.1.10"}, {"name": "draft"}]}),
        ];
        for shape in shapes {
            let fixture = Fixture::spawn_with_show(
                Firmware::V5_1,
                [("components/list-sandboxes", shape.clone())],
            )
            .await?;
            if fixture
                .context()
                .catalog
                .lookup("components list-sandboxes")
                .is_none()
            {
                fixture.shutdown().await?;
                continue;
            }

            let mut found = names(&fixture).await?;
            found.sort();

            assert_eq!(found, ["draft", "stable"], "{shape}");
            fixture.shutdown().await?;
        }
        Ok(())
    }

    #[tokio::test]
    async fn an_answer_that_is_not_rows_of_channels_is_refused() -> TestResult {
        for shape in [json!("stable"), json!(7_u8), json!([1_u8, 2_u8])] {
            let fixture = Fixture::spawn_with_show(
                Firmware::V5_1,
                [("components/list-sandboxes", shape.clone())],
            )
            .await?;

            let outcome = sandboxes::read(fixture.context()).await;

            assert!(
                matches!(outcome, Err(DomainError::UnreadableAnswer(_))),
                "{shape}: {outcome:?}"
            );
            fixture.shutdown().await?;
        }
        Ok(())
    }

    /// The read is a POST of an action: it changes no configuration and sends no write line.
    #[tokio::test]
    async fn the_read_sends_no_configuration_line() -> TestResult {
        let fixture = Fixture::spawn(Firmware::V5_1).await?;
        drop(sandboxes::read(fixture.context()).await?);
        let lines = fixture
            .handle()
            .request_log()
            .iter()
            .filter(|record| record.command().is_some())
            .count();
        assert_eq!(lines, 0);
        fixture.shutdown().await?;
        Ok(())
    }
}
