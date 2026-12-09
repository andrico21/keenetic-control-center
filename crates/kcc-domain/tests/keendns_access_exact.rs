//! The entry of an access change is the one the router lists, by its exact name, and an entry
//! whose protection was not applied is never published.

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
    use kcc_domain::{
        DomainError,
        keendns::access::{
            self, AccessMode,
            apply::{AccessError, apply_access},
        },
    };
    use kcc_testkit::{FaultInjection, model::Firmware};

    use crate::support::{Fixture, PROFILES, TestResult};

    /// The configuration lines the router was sent, reads excluded.
    fn written(fixture: &Fixture) -> Vec<String> {
        fixture
            .handle()
            .request_log()
            .iter()
            .flat_map(|record| record.commands().flatten().map(str::to_owned))
            .filter(|line| !line.starts_with("show "))
            .collect()
    }

    /// A name that is only the beginning of a listed entry's name is not that entry: planning,
    /// applying and removing it are refused, and no line is sent that would publish a new one.
    #[tokio::test]
    async fn a_name_that_only_begins_a_listed_entry_publishes_nothing() -> TestResult {
        for firmware in PROFILES {
            let fixture = Fixture::spawn(firmware).await?;
            assert!(fixture.handle().configure("ip http proxy app-10"));
            let mut changes = fixture.changes().await?;

            let planned =
                access::plan_access(fixture.context(), "app-1", AccessMode::Unrestricted).await;
            let applied = apply_access(
                &mut changes,
                fixture.context(),
                "app-1",
                AccessMode::Unrestricted,
            )
            .await;
            let removal = access::plan_entry_removal(fixture.context(), "app-1").await;

            drop(changes);
            assert!(
                matches!(planned, Err(DomainError::ItemAbsent)),
                "{planned:?}"
            );
            assert!(
                matches!(applied, Err(AccessError::Domain(DomainError::ItemAbsent))),
                "{applied:?}"
            );
            assert!(
                matches!(removal, Err(DomainError::ItemAbsent)),
                "{removal:?}"
            );
            assert_eq!(written(&fixture), Vec::<String>::new(), "{firmware:?}");
            let config = fixture.handle().running_config_text();
            assert!(!config.contains("proxy app-1 "), "{config}");
            fixture.shutdown().await?;
        }
        Ok(())
    }

    /// A router that acknowledges the protecting line and does not apply it is not asked to
    /// publish the entry: the read-back of the first change stops the change.
    #[tokio::test]
    async fn an_entry_is_not_published_when_its_protection_was_not_applied() -> TestResult {
        let faults = FaultInjection::default().silent_noop_path("parse");
        let fixture = Fixture::spawn_with_faults(Firmware::V5_1, faults).await?;
        assert!(fixture.handle().configure("ip http proxy app-1"));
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
                &outcome,
                Err(AccessError::Unchanged { source })
                    if matches!(**source, WorkflowError::VerificationFailed { field: _ })
            ),
            "{outcome:?}"
        );
        assert_eq!(written(&fixture), ["ip http proxy app-1 auth"]);
        fixture.shutdown().await?;
        Ok(())
    }
}
