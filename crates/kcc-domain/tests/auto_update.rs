//! The automatic-update policy of the router: the switch, the channel and the schedule are set
//! and read back as their exact lines, and removing a value the router does not keep is
//! refused with nothing sent.

mod support;

#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    reason = "integration assertions define the automatic-update contract"
)]
mod tests {
    use kcc_domain::{DomainError, components};

    use crate::support::{Fixture, PROFILES, TestResult};

    /// The lines of every write request after `before` requests.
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
    async fn automatic_updates_are_switched_and_their_values_removed() -> TestResult {
        for firmware in PROFILES {
            let fixture = Fixture::spawn(firmware).await?;
            let before = fixture.handle().request_log().len();
            let mut changes = fixture.changes().await?;
            for operation in [
                components::auto_update::plan_enabled(fixture.context(), false)?,
                components::plan_auto_update_channel(fixture.context(), "stable")?,
                components::plan_auto_update_schedule(fixture.context(), "night")?,
            ] {
                drop(
                    changes
                        .apply_cli(components::change_request(&operation)?)
                        .await?,
                );
            }
            let kept = components::auto_update::read(fixture.context()).await?;
            assert!(!kept.enabled);
            assert_eq!(kept.channel.as_deref(), Some("stable"));
            assert_eq!(kept.schedule.as_deref(), Some("night"));
            for operation in [
                components::auto_update::plan_enabled(fixture.context(), true)?,
                components::auto_update::plan_channel_reset(fixture.context())?,
                components::auto_update::plan_schedule_clear(fixture.context())?,
            ] {
                components::auto_update::require_listed(fixture.context(), &operation).await?;
                drop(
                    changes
                        .apply_cli(components::change_request(&operation)?)
                        .await?,
                );
            }
            drop(changes);
            let reset = components::auto_update::read(fixture.context()).await?;
            assert!(reset.enabled && reset.channel.is_none() && reset.schedule.is_none());
            assert_eq!(
                sent(&fixture, before),
                [
                    "components auto-update disable",
                    "components auto-update channel stable",
                    "components auto-update schedule night",
                    "no components auto-update disable",
                    "no components auto-update channel",
                    "no components auto-update schedule",
                ]
            );
            fixture.shutdown().await?;
        }
        Ok(())
    }

    /// Removing a channel or schedule the router does not keep is a typed refusal with
    /// nothing sent.
    #[tokio::test]
    async fn removing_an_unset_channel_or_schedule_is_refused_unsent() -> TestResult {
        for firmware in PROFILES {
            let fixture = Fixture::spawn(firmware).await?;
            let before = fixture.handle().request_log().len();
            for operation in [
                components::auto_update::plan_channel_reset(fixture.context())?,
                components::auto_update::plan_schedule_clear(fixture.context())?,
            ] {
                assert!(matches!(
                    components::auto_update::require_listed(fixture.context(), &operation).await,
                    Err(DomainError::ItemAbsent)
                ));
            }
            assert_eq!(sent(&fixture, before), Vec::<String>::new());
            fixture.shutdown().await?;
        }
        Ok(())
    }
}
