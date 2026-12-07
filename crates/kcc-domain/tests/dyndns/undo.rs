//! What a failed addition says it left behind: the profile and whether it may be updating.

use kcc_domain::dyndns::{add::AddError, apply_create, read};
use kcc_i18n::keys;
use kcc_testkit::FaultInjection;

use crate::{
    add::full,
    helpers::lines_received,
    support::{Fixture, PROFILES, TestResult},
};

/// A line refused and then the removal refused too: the profile stays, and the outcome says
/// whether the failed line was the one that sets it going.
#[tokio::test]
async fn a_profile_that_cannot_be_removed_again_is_reported_as_left() -> TestResult {
    for firmware in PROFILES {
        for (refused, updating) in [("domain", false), ("type", true)] {
            let faults = FaultInjection::default()
                .fail_parse_matching(refused, 1)
                .fail_parse_matching("no dyndns profile", 1);
            let fixture = Fixture::spawn_with_faults(firmware, faults).await?;
            let mut changes = fixture.changes().await?;

            let outcome = apply_create(&mut changes, fixture.context(), &full()?).await;

            let context = format!("{firmware:?} {refused}: {outcome:?}");
            let Err(
                error @ AddError::NotRemoved {
                    source: _,
                    removal: _,
                    may_be_updating,
                },
            ) = outcome
            else {
                return Err(context.into());
            };
            assert_eq!(may_be_updating, updating, "{context}");
            assert_eq!(
                error.left(),
                Some(if updating {
                    keys::DOMAINS_DYNDNS_NOT_REMOVED_UPDATING
                } else {
                    keys::DOMAINS_DYNDNS_NOT_REMOVED
                })
            );
            assert_eq!(
                read::profiles(fixture.context()).await?.len(),
                1,
                "{context}"
            );
            fixture.shutdown().await?;
        }
    }
    Ok(())
}

/// A router that cannot be read after the failure leaves the question open: nothing is
/// removed, and the outcome says the profile may exist and whether it may be updating.
#[tokio::test]
async fn a_router_that_cannot_be_read_after_the_failure_is_reported_as_unread() -> TestResult {
    for firmware in PROFILES {
        for (word, updating) in [("domain", false), ("type", true)] {
            let faults = FaultInjection::default().disconnect_after_parse(word.to_owned());
            let fixture = Fixture::spawn_with_faults(firmware, faults).await?;
            let mut changes = fixture.changes().await?;

            let outcome = apply_create(&mut changes, fixture.context(), &full()?).await;

            let context = format!("{firmware:?} {word}: {outcome:?}");
            let Err(
                error @ AddError::Unread {
                    source: _,
                    may_be_updating,
                },
            ) = outcome
            else {
                return Err(context.into());
            };
            assert_eq!(may_be_updating, updating, "{context}");
            assert_eq!(
                error.left(),
                Some(if updating {
                    keys::DOMAINS_DYNDNS_UNREAD_UPDATING
                } else {
                    keys::DOMAINS_DYNDNS_UNREAD
                })
            );
            assert!(
                lines_received(&fixture)
                    .iter()
                    .all(|line| !line.starts_with("no dyndns")),
                "{context}"
            );
            assert!(
                fixture
                    .handle()
                    .running_config_text()
                    .contains("dyndns profile alpha"),
                "{context}"
            );
            fixture.shutdown().await?;
        }
    }
    Ok(())
}
