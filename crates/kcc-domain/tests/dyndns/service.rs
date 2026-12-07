//! The service of a profile is sent as the catalog spells it.

use kcc_domain::{
    DomainError,
    dyndns::{change_request, plan, setting::Setting},
};

use crate::{
    helpers::{holds, lines_received, name},
    support::{Fixture, PROFILES, TestResult},
};

/// The service is sent as the catalog spells it, whatever letter case it is given, and a
/// service the catalog does not know is refused before anything is sent.
#[tokio::test]
async fn the_service_is_sent_in_the_spelling_of_the_catalog() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn(firmware).await?;
        for line in [
            "dyndns profile alpha type noip",
            "dyndns profile alpha domain alpha.example.invalid",
        ] {
            assert!(fixture.handle().configure(line), "{line}");
        }
        let router = fixture.context();
        let operation = plan::plan_set(
            router,
            &name("alpha")?,
            &Setting::Service("NoIP".to_owned()),
        )
        .await?;
        let mut changes = fixture.changes().await?;
        drop(changes.apply_cli(change_request(&operation)).await?);
        assert!(holds(&fixture, "dyndns profile alpha type noip")?);
        drop(changes);

        let before = lines_received(&fixture).len();
        let refused = plan::plan_set(
            router,
            &name("alpha")?,
            &Setting::Service("dynu".to_owned()),
        )
        .await;
        assert!(
            matches!(refused, Err(DomainError::Validation { issues: _ })),
            "{firmware:?}: {refused:?}"
        );
        assert_eq!(lines_received(&fixture).len(), before);
        fixture.shutdown().await?;
    }
    Ok(())
}
