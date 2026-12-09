//! The class of a change to a profile: a management change when the profile's domain is the
//! name kcc reaches the router by.

use kcc_app::permissions::Permission;
use kcc_catalog::Risk;
use kcc_domain::dyndns::{plan, plan_create, setting::Field};

use crate::{
    helpers::{domain, name, spec},
    support::{Fixture, PROFILES, TestResult},
};

/// A profile whose domain is the name kcc reaches the router by is a management change for
/// every plan on it, in any letter case and with a trailing dot; another profile is a write.
#[tokio::test]
async fn a_profile_kcc_reaches_the_router_by_is_a_management_change() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn(firmware).await?;
        assert!(fixture.handle().configure("dyndns profile alpha type noip"));
        assert!(
            fixture
                .handle()
                .configure("dyndns profile alpha domain ALPHA.Example.invalid")
        );
        assert!(
            fixture
                .handle()
                .configure("dyndns profile beta domain beta.example.invalid")
        );
        let via = fixture.context_via("alpha.example.invalid.")?;
        let alpha = name("alpha")?;
        let beta = name("beta")?;

        let moves = [
            plan::plan_remove(&via, &alpha).await?.risk,
            plan::plan_clear(&via, &alpha, Field::Service).await?.risk,
            plan::plan_set(&via, &alpha, &domain("other.example.invalid")?)
                .await?
                .risk,
        ];
        assert_eq!(moves, [Risk::Management; 3], "{firmware:?}");
        let other = [
            plan::plan_remove(&via, &beta).await?.risk,
            plan::plan_remove(fixture.context(), &alpha).await?.risk,
        ];
        assert_eq!(other, [Risk::Write; 2], "{firmware:?}");
        fixture.shutdown().await?;
    }
    Ok(())
}

/// Every plan on a profile, whatever its class, needs the write permission.
#[tokio::test]
async fn every_profile_plan_needs_the_write_permission() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn(firmware).await?;
        assert!(fixture.handle().configure("dyndns profile alpha type noip"));
        assert!(
            fixture
                .handle()
                .configure("dyndns profile alpha domain alpha.example.invalid")
        );
        let router = fixture.context();
        let alpha = name("alpha")?;
        let permissions = [
            plan::plan_set(router, &alpha, &domain("other.example.invalid")?)
                .await?
                .permission,
            plan::plan_clear(router, &alpha, Field::Service)
                .await?
                .permission,
            plan::plan_remove(router, &alpha).await?.permission,
            plan_create(router, &spec("beta", "noip", "beta.example.invalid")?)
                .await?
                .permission,
        ];
        assert_eq!(permissions, [Permission::Write; 4], "{firmware:?}");
        fixture.shutdown().await?;
    }
    Ok(())
}
