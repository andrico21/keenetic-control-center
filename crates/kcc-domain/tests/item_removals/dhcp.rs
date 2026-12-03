//! Static leases and DHCP pools.

use core::net::Ipv4Addr;

use kcc_app::workflow::WorkflowError;
use kcc_domain::{DomainError, dhcp, dhcp::model::PoolConfig};
use kcc_testkit::FaultInjection;

use super::{listed, removals};
use crate::support::{Fixture, PROFILES, TestResult};

/// The pool of the tests, serving `192.0.2.80` to `192.0.2.120` on `Bridge0`.
fn pool(name: &str) -> PoolConfig {
    PoolConfig::new(
        name.to_owned(),
        Ipv4Addr::new(192, 0, 2, 80),
        Ipv4Addr::new(192, 0, 2, 120),
    )
    .with_default_router(Ipv4Addr::new(192, 0, 2, 1))
    .with_interface("Bridge0".to_owned())
    .with_enabled(true)
}

/// Todo 36: a static lease is removed by one `no` line naming its MAC address, the other
/// leases stay, and the read-back finds the lease gone (the last one included).
#[tokio::test]
async fn a_static_lease_is_removed_by_its_key_and_verified() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn(firmware).await?;
        assert!(
            fixture
                .handle()
                .configure("ip dhcp host 02:00:00:00:36:01 192.0.2.50")
        );
        assert!(
            fixture
                .handle()
                .configure("ip dhcp host 02:00:00:00:36:02 192.0.2.51")
        );
        let mut changes = fixture.changes().await?;

        for mac in ["02:00:00:00:36:01", "02:00:00:00:36:02"] {
            let plan = dhcp::plan_remove_static_lease(fixture.context(), mac.parse()?).await?;
            drop(dhcp::apply(&mut changes, fixture.context(), &plan).await?);
        }

        assert_eq!(
            removals(&fixture),
            [
                "no ip dhcp host 02:00:00:00:36:01",
                "no ip dhcp host 02:00:00:00:36:02"
            ],
            "{firmware:?}"
        );
        assert_eq!(dhcp::read_static_leases(fixture.context()).await?.len(), 0);
        drop(changes);
        fixture.shutdown().await?;
    }
    Ok(())
}

/// Todo 36: a lease the router does not list is refused before any `no` line is sent, and
/// the leases of other MAC addresses stay.
#[tokio::test]
async fn a_lease_the_router_does_not_list_is_refused_before_anything_is_sent() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn(firmware).await?;
        assert!(
            fixture
                .handle()
                .configure("ip dhcp host 02:00:00:00:36:01 192.0.2.50")
        );

        let refused =
            dhcp::plan_remove_static_lease(fixture.context(), "02:00:00:00:36:09".parse()?).await;

        assert!(
            matches!(refused, Err(DomainError::ItemAbsent)),
            "{refused:?}"
        );
        assert_eq!(removals(&fixture), Vec::<String>::new(), "nothing sent");
        assert_eq!(dhcp::read_static_leases(fixture.context()).await?.len(), 1);
        fixture.shutdown().await?;
    }
    Ok(())
}

/// Todo 36: a removal the router acknowledges but does not apply is reported as not applied.
#[tokio::test]
async fn a_lease_the_router_keeps_fails_its_removal() -> TestResult {
    for firmware in PROFILES {
        let faults = FaultInjection::default().silent_noop_path("parse");
        let fixture = Fixture::spawn_with_faults(firmware, faults).await?;
        assert!(
            fixture
                .handle()
                .configure("ip dhcp host 02:00:00:00:36:01 192.0.2.50")
        );
        let mut changes = fixture.changes().await?;
        let plan =
            dhcp::plan_remove_static_lease(fixture.context(), "02:00:00:00:36:01".parse()?).await?;

        let outcome = dhcp::apply(&mut changes, fixture.context(), &plan).await;

        assert!(
            matches!(outcome, Err(WorkflowError::VerificationFailed { field: _ })),
            "{firmware:?}: {outcome:?}"
        );
        drop(changes);
        fixture.shutdown().await?;
    }
    Ok(())
}

/// Todo 36: a pool is removed by one `no` line naming it, another pool stays.
#[tokio::test]
async fn a_pool_is_removed_by_its_name_and_verified() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn(firmware).await?;
        let mut changes = fixture.changes().await?;
        for name in ["Pool36", "Pool37"] {
            let plan = dhcp::plan_pool(fixture.context(), &pool(name))?;
            drop(dhcp::apply(&mut changes, fixture.context(), &plan).await?);
        }

        let plan = dhcp::plan_remove_pool(fixture.context(), "Pool36").await?;
        drop(dhcp::apply(&mut changes, fixture.context(), &plan).await?);

        assert_eq!(
            removals(&fixture),
            ["no ip dhcp pool Pool36"],
            "{firmware:?}"
        );
        let running = fixture.handle().running_config_text();
        assert!(!listed(&running, "ip dhcp pool Pool36"), "{running}");
        assert!(listed(&running, "ip dhcp pool Pool37"), "{running}");
        drop(changes);
        fixture.shutdown().await?;
    }
    Ok(())
}

/// Todo 36: a pool no router lists is refused before anything is sent.
#[tokio::test]
async fn a_pool_the_router_does_not_list_is_refused() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn(firmware).await?;

        let refused = dhcp::plan_remove_pool(fixture.context(), "Pool99").await;

        assert!(
            matches!(refused, Err(DomainError::ItemAbsent)),
            "{refused:?}"
        );
        assert_eq!(removals(&fixture), Vec::<String>::new(), "nothing sent");
        fixture.shutdown().await?;
    }
    Ok(())
}

/// Todo 36: the only pool serving a static lease is not removed; with another pool on the
/// same network it is.
#[tokio::test]
async fn the_only_pool_serving_a_lease_is_refused() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn(firmware).await?;
        let mut changes = fixture.changes().await?;
        let plan = dhcp::plan_pool(fixture.context(), &pool("Pool36"))?;
        drop(dhcp::apply(&mut changes, fixture.context(), &plan).await?);
        let lease = dhcp::plan_static_lease(
            fixture.context(),
            "02:00:00:00:36:01".parse()?,
            Ipv4Addr::new(192, 0, 2, 99),
        )
        .await?;
        drop(dhcp::apply(&mut changes, fixture.context(), &lease).await?);

        let refused = dhcp::plan_remove_pool(fixture.context(), "Pool36").await;

        assert!(
            matches!(refused, Err(DomainError::DhcpPoolInUse)),
            "{refused:?}"
        );
        assert_eq!(removals(&fixture), Vec::<String>::new(), "nothing sent");
        let other = dhcp::plan_pool(fixture.context(), &pool("Pool37"))?;
        drop(dhcp::apply(&mut changes, fixture.context(), &other).await?);
        let allowed = dhcp::plan_remove_pool(fixture.context(), "Pool36").await;
        assert!(allowed.is_ok(), "{allowed:?}");
        drop(changes);
        fixture.shutdown().await?;
    }
    Ok(())
}
