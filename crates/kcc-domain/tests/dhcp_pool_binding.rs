//! A DHCP pool the router binds to its interface by the interface's name.
//!
//! `show interface` of a real KN-1811 on 5.1.10 keys a row by the interface id and carries
//! the name the running configuration prints in `bind` as `interface-name`, so a pool of a
//! renamed interface never names a key.

#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    clippy::tests_outside_test_module,
    reason = "integration tests use assertions and a boxed error result"
)]

mod support;

use core::net::Ipv4Addr;

use kcc_domain::{DomainError, dhcp, dhcp::model::PoolConfig};
use kcc_testkit::model::Firmware;
use serde_json::{Value, json};

use crate::support::{Fixture, PROFILES, TestResult};

/// The synthetic `show interface` of the committed real-shape fixtures: `Bridge0` on
/// `192.0.2.0/24`, and `Bridge1` on `198.51.100.0/24` whose `interface-name` is `net-2`.
fn real_interfaces() -> TestResult<Value> {
    Ok(serde_json::from_str(include_str!(
        "../../kcc-testkit/fixtures/KN-1811/real-5.1.10/show-interface.json"
    ))?)
}

/// A pool on `198.51.100.0/24` bound to `interface`.
fn pool_on(name: &str, interface: &str) -> PoolConfig {
    PoolConfig::new(
        name.to_owned(),
        Ipv4Addr::new(198, 51, 100, 10),
        Ipv4Addr::new(198, 51, 100, 50),
    )
    .with_default_router(Ipv4Addr::new(198, 51, 100, 24))
    .with_lease_seconds(3600)
    .with_interface(interface.to_owned())
    .with_enabled(true)
}

/// Writes `pools` to the fake serving `interfaces` and plans a lease of `address`.
async fn planned(
    firmware: Firmware,
    interfaces: Value,
    pools: &[PoolConfig],
    address: Ipv4Addr,
) -> TestResult<(Fixture, Result<kcc_domain::ChangeOp, DomainError>)> {
    let fixture = Fixture::spawn_with_show(firmware, [("interface", interfaces)]).await?;
    let mut changes = fixture.changes().await?;
    for pool in pools {
        let plan = dhcp::plan_pool(fixture.context(), pool)?;
        drop(dhcp::apply(&mut changes, fixture.context(), &plan).await?);
    }
    drop(changes);
    let lease =
        dhcp::plan_static_lease(fixture.context(), "02:00:00:00:34:aa".parse()?, address).await;
    Ok((fixture, lease))
}

/// Todo 34: a static lease is planned, applied and read back on a pool bound by name.
///
/// The pool binds `net-2`, the `interface-name` of `Bridge1`; the lease is inside that
/// interface's subnet, so it is planned as it is on a pool bound by id.
#[tokio::test]
async fn a_static_lease_is_planned_on_a_pool_bound_by_the_interface_name() -> TestResult {
    for firmware in PROFILES {
        let address = Ipv4Addr::new(198, 51, 100, 77);
        let (fixture, lease) = planned(
            firmware,
            real_interfaces()?,
            &[pool_on("pool-2", "net-2")],
            address,
        )
        .await?;
        let mut changes = fixture.changes().await?;

        drop(dhcp::apply(&mut changes, fixture.context(), &lease?).await?);

        let leases = dhcp::read_static_leases(fixture.context()).await?;
        assert!(
            leases.iter().any(|entry| {
                entry.mac.as_deref() == Some("02:00:00:00:34:aa")
                    && entry.address.as_deref() == Some("198.51.100.77")
            }),
            "{firmware:?}: {leases:?}"
        );
        drop(changes);
        fixture.shutdown().await?;
    }
    Ok(())
}

/// Todo 34: a lease outside the subnet of a pool bound by name is still refused unsent.
#[tokio::test]
async fn a_lease_outside_a_pool_bound_by_name_is_refused() -> TestResult {
    for firmware in PROFILES {
        let address = Ipv4Addr::new(192, 0, 2, 99);
        let (fixture, lease) = planned(
            firmware,
            real_interfaces()?,
            &[pool_on("pool-2", "net-2")],
            address,
        )
        .await?;

        assert!(
            matches!(lease, Err(DomainError::StaticLeaseOutsidePool)),
            "{firmware:?}: {lease:?}"
        );
        fixture.shutdown().await?;
    }
    Ok(())
}

/// Todo 34: a pool whose interface the router does not list fails loudly and says nothing
/// of the name.
///
/// Nothing proves the lease is inside or outside that pool, so the plan is neither a
/// refusal as outside nor a lease.
#[tokio::test]
async fn a_pool_bound_to_an_interface_the_router_does_not_list_fails_loudly() -> TestResult {
    for firmware in PROFILES {
        let planted = "planted-iface-9";
        let address = Ipv4Addr::new(198, 51, 100, 77);
        let (fixture, lease) = planned(
            firmware,
            real_interfaces()?,
            &[pool_on("pool-2", planted)],
            address,
        )
        .await?;

        let shown = match &lease {
            Err(error @ DomainError::UnreadableAnswer(_)) => format!("{error} {error:?}"),
            other => return Err(format!("{firmware:?}: {other:?}").into()),
        };
        assert!(
            !shown.contains(planted),
            "{firmware:?}: names the bind: {shown}"
        );
        fixture.shutdown().await?;
    }
    Ok(())
}

/// Todo 34: a name two interfaces answer to places no lease, and it blocks no other pool.
///
/// `Bridge2` takes `net-2` too, so the pool bound to it cannot say which subnet it serves.
/// A lease in the subnet of `Bridge1` fails loudly; a lease in the subnet of a second,
/// unambiguous pool is planned.
#[tokio::test]
async fn an_ambiguous_interface_name_places_no_lease() -> TestResult {
    for firmware in PROFILES {
        let mut interfaces = real_interfaces()?;
        let slot = interfaces
            .pointer_mut("/Bridge2/interface-name")
            .ok_or("fixture has Bridge2")?;
        *slot = json!("net-2");
        let by_id = PoolConfig::new(
            "pool-1".to_owned(),
            Ipv4Addr::new(192, 0, 2, 10),
            Ipv4Addr::new(192, 0, 2, 50),
        )
        .with_default_router(Ipv4Addr::new(192, 0, 2, 2))
        .with_interface("Bridge0".to_owned())
        .with_enabled(true);
        let pools = [pool_on("pool-2", "net-2"), by_id];

        let (fixture, ambiguous) = planned(
            firmware,
            interfaces.clone(),
            &pools,
            Ipv4Addr::new(198, 51, 100, 77),
        )
        .await?;
        let other = dhcp::plan_static_lease(
            fixture.context(),
            "02:00:00:00:34:ab".parse()?,
            Ipv4Addr::new(192, 0, 2, 99),
        )
        .await;

        assert!(
            matches!(ambiguous, Err(DomainError::UnreadableAnswer(_))),
            "{firmware:?}: {ambiguous:?}"
        );
        assert!(other.is_ok(), "{firmware:?}: {other:?}");
        fixture.shutdown().await?;
    }
    Ok(())
}
