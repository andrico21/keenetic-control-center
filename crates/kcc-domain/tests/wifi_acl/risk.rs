//! The class of a change: a management change when it can shut a client out of an interface
//! kcc may reach the router through.

use kcc_catalog::Risk;
use kcc_domain::wifi::{
    acl::AclType,
    acl_plan::{plan_acl_add, plan_acl_clear, plan_acl_remove, plan_acl_type},
};

use crate::{
    helpers::{MANAGED, OTHER, address, configure, interface, text},
    support::{Fixture, PROFILES, TestResult},
};

/// The risk of each change to the list of `name`, in the order type to permit, type to none,
/// add, remove, clear, for a list whose type is `mode`.
async fn risks(fixture: &Fixture, name: &str, mode: Option<AclType>) -> TestResult<[Risk; 5]> {
    let router = fixture.context();
    let target = interface(name)?;
    if let Some(found) = mode {
        configure(
            fixture,
            &[format!(
                "interface {name} mac access-list type {}",
                found.word()
            )],
        );
    }
    configure(
        fixture,
        &[format!(
            "interface {name} mac access-list address {}",
            text(1)
        )],
    );
    Ok([
        plan_acl_type(router, &target, AclType::Permit).await?.risk,
        plan_acl_type(router, &target, AclType::None).await?.risk,
        plan_acl_add(router, &target, &address(2)?).await?.risk,
        plan_acl_remove(router, &target, &address(1)?).await?.risk,
        plan_acl_clear(router, &target).await?.risk,
    ])
}

/// On the access point of the segment kcc is reached through, a change that can shut a
/// client out is a management change.
///
/// That is a change to a whitelist or a blacklist, adding to a blacklist, removing from or
/// clearing a whitelist, and anything on a list with no reported type. A loosening change is
/// a write.
#[tokio::test]
async fn a_change_that_can_shut_a_client_out_is_a_management_change() -> TestResult {
    use Risk::{Management as Shut, Write as Open};
    for firmware in PROFILES {
        for (mode, expected) in [
            (Some(AclType::Permit), [Shut, Open, Open, Shut, Shut]),
            (Some(AclType::Deny), [Shut, Open, Shut, Open, Open]),
            (Some(AclType::None), [Shut, Open, Open, Open, Open]),
            (None, [Shut, Open, Shut, Shut, Shut]),
        ] {
            let fixture = Fixture::spawn(firmware).await?;
            let risen = risks(&fixture, MANAGED, mode).await?;
            assert_eq!(risen, expected, "{firmware:?} {mode:?}");
            fixture.shutdown().await?;
        }
    }
    Ok(())
}

/// An access point no segment carrying kcc's connection includes is a write whatever the
/// change, and a router that cannot tell which interface carries the connection fails closed.
#[tokio::test]
async fn an_interface_off_the_management_path_is_a_write_and_an_unknown_path_fails_closed()
-> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn(firmware).await?;
        let off_path = risks(&fixture, OTHER, Some(AclType::Permit)).await?;
        assert_eq!(off_path, [Risk::Write; 5], "{firmware:?}");
        fixture.shutdown().await?;

        let unreached = Fixture::spawn_unreached(firmware).await?;
        let unknown = risks(&unreached, OTHER, Some(AclType::Permit)).await?;
        assert_eq!(
            unknown,
            [
                Risk::Management,
                Risk::Write,
                Risk::Write,
                Risk::Management,
                Risk::Management
            ]
        );
        unreached.shutdown().await?;
    }
    Ok(())
}
