//! The read: every segment and access point with its type and addresses.

use kcc_domain::wifi::acl::{self, AclType};

use crate::{
    helpers::{MANAGED, OTHER, configure, text},
    support::{Fixture, PROFILES, TestResult},
};

/// Every segment and access point is listed, a list with its type and addresses in the
/// router's order, and an interface of another kind is not.
#[tokio::test]
async fn the_lists_of_segments_and_access_points_are_read() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn(firmware).await?;
        configure(
            &fixture,
            &[
                format!("interface {MANAGED} mac access-list type permit"),
                format!("interface {MANAGED} mac access-list address {}", text(1)),
                format!("interface {MANAGED} mac access-list address {}", text(2)),
                "interface Bridge0 mac access-list type deny".to_owned(),
            ],
        );

        let lists = acl::read(fixture.context()).await?;

        let names: Vec<&str> = lists.iter().map(|list| list.interface.as_str()).collect();
        for expected in ["Bridge0", MANAGED, OTHER] {
            assert!(names.contains(&expected), "{firmware:?}: {names:?}");
        }
        assert!(
            lists
                .iter()
                .all(|list| matches!(list.kind.as_str(), "Bridge" | "AccessPoint")),
            "{firmware:?}: {names:?}"
        );
        let managed = lists.iter().find(|list| list.interface == MANAGED);
        assert_eq!(managed.map(|list| list.mode), Some(Some(AclType::Permit)));
        assert_eq!(
            managed.map(|list| list.addresses.clone()),
            Some(vec![text(1), text(2)])
        );
        let bridge = lists.iter().find(|list| list.interface == "Bridge0");
        assert_eq!(bridge.map(|list| list.mode), Some(Some(AclType::Deny)));
        assert_eq!(bridge.map(|list| list.kind.as_str()), Some("Bridge"));
        let other = lists.iter().find(|list| list.interface == OTHER);
        assert_eq!(
            other.map(|list| (list.mode, list.addresses.len())),
            Some((None, 0))
        );
        fixture.shutdown().await?;
    }
    Ok(())
}

/// The type stays while the addresses are removed, as the capture's `none` over 146
/// addresses shows: a list without a word is read as no type, not as a refusal.
#[tokio::test]
async fn the_addresses_are_kept_whatever_the_type() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn(firmware).await?;
        configure(
            &fixture,
            &[
                format!("interface {OTHER} mac access-list type none"),
                format!("interface {OTHER} mac access-list address {}", text(3)),
            ],
        );

        let lists = acl::read(fixture.context()).await?;

        let other = lists.iter().find(|list| list.interface == OTHER);
        assert_eq!(other.map(|list| list.mode), Some(Some(AclType::None)));
        assert_eq!(
            other.map(|list| list.addresses.clone()),
            Some(vec![text(3)])
        );
        fixture.shutdown().await?;
    }
    Ok(())
}
