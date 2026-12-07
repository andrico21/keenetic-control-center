//! The guards of the speed-limit planners.
//!
//! A removal matches the row it names exactly, a limit is set only for a unicast client and a
//! listed segment, and a refusal sends nothing.

use kcc_catalog::ValidationIssue;
use kcc_domain::{
    DomainError,
    traffic_shape::{self, model::SegmentLimit},
};
use kcc_rci::ObjectName;
use kcc_testkit::FaultInjection;
use serde_json::json;

use crate::{
    limit,
    support::{Fixture, PROFILES, TestResult},
};

/// Todo 44 (B4): a limit row whose address merely contains the typed one, or only starts with
/// it, is another client's: the removal is refused and sends nothing.
#[tokio::test]
async fn a_row_that_only_looks_like_the_typed_address_is_not_that_clients_limit() -> TestResult {
    for listed in ["02:00:00:00:44:01:ff", "x02:00:00:00:44:01"] {
        let rows = json!({"host": [{"mac": listed, "rate": 5000_u32}]});
        let faults = FaultInjection::default().rc_override("/ip/traffic-shape", rows);
        let fixture = Fixture::spawn_with_faults(PROFILES[1], faults).await?;

        let refused =
            traffic_shape::plan_remove_client(fixture.context(), "02:00:00:00:44:01".parse()?)
                .await;

        assert!(
            matches!(refused, Err(DomainError::ItemAbsent)),
            "{listed}: {refused:?}"
        );
        assert_eq!(fixture.commands_sent(), Vec::<String>::new());
        fixture.shutdown().await?;
    }
    Ok(())
}

/// Todo 44 (B4): a segment's limit is removed by the interface's exact name: a prefix of it, a
/// piece of it and its other spelling name no limit, and nothing is sent.
#[tokio::test]
async fn a_segment_limit_is_removed_only_by_the_exact_interface_name() -> TestResult {
    let fixture = Fixture::spawn(PROFILES[1]).await?;
    assert!(
        fixture
            .handle()
            .configure("interface Bridge10 traffic-shape rate 4000")
    );
    let router = fixture.context();

    for typed in ["Bridge1", "ridge10", "bridge10", "BRIDGE10"] {
        let name: ObjectName = typed.parse()?;
        let refused = traffic_shape::plan_remove_segment(router, &name).await;
        assert!(
            matches!(refused, Err(DomainError::ItemAbsent)),
            "{typed}: {refused:?}"
        );
    }

    let exact: ObjectName = "Bridge10".parse()?;
    let removal = traffic_shape::plan_remove_segment(router, &exact).await;
    assert!(removal.is_ok(), "{removal:?}");
    assert_eq!(fixture.commands_sent(), Vec::<String>::new());
    fixture.shutdown().await?;
    Ok(())
}

/// The address of six octets as a router spells it. The addresses no client has are built at run
/// time: the repository holds no address outside the synthetic range as text.
fn mac_text(octets: [u8; 6]) -> String {
    let [first, second, third, fourth, fifth, sixth] = octets;
    format!("{first:02x}:{second:02x}:{third:02x}:{fourth:02x}:{fifth:02x}:{sixth:02x}")
}

/// Todo 44 (B4): a limit is refused, as a typed error before any request, for a broadcast, a
/// multicast or an all-zero address, which no client has; a unicast address is accepted.
#[tokio::test]
async fn a_limit_for_an_address_no_client_has_is_refused_before_any_request() -> TestResult {
    let fixture = Fixture::spawn(PROFILES[1]).await?;
    for octets in [
        [0xff_u8; 6],
        [0x01, 0x00, 0x5e, 0x00, 0x00, 0x01],
        [0x33, 0x33, 0x00, 0x00, 0x00, 0x01],
        [0x00_u8; 6],
    ] {
        let mac = mac_text(octets);
        let refused =
            traffic_shape::plan_client(fixture.context(), mac.parse()?, &limit(5000)?).await;
        assert!(
            matches!(&refused, Err(DomainError::Validation { issues })
                if issues == &[ValidationIssue::InvalidValue { field: "mac".to_owned() }]),
            "{mac}: {refused:?}"
        );
    }
    for mac in [
        "02:00:00:00:44:01".to_owned(),
        mac_text([0xfc, 0xaa, 0x14, 0x00, 0x00, 0x01]),
    ] {
        let accepted =
            traffic_shape::plan_client(fixture.context(), mac.parse()?, &limit(5000)?).await;
        assert!(accepted.is_ok(), "{mac}: {accepted:?}");
    }
    assert_eq!(fixture.commands_sent(), Vec::<String>::new());
    fixture.shutdown().await?;
    Ok(())
}

/// Todo 44 (B4): a segment's limit names an interface the router lists, in its own spelling.
///
/// A case variant, a prefix, a piece and an unknown name are refused before any request, and
/// the listed names are accepted.
#[tokio::test]
async fn a_segment_limit_is_set_only_on_an_interface_the_router_lists() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn(firmware).await?;
        let router = fixture.context();
        for typed in ["bridge0", "BRIDGE0", "Bridge", "ridge0", "Bridge99"] {
            let segment = SegmentLimit::new(typed.parse()?, limit(4000)?);
            let refused = traffic_shape::plan_segment(router, &segment).await;
            assert!(
                matches!(refused, Err(DomainError::ItemAbsent)),
                "{firmware:?} {typed}: {refused:?}"
            );
        }
        assert_eq!(fixture.commands_sent(), Vec::<String>::new());

        let segment = SegmentLimit::new("Bridge0".parse()?, limit(4000)?);
        let accepted = traffic_shape::plan_segment(router, &segment).await;
        assert!(accepted.is_ok(), "{firmware:?}: {accepted:?}");
        let port = SegmentLimit::new("ISP".parse()?, limit(4000)?);
        let not_a_segment = traffic_shape::plan_segment(router, &port).await;
        assert!(
            matches!(&not_a_segment, Err(DomainError::Validation { issues })
                if issues == &[ValidationIssue::InvalidValue { field: "interface".to_owned() }]),
            "{firmware:?} a listed interface that is not a bridge: {not_a_segment:?}"
        );
        fixture.shutdown().await?;
    }
    Ok(())
}
