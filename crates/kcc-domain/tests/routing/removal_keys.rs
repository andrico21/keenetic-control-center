//! Removing a static route names exactly one configured row.

use kcc_domain::{
    DomainError,
    routing::{
        change,
        model::{Ipv4Route, Ipv6Route},
        read,
    },
};
use kcc_testkit::FaultInjection;

use crate::support::{Fixture, PROFILES, TestResult};

/// The IPv4 rows the tests configure: one network through two gateways on `ISP`, and the
/// first gateway on `Bridge0`.
const V4_ROWS: [&str; 3] = [
    "ip route 198.51.100.0 255.255.255.0 192.0.2.254 ISP",
    "ip route 198.51.100.0 255.255.255.0 192.0.2.253 ISP",
    "ip route 198.51.100.0 255.255.255.0 192.0.2.254 Bridge0",
];

/// The IPv6 rows the tests configure, in the same arrangement.
const V6_ROWS: [&str; 3] = [
    "ipv6 route 2001:db8:7::/64 ISP 2001:db8::1",
    "ipv6 route 2001:db8:7::/64 ISP 2001:db8::2",
    "ipv6 route 2001:db8:7::/64 Bridge0 2001:db8::1",
];

/// The IPv4 removal request naming the network and the members given.
fn v4(gateway: Option<&str>, interface: Option<&str>) -> Ipv4Route {
    let mut route = Ipv4Route::network("198.51.100.0", "255.255.255.0", "");
    route.gateway = gateway.map(str::to_owned);
    route.interface = interface.map(str::to_owned);
    route
}

/// The IPv6 removal request naming the prefix and the members given.
fn v6(gateway: Option<&str>, interface: Option<&str>) -> Ipv6Route {
    let mut route = Ipv6Route::via_gateway("2001:db8:7::/64", "");
    route.gateway = gateway.map(str::to_owned);
    route.interface = interface.map(str::to_owned);
    route
}

/// The removal lines the fake router received.
fn removals(fixture: &Fixture) -> Vec<String> {
    fixture
        .handle()
        .request_log()
        .iter()
        .flat_map(|record| {
            record
                .commands()
                .flatten()
                .map(str::to_owned)
                .collect::<Vec<_>>()
        })
        .filter(|line| line.starts_with("no "))
        .collect()
}

/// Stack review S2: a removal naming more than one configured route is refused with
/// nothing sent, in both families on both firmware profiles.
///
/// With rows `N M GW1 ISP`, `N M GW2 ISP` and `N M GW1 Bridge0`, a removal naming `N M ISP`,
/// `N M` or `N M GW1` is `RouteAmbiguous` and every row stays.
#[tokio::test]
async fn a_key_naming_more_than_one_route_is_refused_unsent() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn(firmware).await?;
        for line in V4_ROWS.iter().chain(&V6_ROWS) {
            assert!(fixture.handle().configure(line), "{line}");
        }
        let mut changes = fixture.changes().await?;
        for (gateway, interface) in [
            (None, Some("ISP")),
            (None, None),
            (Some("192.0.2.254"), None),
        ] {
            let refused =
                change::remove_ipv4(&mut changes, fixture.context(), &v4(gateway, interface)).await;
            assert!(
                matches!(refused, Err(DomainError::RouteAmbiguous)),
                "{firmware:?} {gateway:?} {interface:?}: {refused:?}"
            );
        }
        for (gateway, interface) in [
            (None, Some("ISP")),
            (None, None),
            (Some("2001:db8::1"), None),
        ] {
            let refused =
                change::remove_ipv6(&mut changes, fixture.context(), &v6(gateway, interface)).await;
            assert!(
                matches!(refused, Err(DomainError::RouteAmbiguous)),
                "{firmware:?} {gateway:?} {interface:?}: {refused:?}"
            );
        }
        assert_eq!(removals(&fixture), Vec::<String>::new(), "nothing sent");
        assert_eq!(read::ipv4_configured(fixture.context()).await?.len(), 3);
        assert_eq!(read::ipv6_configured(fixture.context()).await?.len(), 3);
        drop(changes);
        fixture.shutdown().await?;
    }
    Ok(())
}

/// Stack review S2: the full key removes exactly one row and leaves the others; a partial
/// key that names one row removes that row, by its full key.
#[tokio::test]
async fn the_full_key_and_a_unique_partial_key_remove_exactly_one_route() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn(firmware).await?;
        for line in V4_ROWS.iter().chain(&V6_ROWS) {
            assert!(fixture.handle().configure(line), "{line}");
        }
        let mut changes = fixture.changes().await?;

        drop(
            change::remove_ipv4(
                &mut changes,
                fixture.context(),
                &v4(Some("192.0.2.254"), Some("ISP")),
            )
            .await?,
        );
        drop(
            change::remove_ipv4(
                &mut changes,
                fixture.context(),
                &v4(Some("192.0.2.253"), None),
            )
            .await?,
        );
        drop(
            change::remove_ipv6(
                &mut changes,
                fixture.context(),
                &v6(Some("2001:db8::1"), Some("ISP")),
            )
            .await?,
        );
        drop(
            change::remove_ipv6(
                &mut changes,
                fixture.context(),
                &v6(Some("2001:db8::2"), None),
            )
            .await?,
        );

        assert_eq!(
            removals(&fixture),
            [
                "no ip route 198.51.100.0 255.255.255.0 192.0.2.254 ISP",
                "no ip route 198.51.100.0 255.255.255.0 192.0.2.253 ISP",
                "no ipv6 route 2001:db8:7::/64 ISP 2001:db8::1",
                "no ipv6 route 2001:db8:7::/64 ISP 2001:db8::2",
            ],
            "{firmware:?}: the unique partial key is sent as the row's full key"
        );
        let running = fixture.handle().running_config_text();
        assert!(
            running.contains(V4_ROWS[2]),
            "the other row stays: {running}"
        );
        assert!(
            running.contains(V6_ROWS[2]),
            "the other row stays: {running}"
        );
        assert!(!running.contains(V4_ROWS[0]) && !running.contains(V4_ROWS[1]));
        assert!(!running.contains(V6_ROWS[0]) && !running.contains(V6_ROWS[1]));
        drop(changes);
        fixture.shutdown().await?;
    }
    Ok(())
}

/// A route on another network that a request naming its interface only (no gateway) names:
/// the words of that line are not the first words of the row's line.
const V4_OTHER: &str = "ip route 203.0.113.0 255.255.255.0 192.0.2.7 Bridge1";

/// Stack review S2: a removal by a unique partial key that the router acknowledges and does
/// not apply is not reported as applied: the row it resolved is still configured.
///
/// Both keys that are the first words of their row's line (a gateway on IPv4, an interface
/// on IPv6) and keys that are not (an interface on IPv4, a gateway on IPv6) are tried.
#[tokio::test]
async fn a_unique_partial_key_the_router_ignores_is_not_applied() -> TestResult {
    for firmware in PROFILES {
        let faults = FaultInjection::default().silent_noop_path("parse");
        let fixture = Fixture::spawn_with_faults(firmware, faults).await?;
        for line in V4_ROWS.iter().chain(&V6_ROWS).chain(&[V4_OTHER]) {
            assert!(fixture.handle().configure(line), "{line}");
        }
        let mut other = Ipv4Route::network("203.0.113.0", "255.255.255.0", "");
        other.gateway = None;
        other.interface = Some("Bridge1".to_owned());
        let mut changes = fixture.changes().await?;

        let v4_results = [
            change::remove_ipv4(
                &mut changes,
                fixture.context(),
                &v4(Some("192.0.2.253"), None),
            )
            .await,
            change::remove_ipv4(&mut changes, fixture.context(), &other).await,
        ];
        let v6_results = [
            change::remove_ipv6(
                &mut changes,
                fixture.context(),
                &v6(Some("2001:db8::2"), None),
            )
            .await,
            change::remove_ipv6(&mut changes, fixture.context(), &v6(None, Some("Bridge0"))).await,
        ];

        for result in v4_results.iter().chain(&v6_results) {
            assert!(
                matches!(result, Err(DomainError::RouteCountMismatch)),
                "{firmware:?}: {result:?}"
            );
        }
        let running = fixture.handle().running_config_text();
        for line in [V4_ROWS[1], V4_OTHER, V6_ROWS[1], V6_ROWS[2]] {
            assert!(running.contains(line), "{line} stays: {running}");
        }
        drop(changes);
        fixture.shutdown().await?;
    }
    Ok(())
}
