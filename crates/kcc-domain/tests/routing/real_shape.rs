//! The routing tables of a real 5.1.10 answer.

use kcc_domain::{
    DomainError,
    routing::{
        change,
        model::{Ipv4Route, RouteTableEntry},
        read,
    },
};
use serde_json::{Value, json};

use crate::support::{Fixture, PROFILES, TestResult, served};

/// The `destination` of every row.
fn destinations(rows: &[RouteTableEntry]) -> Vec<&str> {
    rows.iter()
        .filter_map(|row| row.extra.get("destination").and_then(Value::as_str))
        .collect()
}

/// Todo 16: the `{"route6": [...]}` envelope of a real router lists every IPv6 route.
#[tokio::test]
async fn the_real_ipv6_envelope_lists_every_route() -> TestResult {
    let answer: Value = serde_json::from_str(include_str!(
        "../../../kcc-testkit/fixtures/KN-1811/real-5.1.10/show-ipv6-route.json"
    ))?;
    for firmware in PROFILES {
        let fixture = Fixture::spawn_with_show(firmware, [("ipv6/route", answer.clone())]).await?;

        let rows = read::ipv6_table(fixture.context()).await?;

        let found = destinations(&rows);
        for expected in ["2001:db8:1::/64", "::/0", "2001:db8:2::/64"] {
            assert!(found.contains(&expected), "{expected} in {found:?}");
        }
        fixture.shutdown().await?;
    }
    Ok(())
}

/// Todo 16: the real IPv4 table, a bare list, lists every route.
#[tokio::test]
async fn the_real_ipv4_list_lists_every_route() -> TestResult {
    let answer: Value = serde_json::from_str(include_str!(
        "../../../kcc-testkit/fixtures/KN-1811/real-5.1.10/show-ip-route.json"
    ))?;
    for firmware in PROFILES {
        let fixture = Fixture::spawn_with_show(firmware, [("ip/route", answer.clone())]).await?;

        let rows = read::ipv4_table(fixture.context()).await?;

        let found = destinations(&rows);
        for expected in ["0.0.0.0/0", "192.0.2.0/24", "203.0.113.0/24"] {
            assert!(found.contains(&expected), "{expected} in {found:?}");
        }
        fixture.shutdown().await?;
    }
    Ok(())
}

/// The `ip route` rows of the committed real-shape `show rc ip route` answer.
fn real_routes() -> TestResult<Value> {
    let tree: Value = serde_json::from_str(include_str!(
        "../../../kcc-testkit/fixtures/KN-1811/real-5.1.10/show-rc-ip-route.json"
    ))?;
    Ok(tree.pointer("/ip/route").cloned().ok_or("no route rows")?)
}

/// Todo 33: the configured routes of a real 5.1.10 router (named members: a network with
/// its mask, a host, flags, a note) read with every member.
#[tokio::test]
async fn the_real_configured_routes_read_with_their_members() -> TestResult {
    let rows = real_routes()?;
    for firmware in PROFILES {
        let (router, handle) = served(
            firmware,
            |builder| builder.rc_fixture("/ip", json!({"route": rows.clone()})),
            "routing-real-configured",
        )
        .await?;

        let kept = read::ipv4_configured(&router).await?;

        assert_eq!(kept.len(), 2);
        let network = kept.first().ok_or("the network route")?;
        assert_eq!(network.destination, "203.0.113.0");
        assert_eq!(network.mask.as_deref(), Some("255.255.255.0"));
        assert_eq!(network.gateway.as_deref(), Some("192.0.2.254"));
        assert_eq!(network.interface.as_deref(), Some("Bridge0"));
        assert_eq!(network.comment.as_deref(), Some("route-1"));
        let host = kept.get(1).ok_or("the host route")?;
        assert_eq!(host.destination, "198.51.100.7");
        assert_eq!(host.mask, None);
        assert_eq!(host.gateway, None);
        assert!(host.auto && !host.reject);
        assert!(
            read::ipv6_configured(&router).await?.is_empty(),
            "no IPv6 route is configured"
        );
        handle.shutdown().await?;
    }
    Ok(())
}

/// Todo 33: a configured route row that names no destination fails the read with its path
/// and no value of the router.
#[tokio::test]
async fn a_configured_route_of_an_unknown_shape_fails_the_read_without_its_value() -> TestResult {
    let planted = ["planted", "note", "7"].join("-");
    for firmware in PROFILES {
        let rows = json!({"route": [{"comment": planted, "interface": "ISP"}]});
        let (router, handle) = served(
            firmware,
            |builder| builder.rc_fixture("/ip", rows),
            "routing-unknown",
        )
        .await?;

        let refused = read::ipv4_configured(&router).await;

        let Err(DomainError::UnreadableAnswer(detail)) = refused else {
            return Err(format!("{refused:?}").into());
        };
        assert_eq!(detail.path, "$[0]");
        assert!(!format!("{detail}").contains(&planted));
        handle.shutdown().await?;
    }
    Ok(())
}

/// Todo 33: a route the router keeps with options (`auto`, `reject`) is listed and removed
/// by the line of its key; a route it does not keep is refused before anything is sent.
#[tokio::test]
async fn a_route_with_options_is_removed_by_its_key() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn(firmware).await?;
        let mut changes = fixture.changes().await?;
        crate::seed(
            &fixture,
            &mut changes,
            "ip route",
            json!({"network":"198.51.100.0","mask":"255.255.255.0","gateway":"192.0.2.254","interface":"ISP"}),
            "ip route 198.51.100.0 255.255.255.0 192.0.2.254 ISP auto reject",
        )
        .await?;
        let routes = read::ipv4_configured(fixture.context()).await?;
        let kept = routes.first().ok_or("the seeded route")?;
        assert!(kept.auto && kept.reject);
        assert_eq!(kept.interface.as_deref(), Some("ISP"));
        let absent = Ipv4Route::network("198.51.100.0", "255.255.255.0", "192.0.2.253");

        let refused = change::remove_ipv4(&mut changes, fixture.context(), &absent).await;

        assert!(
            matches!(refused, Err(DomainError::RouteAbsent)),
            "{refused:?}"
        );
        let route =
            Ipv4Route::network("198.51.100.0", "255.255.255.0", "192.0.2.254").on_interface("ISP");
        drop(change::remove_ipv4(&mut changes, fixture.context(), &route).await?);
        assert!(
            read::ipv4_configured(fixture.context()).await?.is_empty(),
            "the route is gone"
        );
        drop(changes);
        fixture.shutdown().await?;
    }
    Ok(())
}
