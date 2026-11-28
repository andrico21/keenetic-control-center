//! The routing tables of a real 5.1.10 answer.

use kcc_domain::routing::{model::RouteTableEntry, read};
use serde_json::Value;

use crate::support::{Fixture, PROFILES, TestResult};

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
