//! The connection tracking tables on the port forwarding page.
//!
//! The captured IPv6 text table shows row by row in the connections view, a line that does not
//! read is counted, a router without the table gets the page's problem text, and an unknown
//! table is not found.

use axum::http::StatusCode;
use kcc_testkit::{FakeRouter, model::Profile};
use serde_json::json;

use crate::{
    get,
    support::{outcome::TestResult, web::Fixture},
};

/// The real-shape IPv6 answer of a KN-1811 on 5.1.10, on documentation addresses.
const CAPTURED: &str =
    include_str!("../../../kcc-testkit/fixtures/KN-1811/real-5.1.10/show-ipv6-conntrack.json");

/// The data rows of the first table body in `page`.
fn body_rows(page: &str) -> Vec<&str> {
    page.split_once("<tbody>")
        .and_then(|(_, body)| body.split_once("</tbody>"))
        .map_or_else(Vec::new, |(body, _)| body.split("<tr>").skip(1).collect())
}

/// A fixture whose router answers `ipv6` for `show ipv6 conntrack` and `ip` for the IPv4 table.
async fn serving(ipv6: serde_json::Value, ip: serde_json::Value) -> TestResult<Fixture> {
    let fake = FakeRouter::builder(Profile::default())
        .show_fixture("ipv6/conntrack", ipv6)
        .show_fixture("ip/conntrack", ip)
        .reached_directly()
        .build()?;
    Fixture::with_router(fake).await
}

#[tokio::test]
async fn the_captured_ipv6_table_is_shown_row_by_row() -> TestResult {
    let fixture = serving(serde_json::from_str(CAPTURED)?, json!({"ip": ""})).await?;
    let viewer = fixture.login("viewer").await?;

    let page = get(
        &fixture,
        &viewer,
        "/ui/r/home/nat/conntrack/ipv6",
        StatusCode::OK,
    )
    .await?;

    let shown = body_rows(&page);
    assert_eq!(shown.len(), 5, "{page}");
    let first = shown
        .iter()
        .find(|row| row.contains("[2001:db8:0:1::10]:51000"))
        .ok_or("the first connection is not shown")?;
    assert!(first.contains("[2001:db8:ffff::53]:443"), "{first}");
    assert!(first.contains("ASSURED"), "{first}");
    assert!(
        page.contains("/ui/r/home/nat/conntrack/ipv4"),
        "the view switch: {page}"
    );
    assert!(!page.contains("could not be read"), "{page}");
    Ok(())
}

#[tokio::test]
async fn a_line_that_does_not_read_is_counted_and_the_assumed_ipv4_table_shows() -> TestResult {
    let text = "garbage line\nTCP 6 src=192.0.2.10 dst=198.51.100.7 sport=5000 dport=80 packets=3 bytes=300 src=198.51.100.7 dst=192.0.2.10 sport=80 dport=5000 packets=2 bytes=900 [ASSURED]\n";
    let fixture = serving(json!({"ipv6": ""}), json!({"ip": text})).await?;
    let viewer = fixture.login("viewer").await?;

    let page = get(
        &fixture,
        &viewer,
        "/ui/r/home/nat/conntrack/ipv4",
        StatusCode::OK,
    )
    .await?;

    let shown = body_rows(&page);
    assert_eq!(shown.len(), 1, "{page}");
    assert!(
        shown.iter().any(|row| row.contains(">192.0.2.10:5000<")),
        "{page}"
    );
    assert!(page.contains("1 lines of the router"), "{page}");
    assert!(
        !page.contains("garbage"),
        "an unread line is never shown: {page}"
    );
    Ok(())
}

#[tokio::test]
async fn a_table_the_router_lacks_is_a_problem_and_an_unknown_table_is_not_found() -> TestResult {
    let fixture = Fixture::new().await?;
    let viewer = fixture.login("viewer").await?;

    let absent = get(
        &fixture,
        &viewer,
        "/ui/r/home/nat/conntrack/ipv6",
        StatusCode::OK,
    )
    .await?;
    assert!(body_rows(&absent).is_empty(), "{absent}");

    for table in ["ipv5", "nat", ""] {
        let path = format!("/ui/r/home/nat/conntrack/{table}");
        let response = fixture.get(&path, &viewer).await?;
        assert_eq!(response.status(), StatusCode::NOT_FOUND, "{path}");
    }
    Ok(())
}
