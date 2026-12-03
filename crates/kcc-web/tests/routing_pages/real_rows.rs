//! Todo 33: the routes and port forwards a real router keeps are listed and removed by key.
//!
//! The rows have options and notes, a host route, a rule that is switched off and a rule that
//! forwards to an interface. A key the router does not list is a 404 and nothing is sent.

use axum::http::StatusCode;
use kcc_i18n::keys;

use crate::{
    get, post,
    support::{
        outcome::TestResult,
        page::{body_rows, en, html},
        web::Fixture,
    },
};

/// Whether any request of the fake router sent a removal.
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

/// Two routes as a 5.1.10 router keeps them: a network through a gateway with `auto`,
/// `reject` and a note, and a host route through an interface.
const ROUTES: [&str; 2] = [
    "ip route 198.51.100.0 255.255.255.0 192.0.2.254 ISP auto reject text-9",
    "ip route 203.0.113.1 ISP auto reject",
];

/// Todo 33: routes the router keeps, with options and a note, are listed with the note and
/// removed by the line of their key; a key it lacks is a 404 and sends nothing.
#[tokio::test]
async fn real_static_routes_are_listed_and_removed_by_their_key() -> TestResult {
    let fixture = Fixture::new().await?;
    for line in ROUTES {
        assert!(fixture.handle().configure(line), "{line}");
    }
    let admin = fixture.login("admin").await?;

    let page = get(&fixture, &admin, "/ui/r/home/routing", StatusCode::OK).await?;

    let rows = body_rows(&page);
    assert_eq!(rows.len(), 2, "{page}");
    assert!(
        page.contains("198.51.100.0/24") && page.contains("203.0.113.1"),
        "{page}"
    );
    assert!(page.contains("text-9"), "the router's note: {page}");
    assert!(page.contains(&en(keys::WEB_ROUTING_COL_COMMENT)), "{page}");
    let network = "/ui/r/home/routing/route/remove?family=ipv4&destination=198.51.100.0&mask=255.255.255.0&gateway=192.0.2.254&interface=ISP";
    let host = "/ui/r/home/routing/route/remove?family=ipv4&destination=203.0.113.1&interface=ISP";
    for link in [network, host] {
        assert!(page.contains(&html(link)), "{link}: {page}");
    }
    let stale = "/ui/r/home/routing/route/remove?family=ipv4&destination=198.51.100.0&mask=255.255.255.0&gateway=192.0.2.253&interface=ISP";
    drop(post(&fixture, &admin, (stale, &[]), StatusCode::NOT_FOUND).await?);
    assert!(
        removals(&fixture).is_empty(),
        "nothing was sent for a route the router lacks"
    );

    let removed = post(&fixture, &admin, (network, &[]), StatusCode::OK).await?;

    assert!(
        removed.contains(&en(keys::WEB_KIT_DONE_UNSAVED)),
        "{removed}"
    );
    let config = fixture.handle().running_config_text();
    assert!(!config.contains("ip route 198.51.100.0"), "{config}");
    assert!(
        config.contains("ip route 203.0.113.1 ISP"),
        "the host route stays: {config}"
    );
    drop(post(&fixture, &admin, (host, &[]), StatusCode::OK).await?);
    assert!(
        !fixture
            .handle()
            .running_config_text()
            .contains("ip route 203.0.113.1")
    );
    assert_eq!(removals(&fixture).len(), 2);
    Ok(())
}

/// Three rules as a 5.1.10 router keeps them: a TCP rule to a registered host that is
/// switched off and has a note, and a rule that forwards to an interface.
const FORWARDS: [&str; 3] = [
    "ip static tcp ISP 8080 02:00:00:00:31:01 80 text-10",
    "ip static disable",
    "ip static Bridge0 ISP",
];

/// Todo 33, extended by todo 36: rules the router keeps, one switched off and one to an
/// interface, are listed with their note and state and each removed by the line of its key; a
/// key it lacks is a 404.
#[tokio::test]
async fn real_port_forwards_are_listed_and_removed_by_their_key() -> TestResult {
    let fixture = Fixture::new().await?;
    for line in FORWARDS {
        assert!(fixture.handle().configure(line), "{line}");
    }
    let admin = fixture.login("admin").await?;

    let page = get(&fixture, &admin, "/ui/r/home/nat", StatusCode::OK).await?;

    let rows = body_rows(&page);
    assert_eq!(rows.len(), 2, "{page}");
    assert!(
        page.contains("02:00:00:00:31:01") && page.contains("text-10"),
        "{page}"
    );
    assert_eq!(
        rows.iter()
            .filter(|row| row.contains(&en(keys::COMMON_DISABLED)))
            .count(),
        1,
        "the switched-off rule says so: {page}"
    );
    let remove = "/ui/r/home/nat/forward/remove?interface=ISP&target=02%3A00%3A00%3A00%3A31%3A01&protocol=tcp&port=8080&to=80";
    assert!(page.contains(&html(remove)), "{remove}: {page}");
    let to_interface = "/ui/r/home/nat/forward/remove?interface=Bridge0&target=ISP";
    assert!(
        page.contains(&html(to_interface)),
        "a rule to an interface has Remove too: {page}"
    );
    assert!(
        !page.contains(&en(keys::WEB_NAT_EXPLORER_ONLY)),
        "no rule is left to the explorer: {page}"
    );
    let stale = "/ui/r/home/nat/forward/remove?interface=ISP&target=02%3A00%3A00%3A00%3A31%3A02&protocol=tcp&port=8080&to=80";
    drop(post(&fixture, &admin, (stale, &[]), StatusCode::NOT_FOUND).await?);
    assert!(
        removals(&fixture).is_empty(),
        "nothing was sent for a rule the router lacks"
    );

    let removed = post(&fixture, &admin, (remove, &[]), StatusCode::OK).await?;

    assert!(
        removed.contains(&en(keys::WEB_KIT_DONE_UNSAVED)),
        "{removed}"
    );
    let config = fixture.handle().running_config_text();
    assert!(!config.contains("ip static tcp ISP 8080"), "{config}");
    assert!(
        config.contains("ip static Bridge0 ISP"),
        "the other rule stays: {config}"
    );
    let removed_too = post(&fixture, &admin, (to_interface, &[]), StatusCode::OK).await?;
    assert!(
        removed_too.contains(&en(keys::WEB_KIT_DONE_UNSAVED)),
        "{removed_too}"
    );
    assert!(
        !fixture
            .handle()
            .running_config_text()
            .contains("ip static Bridge0 ISP"),
        "the rule to an interface is removed by its line"
    );
    Ok(())
}

/// Todo 33: removing an interface the router does not translate is a 404 and sends nothing.
#[tokio::test]
async fn a_translated_interface_the_router_lacks_is_a_404() -> TestResult {
    let fixture = Fixture::new().await?;
    let admin = fixture.login("admin").await?;

    let stale = "/ui/r/home/nat/interface/remove?name=Bridge0";
    drop(post(&fixture, &admin, (stale, &[]), StatusCode::NOT_FOUND).await?);

    assert!(removals(&fixture).is_empty(), "nothing was sent");
    Ok(())
}
