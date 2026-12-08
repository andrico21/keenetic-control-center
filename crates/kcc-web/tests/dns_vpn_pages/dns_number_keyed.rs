//! The DNS page on a router that keys its Ethernet ports by number.
//!
//! A real router lists `GigabitEthernet0/2` under the key `2`, and the page offers the keys. A
//! profile assigned to a port by either spelling is sent under the port's own name, a spelling
//! the router does not list is refused before anything is sent, and a route is removed only by
//! the interface name the router lists it with.

use axum::http::StatusCode;
use kcc_testkit::{FakeRouter, model::Profile, vlan_ports};

use crate::support::{asked::commands_since, outcome::TestResult, page::form, web::Fixture};

/// The page of the router `home`.
const PAGE: &str = "/ui/r/home/dns";

/// A fixture whose router lists its ports keyed by number.
async fn keyed() -> TestResult<Fixture> {
    let fake = FakeRouter::builder(Profile::default())
        .show_fixture("interface", vlan_ports::listing())
        .reached_directly()
        .build()?;
    Fixture::with_router(fake).await
}

/// Assigns `profile-1` to the interface typed as `spelling` on the filtering tab, and returns
/// the status and the commands the router received.
async fn assigned(fixture: &Fixture, spelling: &str) -> TestResult<(StatusCode, Vec<String>)> {
    let admin = fixture.login("admin").await?;
    let before = fixture.handle().request_log().len();
    let response = fixture
        .post(
            &format!("{PAGE}/form/assign"),
            &admin,
            &form(&[
                ("kind", "interface"),
                ("interface", spelling),
                ("profile", "profile-1"),
                ("confirm", "yes"),
            ]),
        )
        .await?;
    Ok((response.status(), commands_since(fixture, before)))
}

/// Lesson 3: a port typed by its row key is sent under the port's own id: the key and the id
/// spelling send the same line, and the key never reaches the router.
#[tokio::test]
async fn a_filter_assigned_to_a_port_by_its_key_is_sent_under_the_ports_own_name() -> TestResult {
    for spelling in ["2", "GigabitEthernet0/2"] {
        let fixture = keyed().await?;

        let (status, sent) = assigned(&fixture, spelling).await?;

        assert_eq!(status, StatusCode::OK, "{spelling}");
        assert_eq!(
            sent,
            ["dns-proxy filter assign interface profile GigabitEthernet0/2 profile-1"],
            "{spelling}"
        );
        let running = fixture.handle().running_config_text();
        assert!(
            !running.contains("interface profile 2 "),
            "{spelling}: {running}"
        );
    }
    Ok(())
}

/// Lesson 3: a spelling the router does not list (a case variant, a key or a port it lacks) is
/// refused and nothing is sent.
#[tokio::test]
async fn a_filter_is_not_assigned_to_a_spelling_the_router_does_not_list() -> TestResult {
    let fixture = keyed().await?;
    for spelling in ["gigabitethernet0/2", "6", "GigabitEthernet0/9"] {
        let (_status, sent) = assigned(&fixture, spelling).await?;

        assert_eq!(sent, Vec::<String>::new(), "{spelling}");
    }
    let running = fixture.handle().running_config_text();
    assert!(!running.contains("filter assign"), "{running}");
    Ok(())
}

/// A route through a port is removed by the interface name the router lists it with: the key
/// spelling is not a listed route, so it is 404 and nothing is sent.
#[tokio::test]
async fn a_route_through_a_port_is_removed_only_by_the_name_the_router_lists() -> TestResult {
    let fixture = keyed().await?;
    for line in [
        "object-group fqdn list-1",
        "dns-proxy route object-group list-1 198.51.100.1 GigabitEthernet0/2 auto",
    ] {
        assert!(fixture.handle().configure(line), "{line}");
    }
    let operator = fixture.login("operator").await?;
    let typed = form(&[
        ("object", "list-1"),
        ("confirm", "yes"),
        ("confirm_name", "list-1"),
    ]);
    let before = fixture.handle().request_log().len();

    let keyed = fixture
        .post(
            &format!("{PAGE}/remove/route?list=list-1&interface=2"),
            &operator,
            &typed,
        )
        .await?;

    assert_eq!(keyed.status(), StatusCode::NOT_FOUND);
    assert_eq!(commands_since(&fixture, before), Vec::<String>::new());
    let listed = fixture
        .post(
            &format!("{PAGE}/remove/route?list=list-1&interface=GigabitEthernet0%2F2"),
            &operator,
            &typed,
        )
        .await?;
    assert_eq!(listed.status(), StatusCode::OK);
    assert_eq!(
        commands_since(&fixture, before),
        ["no dns-proxy route object-group list-1 GigabitEthernet0/2"]
    );
    Ok(())
}
