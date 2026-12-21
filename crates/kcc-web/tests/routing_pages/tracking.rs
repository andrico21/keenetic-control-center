//! Routes by domain list and VRRP tracking on the policies page of a KeeneticOS 5.2 router.
//!
//! Each change is read back, the management ones ask first, and none of it is offered on a
//! router whose firmware lacks the commands.

use axum::http::StatusCode;
use kcc_i18n::keys;
use kcc_testkit::{FakeRouter, model::Profile};
use serde_json::json;

use crate::{
    get, post,
    support::{
        asked::{asks_first, commands_since, runs_in_timer},
        outcome::TestResult,
        page::en,
        web::Fixture,
    },
};

/// The policies page of a router reporting KeeneticOS 5.2.
const PAGE: &str = "/ui/r/home/routing/policies";

/// A fixture whose router reports KeeneticOS 5.2, with the domain list `list-1` and the VRRP
/// group 1 of `Bridge0`.
async fn router_5_2() -> TestResult<Fixture> {
    let version = json!({
        "title": "5.2.2", "release": "5.02.C.2.0-1", "model": "Keenetic Ultra", "device": "Ultra",
        "hw_id": "KN-1811", "hw_version": "10000000", "hw_type": "router",
        "sandbox": "stable", "vendor": "Keenetic", "manufacturer": "Keenetic Ltd.",
        "series": "KN", "region": "EA",
        "ndm": {"exact": "0-00000000", "cdate": "1 Jan 2026"},
        "ndw": {"components": "base", "features": "wifi2ghz"}
    });
    let fake = FakeRouter::builder(Profile::default())
        .show_fixture("version", version)
        .reached_directly()
        .build()?;
    let fixture = Fixture::with_router(fake).await?;
    for line in [
        "object-group fqdn list-1",
        "ip policy Policy0",
        "interface Bridge0 vrrp group 1",
    ] {
        assert!(fixture.handle().configure(line), "{line}");
    }
    Ok(fixture)
}

#[tokio::test]
async fn tracking_and_domain_list_routes_are_offered_only_where_the_firmware_has_them() -> TestResult
{
    let older = Fixture::new().await?;
    let admin = older.login("admin").await?;
    let page = get(&older, &admin, PAGE, StatusCode::OK).await?;
    assert!(!page.contains(&en(keys::WEB_TRACKING_TITLE)), "{page}");
    assert!(
        !page.contains(&en(keys::WEB_ROUTING_COL_DNS_ROUTES)),
        "{page}"
    );

    let newer = router_5_2().await?;
    let writer = newer.login("admin").await?;
    let shown = get(&newer, &writer, PAGE, StatusCode::OK).await?;

    assert!(shown.contains(&en(keys::WEB_TRACKING_TITLE)), "{shown}");
    assert!(
        shown.contains(&en(keys::WEB_ROUTING_COL_DNS_ROUTES)),
        "{shown}"
    );
    Ok(())
}

#[tokio::test]
async fn a_route_by_domain_list_is_added_and_removed_through_the_page() -> TestResult {
    let fixture = router_5_2().await?;
    let admin = fixture.login("admin").await?;
    let add = "/ui/r/home/routing/policy/dns-route?name=Policy0";
    let before = fixture.handle().request_log().len();
    let unlisted = [("group", "list-2"), ("interface", "ISP")];

    let refused = post(
        &fixture,
        &admin,
        (add, &unlisted),
        StatusCode::UNPROCESSABLE_ENTITY,
    )
    .await?;
    assert!(
        refused.contains(&en(keys::WEB_ROUTING_ERROR_CHOICE)),
        "{refused}"
    );
    assert_eq!(commands_since(&fixture, before), Vec::<String>::new());
    let fields = [("group", "list-1"), ("interface", "ISP"), ("auto", "on")];
    let added = post(&fixture, &admin, (add, &fields), StatusCode::OK).await?;

    assert!(added.contains("list-1 via ISP auto"), "read back: {added}");
    let running = fixture.handle().running_config_text();
    assert!(
        running.contains("dns-proxy route object-group list-1 ISP auto"),
        "{running}"
    );
    let remove =
        "/ui/r/home/routing/policy/dns-route-remove?name=Policy0&group=list-1&interface=ISP";
    drop(post(&fixture, &admin, (remove, &[]), StatusCode::OK).await?);
    let left = fixture.handle().running_config_text();
    assert!(!left.contains("dns-proxy route object-group"), "{left}");
    Ok(())
}

#[tokio::test]
async fn an_object_is_added_and_an_attachment_asks_first_and_runs_in_the_timer() -> TestResult {
    let fixture = router_5_2().await?;
    let admin = fixture.login("admin").await?;
    let object = [("kind", "ip-routing"), ("id", "1"), ("interface", "ISP")];
    let added = post(
        &fixture,
        &admin,
        ("/ui/r/home/routing/tracking/new", &object),
        StatusCode::OK,
    )
    .await?;
    assert!(added.contains("Routing of ISP"), "read back: {added}");

    let attach = "/ui/r/home/routing/tracking/attach?id=1";
    let fields = [
        ("interface", "Bridge0"),
        ("group", "1"),
        ("decrement", "10"),
    ];
    let confirm = asks_first(&fixture, &admin, (attach, &fields)).await?;
    runs_in_timer(&fixture, &admin, (&confirm, &fields), "router").await?;
    let running = fixture.handle().running_config_text();
    assert!(
        running.contains("vrrp group 1 track 1 decrement 10"),
        "{running}"
    );
    let page = get(&fixture, &admin, PAGE, StatusCode::OK).await?;
    assert!(page.contains("Bridge0, group 1, minus 10"), "{page}");

    let detach = "/ui/r/home/routing/tracking/detach?interface=Bridge0&group=1&id=1";
    let detaching = asks_first(&fixture, &admin, (detach, &[])).await?;
    runs_in_timer(&fixture, &admin, (&detaching, &[]), "router").await?;
    let remove = "/ui/r/home/routing/tracking/remove?id=1";
    drop(post(&fixture, &admin, (remove, &[]), StatusCode::OK).await?);
    let left = fixture.handle().running_config_text();
    assert!(!left.contains("track ip-routing"), "{left}");
    Ok(())
}

#[tokio::test]
async fn a_viewer_changes_neither_routes_by_domain_list_nor_tracking() -> TestResult {
    let fixture = router_5_2().await?;
    let viewer = fixture.login("viewer").await?;
    let before = fixture.handle().request_log().len();
    let object = [("kind", "ip-routing"), ("id", "1"), ("interface", "ISP")];
    let route = [("group", "list-1"), ("interface", "ISP")];
    let attach = [
        ("interface", "Bridge0"),
        ("group", "1"),
        ("decrement", "10"),
        ("confirm", "yes"),
    ];

    for (path, fields) in [
        ("/ui/r/home/routing/tracking/new", &object[..]),
        ("/ui/r/home/routing/tracking/attach?id=1", &attach[..]),
        ("/ui/r/home/routing/tracking/remove?id=1", &[][..]),
        (
            "/ui/r/home/routing/policy/dns-route?name=Policy0",
            &route[..],
        ),
        (
            "/ui/r/home/routing/policy/dns-route-remove?name=Policy0&group=list-1&interface=ISP",
            &[][..],
        ),
    ] {
        drop(post(&fixture, &viewer, (path, fields), StatusCode::FORBIDDEN).await?);
    }

    assert_eq!(commands_since(&fixture, before), Vec::<String>::new());
    Ok(())
}

#[tokio::test]
async fn removing_an_object_a_group_has_attached_asks_first() -> TestResult {
    let fixture = router_5_2().await?;
    for line in [
        "track ip-routing 1 interface ISP",
        "interface Bridge0 vrrp group 1 track 1 decrement 10",
    ] {
        assert!(fixture.handle().configure(line), "{line}");
    }
    let admin = fixture.login("admin").await?;
    let remove = "/ui/r/home/routing/tracking/remove?id=1";

    let confirm = asks_first(&fixture, &admin, (remove, &[])).await?;

    let kept = fixture.handle().running_config_text();
    assert!(kept.contains("track ip-routing 1"), "{kept}");
    runs_in_timer(&fixture, &admin, (&confirm, &[]), "router").await?;
    let left = fixture.handle().running_config_text();
    assert!(!left.contains("track ip-routing 1"), "{left}");
    Ok(())
}
