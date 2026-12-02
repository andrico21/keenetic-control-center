//! Removing a static record, a domain list, one list entry and a route by domain list on
//! the Web, and adding a route.
//!
//! Each removal needs the typed confirmation, the role's permission and the CSRF token; a
//! key the router does not list is refused before anything is sent, and a router that
//! ignores the removal is reported as not applied.

use axum::http::StatusCode;
use kcc_i18n::{keys, locale::Locale};
use kcc_testkit::FaultInjection;

use super::dns_entries::sent;
use crate::support::{
    outcome::TestResult,
    page::{en_with, form, html, said, text},
    web::Fixture,
};

/// The DNS page under test.
const PAGE: &str = "/ui/r/home/dns";

/// The record removal the records tab offers for the first record.
const RECORD: &str = "/ui/r/home/dns/remove/record?domain=nas.example.invalid&address=192.0.2.10";

/// The confirmation answer typing `name` for the object `object`.
fn typed(object: &str, name: &str) -> String {
    form(&[
        ("object", object),
        ("confirm", "yes"),
        ("confirm_name", name),
    ])
}

/// A fixture holding two records of one domain, a list with two included and one
/// excluded domain, and a route of that list.
async fn holding(faults: FaultInjection) -> TestResult<Fixture> {
    let fixture = Fixture::with_faults(faults).await?;
    for line in [
        "ip host nas.example.invalid 192.0.2.10",
        "ip host nas.example.invalid 192.0.2.11",
        "object-group fqdn list-1",
        "object-group fqdn list-1 include a.example.invalid",
        "object-group fqdn list-1 include b.example.invalid",
        "object-group fqdn list-1 exclude c.example.invalid",
        "dns-proxy route object-group list-1 198.51.100.1 Wireguard0 auto reject",
    ] {
        assert!(fixture.handle().configure(line), "{line}");
    }
    Ok(fixture)
}

/// Todo 32: each record, list, entry and route has Remove for a role that may change it
/// and none for a viewer.
#[tokio::test]
async fn each_entry_offers_remove_to_a_role_that_may_change_it() -> TestResult {
    let fixture = holding(FaultInjection::default()).await?;
    let offered = [
        ("records", html(RECORD)),
        ("lists", html("/ui/r/home/dns/remove/list?list=list-1")),
        (
            "lists",
            html("/ui/r/home/dns/remove/entry?list=list-1&kind=exclude&domain=c.example.invalid"),
        ),
        (
            "routes",
            html("/ui/r/home/dns/remove/route?list=list-1&interface=Wireguard0"),
        ),
    ];
    for (account, shown) in [("viewer", false), ("operator", true)] {
        let browser = fixture.login(account).await?;
        for (tab, link) in &offered {
            let page = text(fixture.get(&format!("{PAGE}/{tab}"), &browser).await?).await?;
            assert_eq!(
                page.contains(link.as_str()),
                shown,
                "{account} {link}: {page}"
            );
        }
    }
    Ok(())
}

/// Todo 32: a removal runs only with the record typed back, a role that may change it and
/// the CSRF token, removes that record alone and reads it back by domain and address.
#[tokio::test]
async fn a_record_is_removed_once_typed_back() -> TestResult {
    let fixture = holding(FaultInjection::default()).await?;
    let operator = fixture.login("operator").await?;
    let viewer = fixture.login("viewer").await?;
    let answer = typed("nas.example.invalid", "nas.example.invalid");

    let unsent = sent(fixture.handle());

    let forbidden = fixture.post(RECORD, &viewer, &answer).await?;
    let mistyped = fixture
        .post(RECORD, &operator, &typed("nas.example.invalid", "nas"))
        .await?;
    let forged = fixture
        .post_without_token(RECORD, &operator, &answer)
        .await?;
    let removed = text(fixture.post(RECORD, &operator, &answer).await?).await?;

    assert_eq!(forbidden.status(), StatusCode::FORBIDDEN);
    assert_eq!(mistyped.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(forged.status(), StatusCode::FORBIDDEN);
    assert!(
        removed.contains(&said(Locale::En, keys::WEB_KIT_DONE_UNSAVED)),
        "{removed}"
    );
    let config = fixture.handle().running_config_text();
    assert!(!config.contains("ip host nas.example.invalid 192.0.2.10"));
    assert!(config.contains("ip host nas.example.invalid 192.0.2.11"));
    let new: Vec<String> = sent(fixture.handle()).split_off(unsent.len());
    assert_eq!(new, ["no ip host nas.example.invalid 192.0.2.10"]);
    Ok(())
}

/// Todo 32: a record, list, entry or route the router does not list is 404 and nothing is
/// sent.
#[tokio::test]
async fn an_entry_the_router_does_not_list_is_not_found() -> TestResult {
    let fixture = holding(FaultInjection::default()).await?;
    let operator = fixture.login("operator").await?;
    let before = sent(fixture.handle());
    for (address, name) in [
        (
            "/ui/r/home/dns/remove/record?domain=nas.example.invalid&address=192.0.2.12",
            "nas.example.invalid",
        ),
        ("/ui/r/home/dns/remove/list?list=list-9", "list-9"),
        (
            "/ui/r/home/dns/remove/entry?list=list-1&kind=include&domain=c.example.invalid",
            "c.example.invalid",
        ),
        (
            "/ui/r/home/dns/remove/route?list=list-1&interface=Wireguard1",
            "list-1",
        ),
    ] {
        let response = fixture.post(address, &operator, &typed(name, name)).await?;

        assert_eq!(response.status(), StatusCode::NOT_FOUND, "{address}");
    }
    assert_eq!(sent(fixture.handle()), before, "nothing sent");
    Ok(())
}

/// Todo 32: a confirmation typed for another object than the removal's key is refused as
/// an unknown entry and sends nothing.
#[tokio::test]
async fn a_confirmation_for_another_object_removes_nothing() -> TestResult {
    let fixture = holding(FaultInjection::default()).await?;
    let operator = fixture.login("operator").await?;
    let before = sent(fixture.handle());

    let response = fixture
        .post(RECORD, &operator, &typed("list-1", "list-1"))
        .await?;

    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    assert_eq!(sent(fixture.handle()), before, "nothing sent");
    Ok(())
}

/// Todo 32: one entry, then the route, then the whole list are removed with the typed
/// confirmation, each read back by its key; a viewer's typed confirmation of each is a 403
/// and sends nothing.
#[tokio::test]
async fn an_entry_a_route_and_a_list_are_removed() -> TestResult {
    let fixture = holding(FaultInjection::default()).await?;
    let operator = fixture.login("operator").await?;
    let viewer = fixture.login("viewer").await?;
    let entry = "/ui/r/home/dns/remove/entry?list=list-1&kind=include&domain=a.example.invalid";
    let route = "/ui/r/home/dns/remove/route?list=list-1&interface=Wireguard0";
    let list = "/ui/r/home/dns/remove/list?list=list-1";
    let removals = [
        (entry, "a.example.invalid"),
        (route, "list-1"),
        (list, "list-1"),
    ];
    let unsent = sent(fixture.handle()).len();

    for (address, name) in removals {
        let refused = fixture.post(address, &viewer, &typed(name, name)).await?;
        assert_eq!(refused.status(), StatusCode::FORBIDDEN, "{address}");
    }
    assert_eq!(sent(fixture.handle()).len(), unsent, "nothing sent");

    for (address, name) in removals {
        let body = text(fixture.post(address, &operator, &typed(name, name)).await?).await?;
        assert!(
            body.contains(&said(Locale::En, keys::WEB_KIT_DONE_UNSAVED)),
            "{address}: {body}"
        );
    }

    let new: Vec<String> = sent(fixture.handle()).split_off(unsent);
    assert_eq!(
        new,
        [
            "no object-group fqdn list-1 include a.example.invalid",
            "no dns-proxy route object-group list-1 Wireguard0",
            "no object-group fqdn list-1",
        ]
    );
    assert!(!fixture.handle().running_config_text().contains("list-1"));
    assert_eq!(
        fixture.outcomes("web.dns_list_remove")?,
        ["forbidden", "success"]
    );
    Ok(())
}

/// Todo 32: a router that ignores the removal of a record, route, list entry or whole list
/// is reported not applied, never done.
#[tokio::test]
async fn an_ignored_removal_is_not_reported_done() -> TestResult {
    let fixture = holding(FaultInjection::default().silent_noop_path("parse")).await?;
    let operator = fixture.login("operator").await?;
    let route = "/ui/r/home/dns/remove/route?list=list-1&interface=Wireguard0";

    let entry = "/ui/r/home/dns/remove/entry?list=list-1&kind=include&domain=a.example.invalid";
    let list = "/ui/r/home/dns/remove/list?list=list-1";

    for (address, name, field) in [
        (RECORD, "nas.example.invalid", "show/rc/ip/host"),
        (route, "list-1", "/route"),
        (entry, "a.example.invalid", "/list-1/include"),
        (list, "list-1", "object-group fqdn"),
    ] {
        let body = text(fixture.post(address, &operator, &typed(name, name)).await?).await?;

        let failed = en_with(keys::WEB_KIT_VERIFICATION_FAILED, &[("field", field)]);
        assert!(body.contains(&failed), "{address}: {body}");
        assert!(!body.contains(&said(Locale::En, keys::WEB_KIT_DONE_UNSAVED)));
    }
    Ok(())
}

/// Todo 32: a route is added with its gateway, interface and flags and read back; the same
/// list and interface again is refused in the dialog before anything is sent.
#[tokio::test]
async fn a_route_is_added_and_a_second_one_through_the_interface_is_refused() -> TestResult {
    let fixture = Fixture::new().await?;
    assert!(fixture.handle().configure("object-group fqdn list-1"));
    let operator = fixture.login("operator").await?;
    let route = form(&[
        ("list", "list-1"),
        ("interface", "Wireguard0"),
        ("gateway", "198.51.100.1"),
        ("auto", "on"),
        ("reject", "on"),
    ]);

    let added = text(
        fixture
            .post(&format!("{PAGE}/form/route"), &operator, &route)
            .await?,
    )
    .await?;
    let before = sent(fixture.handle());
    let again = fixture
        .post(&format!("{PAGE}/form/route"), &operator, &route)
        .await?;

    assert!(
        added.contains(&said(Locale::En, keys::WEB_KIT_DONE_UNSAVED)),
        "{added}"
    );
    assert!(before.contains(
        &"dns-proxy route object-group list-1 198.51.100.1 Wireguard0 auto reject".to_owned()
    ));
    assert_eq!(again.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let refused = text(again).await?;
    assert!(
        refused.contains(&said(Locale::En, keys::WEB_DNS_ERROR_EXISTS)),
        "{refused}"
    );
    assert_eq!(
        sent(fixture.handle()),
        before,
        "nothing sent the second time"
    );
    Ok(())
}
