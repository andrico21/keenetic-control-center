//! The domain lists tab on the shapes a real KN-1811 on 5.1.10 keeps.
//!
//! Every list shows with its description and entries, a list added twice is refused before
//! the second write, and the routes tab offers Add route once a list exists.

use axum::http::StatusCode;
use kcc_i18n::{keys, locale::Locale};
use kcc_testkit::{FaultInjection, Handle};
use serde_json::json;

use crate::support::{
    outcome::TestResult,
    page::{form, said, text},
    web::Fixture,
};

/// The DNS page under test.
const PAGE: &str = "/ui/r/home/dns";

/// The configuration lines the router was sent: every parser line but the reads.
pub(crate) fn sent(router: &Handle) -> Vec<String> {
    router
        .request_log()
        .iter()
        .flat_map(|record| {
            record
                .commands()
                .filter_map(|line| line.map(str::to_owned))
                .collect::<Vec<_>>()
        })
        .filter(|line| !line.starts_with("show "))
        .collect()
}

/// Todo 32: a router keeping its domain lists as a map keyed by list name shows every
/// list with its description, included and excluded domains.
///
/// The tab read rows with a `name` member, so the name-keyed map of a real router showed
/// nothing, and Add route stayed hidden for want of a list.
#[tokio::test]
async fn real_shape_domain_lists_are_shown_with_their_entries() -> TestResult {
    let lists = json!({"fqdn": {
        "list-1": {"description": "list one", "include": [
            {"address": "a.example.invalid"}, {"address": "b.example.invalid"}]},
        "list-2": {"exclude": [{"address": "c.example.invalid"}]}
    }});
    let faults = FaultInjection::default().rc_override("/object-group", lists);
    let fixture = Fixture::with_faults(faults).await?;
    let operator = fixture.login("operator").await?;

    let page = text(fixture.get(&format!("{PAGE}/lists"), &operator).await?).await?;
    let routes = text(fixture.get(&format!("{PAGE}/routes"), &operator).await?).await?;

    for shown in [
        "list-1",
        "list one",
        "a.example.invalid",
        "b.example.invalid",
        "list-2",
        "c.example.invalid",
    ] {
        assert!(page.contains(shown), "{shown} missing: {page}");
    }
    assert!(!page.contains(&said(Locale::En, keys::WEB_DNS_LISTS_EMPTY)));
    // The counts of the configuration: two lists, three entries, each with its Remove.
    assert_eq!(page.matches("id=\"dns-list-").count(), 2 + 3, "{page}");
    assert_eq!(page.matches("/dns/remove/list?").count(), 2, "{page}");
    assert_eq!(page.matches("/dns/remove/entry?").count(), 3, "{page}");
    assert!(
        routes.contains("hx-get=\"/ui/r/home/dns/form/route\""),
        "Add route: {routes}"
    );
    Ok(())
}

/// Todo 32: a domain list added twice is created once; the second add is refused in the
/// dialog with a typed message and nothing is sent.
#[tokio::test]
async fn a_list_added_twice_is_refused_before_the_second_write() -> TestResult {
    let fixture = Fixture::new().await?;
    assert!(fixture.handle().configure("object-group fqdn list-1"));
    assert!(
        fixture
            .handle()
            .configure("object-group fqdn list-1 include a.example.invalid")
    );
    let operator = fixture.login("operator").await?;
    let list = form(&[("name", "list-2")]);

    let first = fixture
        .post(&format!("{PAGE}/form/list"), &operator, &list)
        .await?;
    let created = text(first).await?;
    let before = sent(fixture.handle());
    let second = fixture
        .post(&format!("{PAGE}/form/list"), &operator, &list)
        .await?;

    assert!(
        created.contains(&said(Locale::En, keys::WEB_KIT_DONE_UNSAVED)),
        "{created}"
    );
    assert!(created.contains("list-1") && created.contains("list-2"));
    assert_eq!(second.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let refused = text(second).await?;
    assert!(
        refused.contains(&said(Locale::En, keys::WEB_DNS_ERROR_EXISTS)),
        "{refused}"
    );
    assert_eq!(
        sent(fixture.handle()),
        before,
        "nothing sent the second time"
    );
    let created_lines = before
        .iter()
        .filter(|line| line.as_str() == "object-group fqdn list-2")
        .count();
    assert_eq!(created_lines, 1);
    assert_eq!(
        fixture.outcomes("web.dns_list")?,
        ["success", "validation_failed"]
    );
    Ok(())
}

/// Todo 32: static records the router keeps in a shape kcc cannot read leave their own tab
/// unread, with a value-free detail, and every other DNS tab readable.
#[tokio::test]
async fn records_in_another_shape_leave_only_their_tab_unread() -> TestResult {
    let faults = FaultInjection::default().rc_override("/ip/host", json!(["planted-row"]));
    let fixture = Fixture::with_faults(faults).await?;
    assert!(fixture.handle().configure("object-group fqdn list-1"));
    let operator = fixture.login("operator").await?;

    let records = text(fixture.get(&format!("{PAGE}/records"), &operator).await?).await?;
    let others = [
        text(fixture.get(PAGE, &operator).await?).await?,
        text(fixture.get(&format!("{PAGE}/filtering"), &operator).await?).await?,
        text(fixture.get(&format!("{PAGE}/lists"), &operator).await?).await?,
        text(fixture.get(&format!("{PAGE}/routes"), &operator).await?).await?,
    ];

    let unread = said(Locale::En, keys::WEB_KIT_UNREADABLE);
    assert!(records.contains(&unread), "{records}");
    assert!(!records.contains("planted-row"), "{records}");
    for page in &others {
        assert!(!page.contains(&unread), "{page}");
    }
    assert!(others[2].contains("list-1"), "{}", others[2]);
    Ok(())
}
