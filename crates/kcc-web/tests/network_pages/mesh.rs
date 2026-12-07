//! The mesh page.
//!
//! What each role sees, a member restart that needs the router name typed, and member
//! actions the router refuses, shown in its own words. The fake router knows no `mws`
//! command, so a refusal is injected for every action.

use axum::http::StatusCode;
use kcc_i18n::{keys, locale::Locale};
use kcc_testkit::{FakeRouter, FaultInjection, model::Profile};
use serde_json::{Value, json};

use crate::support::{
    outcome::TestResult,
    page::{body_rows, said, text},
    web::Fixture,
};

/// The real-shape `show mws member` answer of a KN-1811 on 5.1.10, synthetic values.
const REAL_MEMBERS: &str =
    include_str!("../../../kcc-testkit/fixtures/KN-1811/real-5.1.10/show-mws-member.json");

/// The page under test.
const PAGE: &str = "/ui/r/home/mesh";

/// Restarting the fixture's member.
pub(crate) const RESTART: &str = "/ui/r/home/mesh/action?name=Extender0&do=restart";

#[tokio::test]
async fn each_role_sees_the_members_and_only_its_actions() -> TestResult {
    let fixture = Fixture::new().await?;
    for (account, updates, restarts) in [
        ("viewer", false, false),
        ("operator", true, false),
        ("admin", true, true),
    ] {
        let browser = fixture.login(account).await?;
        let response = fixture.get(PAGE, &browser).await?;
        assert_eq!(response.status(), StatusCode::OK, "{account}");
        let page = text(response).await?;
        for shown in [
            said(Locale::En, keys::WEB_MESH_TITLE),
            "fixture-extender".to_owned(),
            "model-1".to_owned(),
            "02:00:00:00:20:01".to_owned(),
        ] {
            assert!(page.contains(&shown), "{account} misses {shown}");
        }
        assert_eq!(
            page.contains("mesh/action?name=Extender0&#38;do=check"),
            updates,
            "{account} check"
        );
        assert_eq!(
            page.contains("mesh/action?name=Extender0&#38;do=restart"),
            restarts,
            "{account} restart"
        );
    }
    Ok(())
}

#[tokio::test]
async fn an_update_check_refused_by_the_router_shows_its_words() -> TestResult {
    let fixture =
        Fixture::with_faults(FaultInjection::default().fail_parse_matching("update check", 1))
            .await?;
    let operator = fixture.login("operator").await?;
    let response = fixture
        .post(
            "/ui/r/home/mesh/action?name=Extender0&do=check",
            &operator,
            "",
        )
        .await?;
    assert_eq!(response.status(), StatusCode::OK, "answered");
    let body = text(response).await?;
    assert!(
        body.contains(&said(Locale::En, keys::WEB_KIT_REJECTED)),
        "localized: {body}"
    );
    let said_block = body
        .split_once("<ul class=\"router-said__list\">")
        .and_then(|(_, tail)| tail.split_once("</ul>"))
        .map(|(list, _)| list.to_owned())
        .ok_or("no router-said list")?;
    assert!(said_block.contains("<li>"), "the router's message");
    assert!(
        !said_block.contains("Extender0"),
        "no request body: {said_block}"
    );
    assert!(
        fixture
            .audit()?
            .iter()
            .any(|entry| entry.action == "web.mesh_update_check" && entry.outcome == "rci_error"),
        "audited"
    );
    let unknown = fixture
        .post(
            "/ui/r/home/mesh/action?name=Extender0&do=explode",
            &operator,
            "",
        )
        .await?;
    assert_eq!(unknown.status(), StatusCode::NOT_FOUND, "unknown action");
    Ok(())
}

/// The mesh page over a fake router answering `show mws member` with `members`.
async fn mesh_page(members: Value) -> TestResult<String> {
    let fixture = Fixture::with_router(
        FakeRouter::builder(Profile::default())
            .show_fixture("mws/member", members)
            .reached_directly()
            .build()?,
    )
    .await?;
    let viewer = fixture.login("viewer").await?;
    let response = fixture.get(PAGE, &viewer).await?;
    assert_eq!(response.status(), StatusCode::OK);
    text(response).await
}

/// Todo 15: the captured member rows show every reported detail.
///
/// Name, model, mode, IP address, MAC address, firmware, clients and internet show,
/// nothing reads not reported, and there is no status column, as 5.1.10 does not say
/// whether a member is online.
#[tokio::test]
async fn real_members_show_what_the_router_reports() -> TestResult {
    let page = mesh_page(serde_json::from_str(REAL_MEMBERS)?).await?;

    let rows = body_rows(&page);
    let shown: Vec<&[String]> = rows
        .iter()
        .take(2)
        .map(|row| row.get(..8).unwrap_or(row))
        .collect();
    let yes = said(Locale::En, keys::COMMON_YES);
    let no = said(Locale::En, keys::COMMON_NO);
    assert_eq!(
        shown,
        [
            [
                "host-1",
                "model-1",
                "extender",
                "192.0.2.21",
                "02:00:00:00:15:01",
                "5.1.10",
                "3",
                yes.as_str()
            ],
            [
                "host-2",
                "model-2",
                "extender",
                "192.0.2.22",
                "02:00:00:00:15:02",
                "5.1.10",
                "1",
                no.as_str()
            ],
        ]
    );
    for key in [
        keys::WEB_MESH_MODEL,
        keys::WEB_MESH_MODE,
        keys::WEB_MESH_IP,
        keys::WEB_MESH_FIRMWARE,
        keys::WEB_MESH_CLIENTS,
        keys::WEB_MESH_INTERNET,
    ] {
        assert!(
            page.contains(&format!(">{}<", said(Locale::En, key))),
            "{key:?}"
        );
    }
    assert!(!page.contains(&said(Locale::En, keys::WEB_KIT_NOT_REPORTED)));
    assert!(!page.contains(&format!(">{}<", said(Locale::En, keys::WEB_MESH_STATUS))));
    assert!(!page.contains("data-status="), "no status column");
    Ok(())
}

/// Todo 15: the status column shows once one member reports whether it is online.
///
/// A member that does not say reads unknown.
#[tokio::test]
async fn the_status_column_shows_when_a_member_reports_online() -> TestResult {
    let mut members: Value = serde_json::from_str(REAL_MEMBERS)?;
    let first = members
        .pointer_mut("/0")
        .and_then(Value::as_object_mut)
        .ok_or("a first member")?;
    drop(first.insert("online".to_owned(), json!(true)));

    let page = mesh_page(members).await?;

    assert!(page.contains(&format!(">{}<", said(Locale::En, keys::WEB_MESH_STATUS))));
    let statuses: Vec<&str> = page
        .split("data-status=\"")
        .skip(1)
        .filter_map(|tail| tail.split_once('"').map(|(status, _)| status))
        .collect();
    assert_eq!(statuses, ["online", "unknown"]);
    Ok(())
}
