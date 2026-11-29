//! The components and Entware pages over the answers a real router gives.
//!
//! `components list` continues in the session and keys its components by name; `show
//! version` is the real one; `show rc opkg` is refused "not found" when no `opkg` setting
//! exists.

use axum::http::StatusCode;
use kcc_i18n::keys;
use kcc_testkit::{FakeRouter, FakeRouterBuilder, model::Profile};
use serde_json::{Value, json};

use crate::support::{
    outcome::TestResult,
    page::{body_rows, en, facts, text},
    web::Fixture,
};

/// The real-shape `components list` fixture: the continued answers in order.
const LIST: &str =
    include_str!("../../../kcc-testkit/fixtures/KN-1811/real-5.1.10/components-list.json");

/// The real-shape `show version` fixture.
const VERSION: &str =
    include_str!("../../../kcc-testkit/fixtures/KN-1811/real-5.1.10/show-version.json");

/// A fake router answering the real-shape fixtures: the list as continued answers, the
/// version, and no `opkg` settings.
fn real(builder: FakeRouterBuilder) -> TestResult<FakeRouterBuilder> {
    let answers: Value = serde_json::from_str(LIST)?;
    let chunks = answers
        .as_array()
        .cloned()
        .ok_or("the list fixture is not a list")?;
    let version: Value = serde_json::from_str(VERSION)?;
    let refused = json!({"status": [{"status": "error", "code": "1179781",
        "ident": "Core::Configurator", "message": "not found: opkg"}]});
    Ok(builder
        .continued_fixture("components/list", chunks)
        .show_fixture("version", version)
        .rc_fixture("/opkg", refused))
}

/// The page at `path` as `account` sees it over the real-shape fake, and how many times
/// the fake was asked for its components.
async fn viewed(path: &str, account: &str) -> TestResult<(String, usize)> {
    let fake = real(FakeRouter::builder(Profile::default()))?
        .reached_directly()
        .build()?;
    let fixture = Fixture::with_router(fake).await?;
    let browser = fixture.login(account).await?;
    let before = lists(&fixture);
    let response = fixture.get(path, &browser).await?;
    assert_eq!(response.status(), StatusCode::OK, "{path}");
    let html = text(response).await?;
    Ok((html, lists(&fixture).saturating_sub(before)))
}

/// The `components list` commands the fake received so far.
fn lists(fixture: &Fixture) -> usize {
    fixture
        .handle()
        .request_log()
        .iter()
        .filter(|record| {
            record.method().as_str() == "POST" && record.path() == "/rci/components/list"
        })
        .count()
}

/// Todo 19: the components page lists the captured components by name.
///
/// A component is installed with an `installed` member and available without one (also
/// when the router reports it queued); one page view asks for the list once.
#[tokio::test]
async fn the_components_page_lists_the_captured_components() -> TestResult {
    let (html, asked) = viewed("/ui/r/home/system/components", "viewer").await?;

    let installed = en(keys::WEB_SYSTEM_COMPONENTS_INSTALLED);
    assert_eq!(
        body_rows(&html),
        [
            vec!["component-1".to_owned(), installed.clone()],
            vec!["ext".to_owned(), installed],
            vec!["opkg".to_owned(), en(keys::WEB_SYSTEM_COMPONENTS_AVAILABLE)],
        ]
    );
    assert_eq!(asked, 1);
    Ok(())
}

/// Todo 19: the Entware page shows the status on the real shapes: `ext` installed, `opkg`
/// available, no `opkg` disk set; one page view asks for the list once.
#[tokio::test]
async fn the_entware_page_shows_the_status_on_the_real_shapes() -> TestResult {
    let (html, asked) = viewed("/ui/r/home/system/entware", "viewer").await?;

    let shown: Vec<(String, String)> = facts(&html).into_iter().take(2).collect();
    assert_eq!(
        shown,
        [
            (
                en(keys::WEB_SYSTEM_ENTWARE_OPKG),
                en(keys::WEB_SYSTEM_ENTWARE_AVAILABLE)
            ),
            (
                en(keys::WEB_SYSTEM_ENTWARE_EXT),
                en(keys::WEB_SYSTEM_ENTWARE_INSTALLED)
            ),
        ]
    );
    assert!(
        html.contains(&en(keys::WEB_SYSTEM_ENTWARE_NOT_SET)),
        "{html}"
    );
    assert_eq!(asked, 1);
    Ok(())
}

/// Todo 19: a commit over a preview kcc does not understand starts no job.
///
/// The router reports its staged component under `preview`, where kcc does not read it:
/// the commit is refused before `components commit` is sent, and the audit records no
/// start.
#[tokio::test]
async fn a_commit_over_a_preview_kcc_does_not_understand_starts_nothing() -> TestResult {
    let nested = json!({"preview": {"size": "1", "install": ["ftp"]}});
    let fake = FakeRouter::builder(Profile::default())
        .continued_fixture("components/preview", vec![nested])
        .reached_directly()
        .build()?;
    let fixture = Fixture::with_router(fake).await?;
    let admin = fixture.login("admin").await?;

    let answer = text(
        fixture
            .post(
                "/ui/r/home/system/components/commit",
                &admin,
                "confirm=yes&confirm_name=home",
            )
            .await?,
    )
    .await?;

    assert!(!answer.contains("sse-connect"), "{answer}");
    let outcomes = fixture.outcomes("web.components_commit")?;
    assert!(
        !outcomes.is_empty() && !outcomes.iter().any(|outcome| outcome == "started"),
        "{outcomes:?}"
    );
    let commits = fixture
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
        .filter(|line| line == "components commit")
        .count();
    assert_eq!(commits, 0);
    Ok(())
}
