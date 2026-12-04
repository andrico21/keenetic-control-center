//! The RCI console's GET reaches the router only for a command the catalog classes as a read.
#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    reason = "acceptance assertions establish the raw read boundary"
)]

use axum::http::StatusCode;
use kcc_catalog::{Catalog, HttpMethod, Risk};
use kcc_i18n::keys;
use serde_json::{Value, json};

#[path = "console_get_class/sweep.rs"]
mod sweep;

use crate::support::{
    outcome::TestResult,
    page::{en, en_with, form, header_text, text},
    web::{Browser, Fixture},
};

/// The console's check endpoint of the router `home`.
const CHECK: &str = "/ui/r/home/console/rci/check";

/// The console's send endpoint of the router `home`.
const SEND: &str = "/ui/r/home/console/rci/send";

/// The audit action of a console request.
const ACTION: &str = "web.console_rci";

/// The command catalog the fake router's model sees.
fn catalog() -> TestResult<Catalog> {
    Ok(Catalog::for_firmware_and_model(
        "5.1.10".parse()?,
        Some("KN-1811"),
    )?)
}

/// The class a GET of `path` with `value` validates to, if it validates at all.
fn class_of(catalog: &Catalog, path: &str, value: &Value) -> Option<Risk> {
    catalog
        .validate(path, HttpMethod::Get, value)
        .ok()
        .map(|request| request.risk)
}

/// The console form of a request.
fn console_form(method: &str, path: &str, body: &Value) -> String {
    form(&[
        ("method", method),
        ("path", path),
        ("body", &body.to_string()),
    ])
}

/// The sentence that refuses a GET of a command, as the page renders it.
fn refusal() -> String {
    en_with(keys::WEB_EXPLORER_ISSUE_METHOD, &[("method", "GET")])
}

/// Whether the router saw a request of any method for the endpoint of `path`.
fn reached(fixture: &Fixture, path: &str) -> bool {
    let endpoint = format!(
        "/rci/{}",
        path.split_whitespace().collect::<Vec<_>>().join("/")
    );
    fixture
        .handle()
        .request_log()
        .iter()
        .any(|record| record.path() == endpoint)
}

/// A console administrator, with the router's facts already read.
async fn warm() -> TestResult<(Fixture, Browser)> {
    let fixture = Fixture::new().await?;
    let browser = fixture.login("admin").await?;
    drop(fixture.get("/ui/r/home/console/rci", &browser).await?);
    Ok((fixture, browser))
}

/// Checks and sends `request`: both answers refuse it with `message`, the send is audited
/// as a failed validation and shown in the check region, and the router hears nothing.
async fn assert_refused(
    fixture: &Fixture,
    browser: &Browser,
    request: &str,
    message: &str,
) -> TestResult {
    let before = fixture.handle().request_count();
    let audited = fixture.outcomes(ACTION)?.len();
    let checked = text(fixture.post(CHECK, browser, request).await?).await?;
    assert!(
        checked.contains("data-tone=\"error\""),
        "{request}: {checked}"
    );
    assert!(checked.contains(message), "{request}: {checked}");
    let sent = fixture.post(SEND, browser, request).await?;
    assert_eq!(sent.status(), StatusCode::UNPROCESSABLE_ENTITY, "{request}");
    assert_eq!(
        header_text(&sent, "hx-retarget").as_deref(),
        Some("#rci-check"),
        "{request}"
    );
    let page = text(sent).await?;
    assert!(page.contains(message), "{request}: {page}");
    assert_eq!(
        fixture.handle().request_count(),
        before,
        "{request}: the router received a request"
    );
    let outcomes = fixture.outcomes(ACTION)?;
    assert_eq!(outcomes.len(), audited.saturating_add(1), "{request}");
    assert_eq!(
        outcomes.last().map(String::as_str),
        Some("validation_failed"),
        "{request}"
    );
    Ok(())
}

/// A console administrator is refused a GET of every class above a read, at check and at
/// send, and the router is never asked: the change workflow is the way to change it.
// NOT cancel-safe: the fixture owns router and HTTP tasks.
#[tokio::test]
async fn a_get_of_a_command_above_read_is_refused_unsent() -> TestResult {
    let samples = [
        ("erase", json!({})),
        ("system configuration factory-reset", json!({})),
        ("opkg disk", json!({"disk": "x"})),
        ("ip http port", json!({})),
        ("service ssh", json!({})),
        ("user password plain", json!({})),
        ("tools ping", json!({"host": "192.0.2.1"})),
        ("components list", json!({})),
        ("system country", json!({})),
        ("interface", json!({"power-cycle": {}})),
    ];
    let catalog = catalog()?;
    let (fixture, browser) = warm().await?;
    let mut classes = Vec::new();
    for (path, body) in &samples {
        let class = class_of(&catalog, path, body);
        assert!(
            class.is_some_and(|risk| risk > Risk::Read),
            "{path}: a GET validates above a read, so only the class can refuse it"
        );
        classes.extend(class);
        assert_refused(
            &fixture,
            &browser,
            &console_form("GET", path, body),
            &refusal(),
        )
        .await?;
        assert!(!reached(&fixture, path), "{path} reached the router");
    }
    for class in [Risk::Write, Risk::Management, Risk::Destructive] {
        assert!(classes.contains(&class), "no sample is classed {class:?}");
    }
    Ok(())
}

/// A method in another case or spacing and a path with extra blanks are the same request,
/// and a GET to the root endpoint is no way around the rule.
// NOT cancel-safe: the fixture owns router and HTTP tasks.
#[tokio::test]
async fn another_spelling_of_the_request_is_refused_the_same() -> TestResult {
    let (fixture, browser) = warm().await?;
    for (method, path) in [
        ("get", "components list"),
        (" GET ", "components list"),
        ("Get", "  components   list  "),
        ("GET", "system\tcountry"),
    ] {
        assert_refused(
            &fixture,
            &browser,
            &console_form(method, path, &json!({})),
            &refusal(),
        )
        .await?;
    }
    let root = en(keys::WEB_EXPLORER_ISSUE_ROOT);
    for body in [
        json!({"components": {"list": {}}}),
        json!({"system": {"country": {}}}),
        json!({"erase": {}}),
    ] {
        assert_refused(&fixture, &browser, &console_form("GET", "", &body), &root).await?;
    }
    Ok(())
}

/// A GET of a command the catalog classes as a read still checks and sends.
// NOT cancel-safe: the fixture owns router and HTTP tasks.
#[tokio::test]
async fn a_get_of_a_show_still_reads() -> TestResult {
    let catalog = catalog()?;
    let (fixture, browser) = warm().await?;
    for path in ["show version", "show clock date", "show interface"] {
        assert_eq!(
            class_of(&catalog, path, &json!({})),
            Some(Risk::Read),
            "{path}"
        );
        let request = console_form("GET", path, &json!({}));
        let checked = text(fixture.post(CHECK, &browser, &request).await?).await?;
        assert!(
            checked.contains("data-tone=\"success\""),
            "{path}: {checked}"
        );
        let before = fixture.handle().request_count();
        let sent = fixture.post(SEND, &browser, &request).await?;
        assert_eq!(sent.status(), StatusCode::OK, "{path}");
        assert!(reached(&fixture, path), "{path} was not sent");
        assert!(fixture.handle().request_count() > before, "{path}");
    }
    let outcomes = fixture.outcomes(ACTION)?;
    assert!(
        outcomes
            .iter()
            .all(|outcome| outcome != "validation_failed"),
        "{outcomes:?}"
    );
    Ok(())
}

/// The same commands through POST are checked and sent as before: a change of a class above
/// a read goes through the change workflow, which backs the router up first.
// NOT cancel-safe: the fixture owns router and HTTP tasks.
#[tokio::test]
async fn a_post_of_the_same_commands_still_goes_through_the_workflow() -> TestResult {
    let (fixture, browser) = warm().await?;
    for (path, body) in [
        ("components list", json!({})),
        ("system country", json!({"country": "DE"})),
        ("ip http port", json!({"port": 8082_u16})),
        ("service ssh", json!({})),
    ] {
        let request = console_form("POST", path, &body);
        let checked = text(fixture.post(CHECK, &browser, &request).await?).await?;
        assert!(
            checked.contains("data-tone=\"success\""),
            "{path}: {checked}"
        );
        assert!(!checked.contains(&refusal()), "{path}: {checked}");
    }
    assert_eq!(fixture.backups()?, 0, "nothing was sent yet");
    let request = form(&[
        ("method", "POST"),
        ("path", "system country"),
        ("body", r#"{"country":"DE"}"#),
        ("confirm", "yes"),
    ]);
    let sent = fixture.post(SEND, &browser, &request).await?;
    assert_eq!(sent.status(), StatusCode::OK);
    assert_eq!(fixture.backups()?, 1, "the workflow made its backup");
    let outcomes = fixture.outcomes(ACTION)?;
    assert!(
        outcomes
            .iter()
            .all(|outcome| outcome != "validation_failed"),
        "{outcomes:?}"
    );
    Ok(())
}

/// A role without the raw RCI permission and a post without the CSRF token are refused as
/// before, and nothing reaches the router.
// NOT cancel-safe: the fixture owns router and HTTP tasks.
#[tokio::test]
async fn permission_and_csrf_are_checked_before_the_class() -> TestResult {
    let fixture = Fixture::new().await?;
    let viewer = fixture.login("viewer").await?;
    let admin = fixture.login("admin").await?;
    drop(fixture.get("/ui/r/home/console/rci", &admin).await?);
    let before = fixture.handle().request_count();
    let request = console_form("GET", "components list", &json!({}));
    for endpoint in [CHECK, SEND] {
        let refused = fixture.post(endpoint, &viewer, &request).await?;
        assert_eq!(refused.status(), StatusCode::FORBIDDEN, "{endpoint}");
        let unsigned = fixture
            .post_without_token(endpoint, &admin, &request)
            .await?;
        assert_eq!(unsigned.status(), StatusCode::FORBIDDEN, "{endpoint} CSRF");
    }
    assert_eq!(fixture.handle().request_count(), before, "nothing was sent");
    assert!(
        fixture.outcomes(ACTION)?.is_empty(),
        "a refused role leaves no console entry"
    );
    Ok(())
}
