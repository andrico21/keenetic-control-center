//! Command completion under the CLI console's line (todo 41): the router's keywords as an
//! escaped fragment, command words only, bounded, read-only and unaudited.

use axum::http::StatusCode;
use kcc_testkit::{FaultInjection, log_capture};
use serde_json::json;

use crate::support::{
    outcome::TestResult,
    page::{form, header_text, text},
    web::Fixture,
};

/// The completion endpoint of the router `home`.
const ENDPOINT: &str = "/ui/r/home/explorer/complete";

/// Every `help` prefix the fake router saw.
fn helps(fixture: &Fixture) -> Vec<String> {
    fixture
        .handle()
        .request_log()
        .iter()
        .flat_map(|record| {
            record
                .help_prefixes()
                .map(str::to_owned)
                .collect::<Vec<_>>()
        })
        .collect()
}

/// How many parser lines the fake router executed.
fn executed(fixture: &Fixture) -> usize {
    fixture
        .handle()
        .request_log()
        .iter()
        .map(|record| record.commands().count())
        .sum()
}

/// A viewer typing a word gets the router's keywords that start with it, each with its
/// description and the line that takes it, as a fragment and a count for a screen reader.
#[tokio::test]
async fn a_partial_word_lists_the_routers_keywords() -> TestResult {
    let fixture = Fixture::new().await?;
    let browser = fixture.login("viewer").await?;
    let response = fixture
        .post(ENDPOINT, &browser, &form(&[("line", "show i")]))
        .await?;
    assert_eq!(
        response.status(),
        StatusCode::OK,
        "the answer is a fragment"
    );
    let body = text(response).await?;
    assert!(!body.contains("<html"), "a fragment: {body}");
    assert!(body.contains("role=\"listbox\""), "{body}");
    assert!(
        body.contains("data-line=\"show interface \""),
        "taking a suggestion leaves the whole line: {body}"
    );
    assert!(
        body.matches("role=\"option\"").count() >= 2
            && body.contains("Synthetic description of interface."),
        "{body}"
    );
    assert!(
        body.contains("id=\"cli-complete-status\" hx-swap-oob=\"innerHTML\""),
        "the count goes to the page's live region: {body}"
    );
    assert_eq!(helps(&fixture), ["", "show "], "the typed `i` is not sent");
    assert_eq!(executed(&fixture), 0, "nothing was run");
    let single = text(
        fixture
            .post(ENDPOINT, &browser, &form(&[("line", "show vers")]))
            .await?,
    )
    .await?;
    assert!(
        single.contains("data-tab=\"show version \""),
        "Tab takes the only match: {single}"
    );
    Ok(())
}

/// The page carries the combobox: its roles, the region the list lands in, the live
/// region and the script; the form is still a plain form that posts the line.
#[tokio::test]
async fn the_console_page_carries_the_combobox_and_still_submits_without_javascript() -> TestResult
{
    let fixture = Fixture::new().await?;
    let browser = fixture.login("admin").await?;
    let page = text(fixture.get("/ui/r/home/console/cli", &browser).await?).await?;
    for needle in [
        "role=\"combobox\"",
        "aria-autocomplete=\"list\"",
        "aria-expanded=\"false\"",
        "aria-controls=\"cli-complete-list\"",
        "id=\"cli-complete\"",
        "id=\"cli-complete-status\" role=\"status\" aria-live=\"polite\"",
        "complete.js",
        "hx-post=\"/ui/r/home/explorer/complete\"",
        "method=\"post\" action=\"/ui/r/home/console/cli/send\"",
        "name=\"line\"",
        "type=\"submit\"",
    ] {
        assert!(page.contains(needle), "{needle}: {page}");
    }
    assert!(
        !page.contains("onkeydown") && !page.contains("<script>"),
        "no inline script"
    );
    Ok(())
}

/// What the router says is text: a keyword, a description and a hint holding markup come
/// out escaped.
#[tokio::test]
async fn router_text_is_escaped() -> TestResult {
    let fixture = Fixture::with_faults(FaultInjection::default().help_answer(
        "show ",
        json!({
            "hint": "<b>{name}</b>",
            "command": {"<script>alert(1)</script>": {"description": "<img src=x onerror=alert(1)>"}},
        }),
    ))
    .await?;
    let browser = fixture.login("viewer").await?;
    let body = text(
        fixture
            .post(ENDPOINT, &browser, &form(&[("line", "show ")]))
            .await?,
    )
    .await?;
    for raw in ["<script>", "<img", "<b>"] {
        assert!(!body.contains(raw), "{raw} unescaped: {body}");
    }
    assert!(
        body.contains("&#60;script&#62;alert(1)&#60;/script&#62;")
            && body.contains("&#60;img src=x onerror=alert(1)&#62;")
            && body.contains("&#60;b&#62;{name}&#60;/b&#62;"),
        "{body}"
    );
    Ok(())
}

/// A password or key typed in the console is never sent to the router, logged, audited
/// or kept: only command words leave kcc.
#[tokio::test]
async fn argument_values_are_never_sent_logged_or_audited() -> TestResult {
    let (captured, _guard) = log_capture::start();
    let fixture = Fixture::new().await?;
    let browser = fixture.login("admin").await?;
    let before = fixture.audit()?.len();
    for line in [
        "user plantedname password plantedsecret ",
        "interface plantedname ip address 192.0.2.77 ",
        "show plantedword",
        "plantedsecret",
    ] {
        let response = fixture
            .post(ENDPOINT, &browser, &form(&[("line", line)]))
            .await?;
        assert_eq!(response.status(), StatusCode::OK, "{line}");
        let body = text(response).await?;
        assert!(
            !body.contains("plantedsecret") && !body.contains("plantedname"),
            "the answer repeats no typed value: {body}"
        );
    }
    for prefix in helps(&fixture) {
        assert!(
            !prefix.contains("planted") && !prefix.contains("192.0.2"),
            "{prefix:?} reached the router"
        );
    }
    assert_eq!(executed(&fixture), 0, "nothing was run");
    assert_eq!(
        fixture.audit()?.len(),
        before,
        "completion is never audited"
    );
    let logged = captured.text();
    assert!(
        !logged.contains("planted") && !logged.contains("192.0.2.77"),
        "no typed word in any log line: {logged}"
    );
    Ok(())
}

/// A router is asked a bounded number of times: past it the endpoint answers 429 with a
/// wait, and the router is not asked again.
#[tokio::test]
async fn requests_are_rate_limited() -> TestResult {
    let fixture = Fixture::new().await?;
    let browser = fixture.login("viewer").await?;
    let first = text(
        fixture
            .post(ENDPOINT, &browser, &form(&[("line", "")]))
            .await?,
    )
    .await?;
    let words = first
        .split("data-line=\"")
        .skip(1)
        .filter_map(|rest| rest.split_once('"').map(|(line, _)| line.to_owned()))
        .collect::<Vec<_>>();
    assert!(words.len() > 30, "the first word has many keywords");
    let mut refused = None;
    for line in &words {
        let response = fixture
            .post(ENDPOINT, &browser, &form(&[("line", line)]))
            .await?;
        if response.status() == StatusCode::TOO_MANY_REQUESTS {
            refused = header_text(&response, "retry-after");
            break;
        }
    }
    assert_eq!(refused.as_deref(), Some("5"), "refused with a wait");
    let asked = helps(&fixture).len();
    assert!(asked <= 30, "{asked} requests");
    let again = fixture
        .post(ENDPOINT, &browser, &form(&[("line", "zzz-unknown ")]))
        .await?;
    assert_eq!(again.status(), StatusCode::OK, "a kept answer is free");
    assert_eq!(helps(&fixture).len(), asked, "and sends nothing");
    Ok(())
}

/// A router without `help` is answered from the offline catalog, and the fragment says so.
#[tokio::test]
async fn a_router_without_help_is_answered_from_the_catalog_and_labelled() -> TestResult {
    let fixture = Fixture::with_faults(FaultInjection::default().help_unknown()).await?;
    let browser = fixture.login("viewer").await?;
    let body = text(
        fixture
            .post(ENDPOINT, &browser, &form(&[("line", "show i")]))
            .await?,
    )
    .await?;
    assert!(body.contains("data-source=\"catalog\""), "{body}");
    assert!(
        body.contains("data-line=\"show interface \"") && !body.contains("complete__description"),
        "keywords, no descriptions: {body}"
    );
    Ok(())
}
