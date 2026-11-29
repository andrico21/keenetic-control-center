//! The router log.
//!
//! The latest lines with a filter, the live stream that opens with the current lines and
//! is capped per session, and the download as a text file.

use core::{str, time::Duration};

use axum::http::StatusCode;
use futures_util::StreamExt as _;
use serde_json::json;
use tokio::time::{Instant, timeout_at};

use crate::support::{
    outcome::TestResult,
    page::{header_text, text},
    web::Fixture,
};

/// The page under test.
const PAGE: &str = "/ui/r/home/system/logs";

/// The stream under test.
const STREAM: &str = "/ui/sse/r/home/system/logs";

/// The lines of the fake router's default log (the real-shape fixture), oldest first.
const LINES: [&str; 3] = [
    "Jan 1 00:00:01 Info ndm: Core::Server: started.",
    "Jan 1 00:00:02 Error kernel: usb 1-1: device descriptor read error.",
    "Jan 1 00:00:03 Info ndm: Network::Interface::Base: Bridge0: interface is up.",
];

/// Todo 21: the page lists the records of the captured log shape as lines, exactly and
/// oldest first.
#[tokio::test]
async fn the_log_shows_the_captured_records_as_lines_oldest_first() -> TestResult {
    let fixture = Fixture::new().await?;
    let viewer = fixture.login("viewer").await?;
    let page = text(fixture.get(PAGE, &viewer).await?).await?;
    let shown: Vec<&str> = page
        .split("<li class=\"log-lines__line\">")
        .skip(1)
        .filter_map(|item| item.split_once("</li>").map(|(line, _rest)| line))
        .collect();
    assert_eq!(shown, LINES);
    Ok(())
}

/// Todo 21: router text in a log record is HTML-escaped on the page.
#[tokio::test]
async fn a_log_record_with_markup_is_escaped() -> TestResult {
    let fixture = Fixture::new().await?;
    fixture.handle().insert_log(
        1,
        json!({"id": 1_u64, "ident": "ndm", "timestamp": "Jan 1 00:00:04",
            "message": {"label": "I", "level": "Info", "message": "<script>alert(1)</script>"}}),
    );
    let viewer = fixture.login("viewer").await?;
    let page = text(fixture.get(PAGE, &viewer).await?).await?;
    let shown: Vec<&str> = page
        .split("<li class=\"log-lines__line\">")
        .skip(1)
        .filter_map(|item| item.split_once("</li>").map(|(line, _rest)| line))
        .collect();
    assert_eq!(
        shown,
        ["Jan 1 00:00:04 Info ndm: &#60;script&#62;alert(1)&#60;/script&#62;"],
        "escaped"
    );
    assert!(!page.contains("<script>alert"), "never raw markup");
    Ok(())
}

#[tokio::test]
async fn the_log_shows_its_lines_with_a_filter() -> TestResult {
    let fixture = Fixture::new().await?;
    let viewer = fixture.login("viewer").await?;
    let page = text(fixture.get(PAGE, &viewer).await?).await?;
    for shown in [
        "<li class=\"log-lines__line\">Jan 1 00:00:01 Info ndm: Core::Server: started.</li>",
        "sse-connect=\"/ui/sse/r/home/system/logs\"",
        "href=\"/ui/r/home/system/logs/download\"",
    ] {
        assert!(page.contains(shown), "missing {shown}");
    }
    let filtered = text(fixture.get(&format!("{PAGE}?q=kernel"), &viewer).await?).await?;
    assert!(
        !filtered.contains("Core::Server: started."),
        "the filter hides the line"
    );
    assert!(
        filtered.contains("device descriptor read error."),
        "the filter keeps the matching line"
    );
    assert!(
        filtered.contains("sse-connect=\"/ui/sse/r/home/system/logs?q=kernel\""),
        "the stream filters too"
    );
    Ok(())
}

#[tokio::test]
async fn the_live_stream_opens_with_the_current_lines_and_is_capped() -> TestResult {
    let fixture = Fixture::new().await?;
    let viewer = fixture.login("viewer").await?;
    let response = fixture.get(STREAM, &viewer).await?;
    assert_eq!(response.status(), StatusCode::OK, "stream");
    assert_eq!(
        header_text(&response, "content-type").as_deref(),
        Some("text/event-stream"),
        "server-sent events"
    );
    let mut body = response.into_body().into_data_stream();
    let deadline = Instant::now()
        .checked_add(Duration::from_secs(30))
        .ok_or("deadline")?;
    let mut received = String::new();
    while !received.contains("</ol>") {
        let chunk = timeout_at(deadline, body.next())
            .await?
            .ok_or("stream ended")??;
        received.push_str(str::from_utf8(&chunk)?);
    }
    assert!(received.starts_with("event: tail"), "{received}");
    assert!(received.contains("Core::Server: started."), "{received}");
    let mut open = Vec::new();
    for _ in 0_u8..3 {
        open.push(fixture.get(STREAM, &viewer).await?);
    }
    let refused = fixture.get(STREAM, &viewer).await?;
    assert_eq!(
        refused.status(),
        StatusCode::TOO_MANY_REQUESTS,
        "four streams per session"
    );
    drop((body, open));
    Ok(())
}

#[tokio::test]
async fn the_log_downloads_as_a_text_file() -> TestResult {
    let fixture = Fixture::new().await?;
    let viewer = fixture.login("viewer").await?;
    let response = fixture.get(&format!("{PAGE}/download"), &viewer).await?;
    assert_eq!(response.status(), StatusCode::OK, "download");
    assert_eq!(
        header_text(&response, "content-disposition").as_deref(),
        Some("attachment; filename=\"home-log.txt\""),
        "a file"
    );
    assert_eq!(
        text(response).await?,
        format!("{}\n", LINES.join("\n")),
        "the lines"
    );
    assert!(fixture.audited("web.log_download", "success")?, "audited");
    Ok(())
}
