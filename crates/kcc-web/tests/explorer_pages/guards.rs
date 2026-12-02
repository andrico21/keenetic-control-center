//! Guarded execution: destructive confirmations, the fail-safe timer around management
//! changes, and background commands run as jobs.

use core::{str, time::Duration};

use axum::http::StatusCode;
use fluent_bundle::FluentArgs;
use futures_util::StreamExt as _;
use kcc_i18n::{bundle::tr, keys, locale::Locale};
use kcc_rci::{RciBody, RciPath};
use kcc_testkit::{FakeRouter, model::Profile};
use serde_json::Value;
use tokio::time::{Instant, timeout_at};

use crate::support::{
    outcome::TestResult,
    page::{en, en_with, form, html, text},
    typed_name::{Ask, TypedName, typed_names},
    web::{Fixture, ROUTER},
};

/// A destructive command needs the exact router name; an operator may not run it.
#[tokio::test]
async fn destructive_commands_need_the_router_name() -> TestResult {
    let fixture = Fixture::new().await?;
    let execute = "/ui/r/home/explorer/execute";
    let path = ("path", "system configuration factory-reset");
    let ask = form(&[path, ("confirm", "yes")]);
    drop(
        typed_names(
            &fixture,
            &[TypedName {
                action: "web.explorer_execute",
                account: "admin",
                denied: Some("operator"),
                ask: Ask::Post(execute, &ask),
                title: None,
                post: execute,
                fields: &[path],
                names: ("Home", "home"),
                ran: ("success", keys::WEB_EXPLORER_DONE_UNSAVED),
                rereads: false,
            }],
        )
        .await?,
    );
    Ok(())
}

/// A management change runs under the fail-safe timer, which is disarmed afterwards.
#[tokio::test]
async fn management_changes_run_under_the_fail_safe_timer() -> TestResult {
    let fixture = Fixture::new().await?;
    let browser = fixture.login("admin").await?;
    let fields = [("path", "ip http port"), ("a.port", "8080")];
    let asked = text(
        fixture
            .post("/ui/r/home/explorer/execute", &browser, &form(&fields))
            .await?,
    )
    .await?;
    assert!(
        asked.contains(&en(keys::WEB_EXPLORER_CONFIRM_MANAGEMENT_TITLE)),
        "fail-safe dialog"
    );
    let mut confirmed = fields.to_vec();
    confirmed.push(("confirm", "yes"));
    let body = text(
        fixture
            .post("/ui/r/home/explorer/execute", &browser, &form(&confirmed))
            .await?,
    )
    .await?;
    assert!(
        body.contains(&en(keys::WEB_EXPLORER_DONE_UNSAVED)),
        "applied: {body}"
    );
    let cli: Vec<_> = fixture
        .audit()?
        .into_iter()
        .filter(|entry| entry.action == "router.change_cli")
        .map(|entry| entry.target.unwrap_or_default())
        .collect();
    assert_eq!(
        cli,
        [
            "system configuration fail-safe timer",
            "system configuration fail-safe timer"
        ],
        "armed, then disarmed"
    );
    let client = fixture.registry().client(ROUTER).await?;
    let state = client
        .show(&RciPath::from_segments(["show", "last-change"])?, &())
        .await?;
    assert!(
        matches!(&state, RciBody::Json(response)
            if response.value.pointer("/fail-safe/action") == Some(&Value::String(String::new()))),
        "disarmed: {state:?}"
    );
    Ok(())
}

/// A background command runs as a job: the stream shows its status and final answer,
/// and Stop ends the router process with DELETE.
#[tokio::test(start_paused = true)]
async fn background_commands_run_as_jobs_and_stop() -> TestResult {
    let fixture = Fixture::with_router(
        FakeRouter::builder(Profile::default())
            .process_ids(true)
            .reached_directly()
            .build()?,
    )
    .await?;
    let browser = fixture.login("admin").await?;
    let ping = form(&[
        ("path", "tools ping"),
        ("a.host", "192.0.2.1"),
        ("a.count", "3"),
        ("confirm", "yes"),
    ]);
    let started = text(
        fixture
            .post("/ui/r/home/explorer/execute", &browser, &ping)
            .await?,
    )
    .await?;
    let stream = started
        .split_once("sse-connect=\"")
        .and_then(|(_, tail)| tail.split_once('"'))
        .map(|(url, _)| url.to_owned())
        .ok_or("no job stream")?;
    assert!(stream.starts_with("/ui/sse/r/home/jobs/job-"), "{stream}");
    let response = fixture.get(&stream, &browser).await?;
    assert_eq!(response.status(), StatusCode::OK, "stream");
    let mut body = response.into_body().into_data_stream();
    let deadline = Instant::now()
        .checked_add(Duration::from_secs(60))
        .ok_or("deadline")?;
    let mut received = String::new();
    while !received.contains("event: done") {
        let chunk = timeout_at(deadline, body.next())
            .await?
            .ok_or("stream ended")??;
        received.push_str(str::from_utf8(&chunk)?);
    }
    assert!(received.contains("event: output"), "answer: {received}");
    assert!(
        received.contains(&en(keys::WEB_EXPLORER_JOB_COMPLETED)),
        "completed"
    );
    let second = text(
        fixture
            .post("/ui/r/home/explorer/execute", &browser, &ping)
            .await?,
    )
    .await?;
    let second_stream = second
        .split_once("sse-connect=\"")
        .and_then(|(_, tail)| tail.split_once('"'))
        .map(|(url, _)| url.to_owned())
        .ok_or("no second job stream")?;
    let cancel = second
        .split_once("hx-post=\"/ui/r/home/jobs/")
        .and_then(|(_, tail)| tail.split_once('"'))
        .map(|(rest, _)| format!("/ui/r/home/jobs/{rest}"))
        .ok_or("no stop button")?;
    let listening = fixture.get(&second_stream, &browser).await?;
    let mut events = listening.into_body().into_data_stream();
    let stopped = text(fixture.post(&cancel, &browser, "").await?).await?;
    assert!(
        stopped.contains(&en(keys::WEB_EXPLORER_JOB_STOPPED)),
        "stopped: {stopped}"
    );
    let mut ending = String::new();
    while !ending.contains("event: done") {
        let chunk = timeout_at(deadline, events.next())
            .await?
            .ok_or("stream ended")??;
        ending.push_str(str::from_utf8(&chunk)?);
    }
    assert!(
        ending.contains(&en(keys::WEB_EXPLORER_JOB_CANCELLED_LABEL)),
        "stopped: {ending}"
    );
    assert!(
        fixture.handle().request_log().iter().any(
            |record| record.method().as_str() == "DELETE" && record.path() == "/rci/tools/ping"
        ),
        "the router process was stopped with DELETE"
    );
    Ok(())
}

/// Background work that changes the router would bypass the change workflow as a job,
/// so it is refused in the viewer's language before anything is sent.
#[tokio::test]
async fn background_changes_are_refused_unsent() -> TestResult {
    let fixture = Fixture::new().await?;
    let admin = fixture.login("admin").await?;
    drop(fixture.get("/ui/r/home/explorer", &admin).await?);
    let before = fixture.handle().request_count();
    let response = fixture
        .post(
            "/ui/r/home/explorer/execute",
            &admin,
            &form(&[
                ("path", "ussd send"),
                ("a.interface", "UsbQmi0"),
                ("a.request", "*100#"),
                ("confirm", "yes"),
            ]),
        )
        .await?;
    assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let body = text(response).await?;
    let mut args = FluentArgs::new();
    args.set("path", "ussd send");
    let refusal = tr(
        Locale::En,
        keys::WEB_EXPLORER_ISSUE_BACKGROUND_CHANGE,
        Some(&args),
    );
    assert!(body.contains(&html(&refusal)), "localized refusal: {body}");
    assert_eq!(fixture.handle().request_count(), before, "nothing sent");
    Ok(())
}

/// W4-08: the detail of a background command the explorer always refuses offers no
/// Execute button and says why, while a background read still offers it.
#[tokio::test]
async fn a_refused_background_change_offers_no_execute() -> TestResult {
    let fixture = Fixture::new().await?;
    let admin = fixture.login("admin").await?;
    drop(fixture.get("/ui/r/home/explorer", &admin).await?);
    let refused = text(
        fixture
            .get("/ui/r/home/explorer/command?path=ussd+send", &admin)
            .await?,
    )
    .await?;
    assert!(
        !refused.contains("type=\"submit\""),
        "no Execute for a refused command: {refused}"
    );
    let note = en_with(
        keys::WEB_EXPLORER_ISSUE_BACKGROUND_CHANGE,
        &[("path", "ussd send")],
    );
    assert!(
        refused.contains(&note),
        "the refusal is explained: {refused}"
    );
    let read = text(
        fixture
            .get("/ui/r/home/explorer/command?path=tools+ping", &admin)
            .await?,
    )
    .await?;
    assert!(
        read.contains("type=\"submit\""),
        "a background read still runs: {read}"
    );
    Ok(())
}
