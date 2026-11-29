//! Components on the answers a real router gives: `components list` continued in the
//! session with its components keyed by name, and `components preview` for the staged
//! changes. Error paths carry row indices, never the names.

#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    clippy::tests_outside_test_module,
    reason = "integration tests use assertions and a boxed error result"
)]

extern crate alloc;

mod support;

use alloc::sync::Arc;
use core::{str::FromStr as _, time::Duration};
use std::time::Instant;

use kcc_catalog::Catalog;
use kcc_domain::{
    DomainError, RouterCtx,
    components::{self, ComponentState},
};
use kcc_rci::{
    RciClient, RciClientOptions, RciError, RouterUrl, auth::Credentials, outbound::OutboundPolicy,
};
use kcc_testkit::{
    DEFAULT_LOGIN, DEFAULT_PASSWORD, FakeRouter, FakeRouterBuilder, Handle, log_capture,
    model::{Firmware, Model, Profile},
};
use secrecy::SecretString;
use serde_json::{Value, json};
use tokio::time::timeout;

use crate::support::{Fixture, PROFILES, TestResult};

/// The real-shape `components list` fixture: the continued answers in order.
const LIST: &str =
    include_str!("../../kcc-testkit/fixtures/KN-1811/real-5.1.10/components-list.json");

/// The real-shape `components preview` fixture.
const PREVIEW: &str =
    include_str!("../../kcc-testkit/fixtures/KN-1811/real-5.1.10/components-preview.json");

/// The continued answers of the fixture `text`.
fn answers(text: &str) -> TestResult<Vec<Value>> {
    let parsed: Value = serde_json::from_str(text)?;
    parsed
        .as_array()
        .cloned()
        .ok_or_else(|| "the fixture is not a list of answers".into())
}

/// The last answer of the fixture `text`: the list itself.
fn last(text: &str) -> TestResult<Value> {
    answers(text)?
        .pop()
        .ok_or_else(|| "the fixture has no answer".into())
}

/// A KN-1811 fake on `firmware` with `change` applied to its builder.
async fn served<F>(firmware: Firmware, change: F) -> TestResult<Fixture>
where
    F: FnOnce(FakeRouterBuilder) -> FakeRouterBuilder,
{
    Fixture::spawn_builder(
        change(FakeRouter::builder(Profile::new(Model::Kn1811, firmware)?)),
        None,
    )
    .await
}

/// A KN-1811 fake on `firmware` with `change` applied, and a context whose client logs as
/// `log_id`, so the decode warning of each run is its own.
async fn logged<F>(firmware: Firmware, change: F, log_id: &str) -> TestResult<(RouterCtx, Handle)>
where
    F: FnOnce(FakeRouterBuilder) -> FakeRouterBuilder,
{
    let builder = change(FakeRouter::builder(Profile::new(Model::Kn1811, firmware)?));
    let (address, handle) = builder
        .reached_directly()
        .build()?
        .serve(([127, 0, 0, 1], 0).into())
        .await?;
    let client = RciClient::connect_with(
        RouterUrl::from_str(&format!("http://{address}"))?,
        Credentials::new(
            DEFAULT_LOGIN.to_owned(),
            SecretString::from(DEFAULT_PASSWORD.to_owned()),
        ),
        RciClientOptions::default()
            .with_outbound(OutboundPolicy::default().with_loopback(true))
            .with_log_id(log_id.to_owned()),
    )
    .await?;
    let catalog = Catalog::for_router(&client.detect().await?)?;
    Ok((RouterCtx::new(Arc::new(client), catalog), handle))
}

/// `(name, installed, version, queued, group)` of one row.
type Summary<'row> = (
    Option<&'row str>,
    Option<bool>,
    Option<&'row str>,
    Option<bool>,
    Option<&'row str>,
);

/// `(name, installed, version, queued, group)` of each row.
fn summary(rows: &[ComponentState]) -> Vec<Summary<'_>> {
    rows.iter()
        .map(|row| {
            (
                row.name.as_deref(),
                row.installed,
                row.version.as_deref(),
                row.queued,
                row.group.as_deref(),
            )
        })
        .collect()
}

/// The requests of `handle` with `method` at `path`.
fn requests(handle: &Handle, method: &str, path: &str) -> usize {
    handle
        .request_log()
        .iter()
        .filter(|record| record.method().as_str() == method && record.path() == path)
        .count()
}

/// Todo 19: the captured list, keyed by component name, gives one row per component.
///
/// Each row is named by its key and installed only with an `installed` member (its value
/// is the version): a component that is only queued is not installed, and the router's
/// available version stays apart from the installed one. One POST starts the command;
/// `show components list` is never read.
#[tokio::test]
async fn the_captured_list_decodes_by_name() -> TestResult {
    for firmware in PROFILES {
        let list = last(LIST)?;
        let fixture = served(firmware, |builder| {
            builder.show_fixture("components/list", list)
        })
        .await?;

        let rows = components::read_components(fixture.context()).await?;

        assert_eq!(
            summary(&rows),
            [
                (
                    Some("component-1"),
                    Some(true),
                    Some("5.1.10"),
                    Some(true),
                    Some("group-1")
                ),
                (
                    Some("ext"),
                    Some(true),
                    Some("5.1.9"),
                    Some(true),
                    Some("group-2")
                ),
                (Some("opkg"), Some(false), None, Some(true), Some("group-2")),
            ]
        );
        let available: Vec<Option<&Value>> = rows
            .iter()
            .map(|row| row.extra.get("available-version"))
            .collect();
        assert_eq!(available, [Some(&json!("5.1.10")); 3]);
        assert_eq!(
            requests(fixture.handle(), "POST", "/rci/components/list"),
            1
        );
        assert_eq!(
            requests(fixture.handle(), "GET", "/rci/show/components/list"),
            0
        );
        fixture.shutdown().await?;
    }
    Ok(())
}

/// Todo 19: when the router answers the POST with `{"continued":true}`, the list comes
/// on a later `GET` of the resource in the same session; the read returns it.
#[tokio::test]
async fn a_continued_list_is_read_on_the_next_get() -> TestResult {
    for firmware in PROFILES {
        let chunks = answers(LIST)?;
        let fixture = served(firmware, |builder| {
            builder.continued_fixture("components/list", chunks)
        })
        .await?;

        let rows = components::read_components(fixture.context()).await?;

        let names: Vec<Option<&str>> = rows.iter().map(|row| row.name.as_deref()).collect();
        assert_eq!(names, [Some("component-1"), Some("ext"), Some("opkg")]);
        assert_eq!(
            requests(fixture.handle(), "POST", "/rci/components/list"),
            1
        );
        assert_eq!(requests(fixture.handle(), "GET", "/rci/components/list"), 2);
        fixture.shutdown().await?;
    }
    Ok(())
}

/// Todo 19: a list that never stops continuing ends with `Timeout` within the deadline
/// the caller gives.
#[tokio::test]
async fn a_list_that_never_finishes_times_out() -> TestResult {
    for firmware in PROFILES {
        let fixture = served(firmware, |builder| {
            builder.continued_fixture("components/list", vec![json!({"continued": true})])
        })
        .await?;
        let started = Instant::now();

        let read = timeout(
            Duration::from_secs(30),
            components::read_components_within(fixture.context(), Duration::from_millis(300)),
        )
        .await?;

        assert!(
            matches!(read, Err(DomainError::Rci(RciError::Timeout))),
            "{read:?}"
        );
        assert!(started.elapsed() < Duration::from_secs(5));
        fixture.shutdown().await?;
    }
    Ok(())
}

/// Todo 19: the previous shape, a list of named rows with a boolean `installed`, still
/// decodes as it did.
#[tokio::test]
async fn the_previous_list_shape_still_decodes() -> TestResult {
    for firmware in PROFILES {
        let list =
            json!([{"name": "opkg", "installed": true}, {"name": "ext", "installed": false}]);
        let fixture = served(firmware, |builder| {
            builder.show_fixture("components/list", list)
        })
        .await?;

        let rows = components::read_components(fixture.context()).await?;

        assert_eq!(
            summary(&rows),
            [
                (Some("opkg"), Some(true), None, None, None),
                (Some("ext"), Some(false), None, None, None),
            ]
        );
        fixture.shutdown().await?;
    }
    Ok(())
}

/// Todo 19: a component whose `queued` is not a boolean names `$[0].queued`, never the
/// component's name nor the value, in the error and in the log.
#[tokio::test]
async fn a_mistyped_component_is_unreadable_without_its_name() -> TestResult {
    let planted = "planted-component-7";
    for (index, firmware) in PROFILES.into_iter().enumerate() {
        let (captured, _guard) = log_capture::start();
        let list = json!({"component": {planted: {"queued": "planted-value"}}});
        let (router, handle) = logged(
            firmware,
            |builder| builder.show_fixture("components/list", list),
            &format!("t19-planted-component-{index}"),
        )
        .await?;

        let read = components::read_components(&router).await;
        handle.shutdown().await?;

        let Err(error @ DomainError::UnreadableAnswer(_)) = read else {
            return Err(format!("expected UnreadableAnswer, got {read:?}").into());
        };
        let text = format!("{error} {error:?}");
        let log = captured.text();
        assert!(text.contains("$[0].queued"), "{text}");
        assert!(log.contains("path=$[0].queued"), "{log}");
        for hidden in [planted, "planted-value"] {
            assert!(!text.contains(hidden), "{text}");
            assert!(!log.contains(hidden), "{log}");
        }
    }
    Ok(())
}

/// Todo 19: `components preview` answers the pending changes.
///
/// The captured preview (its size only) and an answer with only a status array mean
/// nothing is pending; staged lists decode as before. `show components pending` is never
/// read.
#[tokio::test]
async fn the_preview_answers_the_pending_changes() -> TestResult {
    let status = json!({"status": [{"status": "message", "code": "0", "ident": "Components", "message": "done."}]});
    let staged = json!({"install": ["opkg"], "remove": ["component-1"]});
    let sized = json!({"preview": {"size": "1"}, "install": ["opkg"], "remove": []});
    for firmware in PROFILES {
        for (answer, install, remove) in [
            (last(PREVIEW)?, Vec::<String>::new(), Vec::<String>::new()),
            (status.clone(), Vec::new(), Vec::new()),
            (
                staged.clone(),
                vec!["opkg".to_owned()],
                vec!["component-1".to_owned()],
            ),
            (sized.clone(), vec!["opkg".to_owned()], Vec::new()),
        ] {
            let fixture = served(firmware, |builder| {
                builder.continued_fixture("components/preview", vec![answer])
            })
            .await?;

            let pending = components::read_pending(fixture.context()).await?;

            assert_eq!((pending.install, pending.remove), (install, remove));
            assert_eq!(
                requests(fixture.handle(), "POST", "/rci/components/preview"),
                1
            );
            assert_eq!(
                requests(fixture.handle(), "GET", "/rci/show/components/pending"),
                0
            );
            fixture.shutdown().await?;
        }
    }
    Ok(())
}

/// Todo 19: a preview answer kcc does not understand is refused, never read as "nothing
/// staged".
///
/// Only the captured size, a status, and top-level `install` and `remove` lists of names
/// are understood: a continued answer, staged lists under `preview`, an empty answer or
/// any other member is unreadable, and neither the error nor the log names the member or
/// its value.
#[tokio::test]
async fn a_preview_kcc_does_not_understand_is_refused() -> TestResult {
    let planted = "planted-member-9";
    let answers = [
        json!({"continued": true}),
        json!({"preview": {"size": "1", "install": ["opkg"]}}),
        json!({"preview": {"size": "1", planted: "planted-value-9"}}),
        json!({"preview": {"size": "1"}, planted: "planted-value-9"}),
        json!({planted: ["planted-value-9"]}),
        json!({"preview": {}}),
        json!({"preview": "planted-value-9"}),
        json!({"install": [1_u8]}),
        json!({}),
    ];
    for firmware in PROFILES {
        for (index, answer) in answers.iter().enumerate() {
            let (captured, _guard) = log_capture::start();
            let (router, handle) = logged(
                firmware,
                |builder| builder.continued_fixture("components/preview", vec![answer.clone()]),
                &format!("t19-preview-{firmware}-{index}"),
            )
            .await?;

            let read = components::read_pending(&router).await;
            handle.shutdown().await?;

            let Err(error @ (DomainError::UnreadableAnswer(_) | DomainError::InvalidResponse)) =
                read
            else {
                return Err(format!("{firmware} {index}: expected a refusal, got {read:?}").into());
            };
            let text = format!("{error} {error:?}");
            let log = captured.text();
            for hidden in [planted, "planted-value-9"] {
                assert!(!text.contains(hidden), "{text}");
                assert!(!log.contains(hidden), "{log}");
            }
        }
    }
    Ok(())
}
