//! Values a 5.1.10 router keeps only in its configuration: a radio's country code in
//! `show rc interface` and a schedule's description in `show rc schedule`.
//!
//! Each read joins its `show` answer with that configuration node; the previous place
//! (`show interface`, `show schedule`) still reads where the node has nothing, and decode
//! errors carry no router value.

#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    clippy::tests_outside_test_module,
    reason = "integration tests use assertions and a boxed error result"
)]

mod support;

use kcc_app::workflow::WorkflowError;
use kcc_domain::{DomainError, schedules, wifi};
use kcc_rci::ObjectName;
use kcc_testkit::{
    FakeRouter, FakeRouterBuilder, FaultInjection, log_capture,
    model::{Firmware, Model, Profile},
};
use serde::Serialize;
use serde_json::{Value, json};

use crate::support::{Fixture, PROFILES, TestResult, served};

/// The real-shape `show interface` fixture.
const INTERFACES: &str =
    include_str!("../../kcc-testkit/fixtures/KN-1811/real-5.1.10/show-interface.json");

/// The real-shape `show rc interface` fixture.
const RC_INTERFACES: &str =
    include_str!("../../kcc-testkit/fixtures/KN-1811/real-5.1.10/show-rc-interface.json");

/// The real-shape `show schedule` fixture.
const SCHEDULE: &str =
    include_str!("../../kcc-testkit/fixtures/KN-1811/real-5.1.10/show-schedule.json");

/// The real-shape `show rc schedule` fixture.
const RC_SCHEDULE: &str =
    include_str!("../../kcc-testkit/fixtures/KN-1811/real-5.1.10/show-rc-schedule.json");

/// The member `key` of the fixture `text`, or the whole fixture without a key.
fn parsed(text: &str, key: Option<&str>) -> TestResult<Value> {
    let whole: Value = serde_json::from_str(text)?;
    match key {
        Some(name) => whole
            .get(name)
            .cloned()
            .ok_or_else(|| format!("the fixture has no {name}").into()),
        None => Ok(whole),
    }
}

/// A KN-1811 on `firmware` built by `change`.
async fn spawned<F>(firmware: Firmware, change: F) -> TestResult<Fixture>
where
    F: FnOnce(FakeRouterBuilder) -> FakeRouterBuilder,
{
    let builder = change(FakeRouter::builder(Profile::new(Model::Kn1811, firmware)?));
    Fixture::spawn_builder(builder, None).await
}

/// The `method path` of every request `fixture` received after the first `before`,
/// sign-in requests left out.
fn requests_after(fixture: &Fixture, before: usize) -> Vec<String> {
    fixture
        .handle()
        .request_log()
        .iter()
        .skip(before)
        .filter(|record| !record.path().starts_with("/auth"))
        .map(|record| format!("{} {}", record.method(), record.path()))
        .collect()
}

/// The serialized `country-code` of the radio `name` of `radios`.
fn country(radios: &impl Serialize, name: &str) -> TestResult<Value> {
    Ok(serde_json::to_value(radios)?
        .pointer(&format!("/{name}/country-code"))
        .cloned()
        .unwrap_or(Value::Null))
}

/// The error text, Debug text and decode path of an `UnreadableAnswer`.
fn unreadable<T>(outcome: kcc_domain::Result<T>) -> TestResult<(String, String)> {
    match outcome {
        Err(error @ DomainError::UnreadableAnswer(_)) => {
            let text = format!("{error} {error:?}");
            let DomainError::UnreadableAnswer(detail) = error else {
                return Err("matched above".into());
            };
            Ok((text, detail.path))
        }
        Err(other) => Err(format!("expected UnreadableAnswer, got {other:?}").into()),
        Ok(_) => Err("expected UnreadableAnswer, got rows".into()),
    }
}

/// Todo 23 D23r-2: each radio's country code comes from `show rc interface`
/// (`WifiMaster<N>.country-code.code`), where 5.1.10 reports it.
#[tokio::test]
async fn the_radio_country_code_comes_from_the_configuration() -> TestResult {
    for firmware in PROFILES {
        let shown = parsed(INTERFACES, None)?;
        let configured = parsed(RC_INTERFACES, Some("interface"))?;
        let fixture = spawned(firmware, |builder| {
            builder
                .show_fixture("interface", shown)
                .rc_fixture("/interface", configured)
        })
        .await?;

        let radios = wifi::read_radios(fixture.context()).await?;
        fixture.shutdown().await?;

        assert_eq!(
            country(&radios, "WifiMaster0")?,
            json!("ZZ"),
            "{firmware:?}"
        );
        assert_eq!(
            country(&radios, "WifiMaster1")?,
            json!("XX"),
            "{firmware:?}"
        );
    }
    Ok(())
}

/// Todo 23 D23r-2: where the configuration holds no code, the `country-code` that older
/// firmware reports in `show interface` still reads; where it holds one, it wins.
#[tokio::test]
async fn the_previous_country_code_still_reads_and_the_configuration_wins() -> TestResult {
    for firmware in PROFILES {
        let shown = json!({
            "WifiMaster0": {"id": "WifiMaster0", "type": "WifiMaster", "country-code": "DE"},
            "WifiMaster1": {"id": "WifiMaster1", "type": "WifiMaster", "country-code": "AT"}
        });
        let configured = json!({"WifiMaster1": {"country-code": {"code": "XX"}}});
        let fixture = spawned(firmware, |builder| {
            builder
                .show_fixture("interface", shown)
                .rc_fixture("/interface", configured)
        })
        .await?;

        let radios = wifi::read_radios(fixture.context()).await?;
        fixture.shutdown().await?;

        assert_eq!(
            country(&radios, "WifiMaster0")?,
            json!("DE"),
            "{firmware:?}"
        );
        assert_eq!(
            country(&radios, "WifiMaster1")?,
            json!("XX"),
            "{firmware:?}"
        );
    }
    Ok(())
}

/// Todo 23 D23r-2: the radios read asks `show interface` and the `interface`
/// configuration node, one request each.
#[tokio::test]
async fn the_radios_read_takes_one_configuration_request() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn(firmware).await?;
        let before = fixture.handle().request_log().len();

        let radios = wifi::read_radios(fixture.context()).await?;
        let requests = requests_after(&fixture, before);
        fixture.shutdown().await?;

        assert_eq!(radios.len(), 2, "{firmware:?}");
        let mut sorted = requests.clone();
        sorted.sort();
        assert_eq!(
            sorted,
            ["GET /rci/show/interface", "POST /rci/"],
            "{firmware:?}: {requests:?}"
        );
    }
    Ok(())
}

/// Todo 23 D23r-2: a country code of another shape fails the read with the path, never
/// the router's value, in the error and the log.
#[tokio::test]
async fn a_mistyped_country_code_is_unreadable_without_its_value() -> TestResult {
    let planted = "planted-code-7";
    for (index, firmware) in PROFILES.into_iter().enumerate() {
        let (captured, _guard) = log_capture::start();
        let configured = json!({"WifiMaster0": {"country-code": planted}});
        let (router, handle) = served(
            firmware,
            |builder| builder.rc_fixture("/interface", configured),
            &format!("d23r2-planted-{index}"),
        )
        .await?;

        let read = wifi::read_radios(&router).await;
        handle.shutdown().await?;

        let (text, path) = unreadable(read)?;
        assert_eq!(path, "$[0].country-code", "{firmware:?}");
        assert!(text.contains(&path), "{text}");
        assert!(!text.contains(planted), "{text}");
        let log = captured.text();
        assert!(log.contains("path=$[0].country-code"), "{log}");
        assert!(!log.contains(planted), "{log}");
    }
    Ok(())
}

/// Todo 23 D23r-2: a country-code write the router does not take fails its read-back,
/// even while the configuration still holds the previous code.
#[tokio::test]
async fn a_country_code_the_router_did_not_take_fails_its_read_back() -> TestResult {
    for firmware in PROFILES {
        let faults = FaultInjection::default()
            .silent_noop_path("parse")
            .rc_override(
                "/interface/WifiMaster0",
                json!({"country-code": {"code": "ZZ"}}),
            );
        let fixture = Fixture::spawn_with_faults(firmware, faults).await?;
        let name = ObjectName::try_from("WifiMaster0".to_owned())?;
        let operation = wifi::plan_country_code(fixture.context(), &name, "XX")?;
        let mut changes = fixture.changes().await?;
        let outcome = changes
            .apply_cli(wifi::change_request(&name, &operation)?)
            .await;
        drop(changes);
        fixture.shutdown().await?;

        match outcome {
            Err(WorkflowError::VerificationFailed { field }) => {
                assert_eq!(field, "interface country-code", "{firmware:?}");
            }
            other => {
                return Err(
                    format!("{firmware:?}: expected a failed read-back, got {other:?}").into(),
                );
            }
        }
    }
    Ok(())
}

/// Todo 23 D23r-3: a schedule's description comes from `show rc schedule`; 5.1.10's
/// `show schedule` has none.
#[tokio::test]
async fn the_schedule_description_comes_from_the_configuration() -> TestResult {
    for firmware in PROFILES {
        let shown = parsed(SCHEDULE, None)?;
        let configured = parsed(RC_SCHEDULE, Some("schedule"))?;
        let fixture = spawned(firmware, |builder| {
            builder
                .show_fixture("schedule", shown)
                .rc_fixture("/schedule", configured)
        })
        .await?;

        let rows = schedules::read_schedules(fixture.context()).await?;
        fixture.shutdown().await?;

        let described: Vec<_> = rows
            .iter()
            .map(|row| (row.name.as_deref(), row.description.as_deref()))
            .collect();
        assert_eq!(
            described,
            [(Some("schedule-1"), Some("Weekday hours"))],
            "{firmware:?}"
        );
        assert_eq!(
            serde_json::to_value(&rows)?.pointer("/0/description"),
            Some(&json!("Weekday hours"))
        );
    }
    Ok(())
}

/// Todo 23 D23r-3: a description inside `show schedule` (the previous shape) still reads
/// where the router has no schedule configuration node.
#[tokio::test]
async fn the_previous_schedule_description_still_reads() -> TestResult {
    for firmware in PROFILES {
        let shown = json!([{"name": "schedule-9", "description": "quiet", "active": true}]);
        let fixture = spawned(firmware, |builder| builder.show_fixture("schedule", shown)).await?;

        let rows = schedules::read_schedules(fixture.context()).await?;
        fixture.shutdown().await?;

        let described: Vec<_> = rows
            .iter()
            .map(|row| (row.name.as_deref(), row.description.as_deref()))
            .collect();
        assert_eq!(
            described,
            [(Some("schedule-9"), Some("quiet"))],
            "{firmware:?}"
        );
    }
    Ok(())
}

/// Todo 23 D23r-3: the schedules read asks `show schedule` and the `schedule`
/// configuration node, one request each.
#[tokio::test]
async fn the_schedules_read_takes_one_configuration_request() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn(firmware).await?;
        let before = fixture.handle().request_log().len();

        let rows = schedules::read_schedules(fixture.context()).await?;
        let requests = requests_after(&fixture, before);
        fixture.shutdown().await?;

        assert!(!rows.is_empty(), "{firmware:?}");
        let mut sorted = requests.clone();
        sorted.sort();
        assert_eq!(
            sorted,
            ["GET /rci/show/schedule", "POST /rci/"],
            "{firmware:?}: {requests:?}"
        );
    }
    Ok(())
}

/// Todo 23 D23r-3: a configured description of another kind fails the read with the
/// path, never the description or the schedule's name, in the error and the log.
#[tokio::test]
async fn a_mistyped_description_is_unreadable_without_its_value() -> TestResult {
    let planted = "planted-description-7";
    for (index, firmware) in PROFILES.into_iter().enumerate() {
        let (captured, _guard) = log_capture::start();
        let configured = json!({planted: {"description": {"text": planted}}});
        let (router, handle) = served(
            firmware,
            |builder| builder.rc_fixture("/schedule", configured),
            &format!("d23r3-planted-{index}"),
        )
        .await?;

        let read = schedules::read_schedules(&router).await;
        handle.shutdown().await?;

        let (text, path) = unreadable(read)?;
        assert_eq!(path, "$[0].description", "{firmware:?}");
        assert!(!text.contains(planted), "{text}");
        let log = captured.text();
        assert!(log.contains("path=$[0].description"), "{log}");
        assert!(!log.contains(planted), "{log}");
    }
    Ok(())
}
