//! System reads of the answers a real router gives: `show schedule` keyed by schedule name,
//! `show ndns` with `booked` as text, and `show rc user` and `show rc service` keyed by
//! account and service name. Error paths carry row indices, never the names.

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
use core::str::FromStr as _;

use kcc_catalog::Catalog;
use kcc_domain::{
    DomainError, RouterCtx, keendns, router_users,
    schedules::{self, ActionTime, ScheduleAction},
    services, vpn_servers,
};
use kcc_rci::{
    RciClient, RciClientOptions, RouterUrl, auth::Credentials, outbound::OutboundPolicy,
};
use kcc_testkit::{
    DEFAULT_LOGIN, DEFAULT_PASSWORD, FakeRouter, FakeRouterBuilder, Handle, log_capture,
    model::{Firmware, Model, Profile},
};
use secrecy::SecretString;
use serde_json::{Value, json};

use crate::support::{Fixture, PROFILES, TestResult};

/// The real-shape `show schedule` fixture.
const SCHEDULE: &str =
    include_str!("../../kcc-testkit/fixtures/KN-1811/real-5.1.10/show-schedule.json");

/// The real-shape `show ndns` fixture.
const NDNS: &str = include_str!("../../kcc-testkit/fixtures/KN-1811/real-5.1.10/show-ndns.json");

/// The real-shape `show rc user` fixture.
const USERS: &str =
    include_str!("../../kcc-testkit/fixtures/KN-1811/real-5.1.10/show-rc-user.json");

/// The real-shape `show rc service` fixture.
const SERVICES: &str =
    include_str!("../../kcc-testkit/fixtures/KN-1811/real-5.1.10/show-rc-service.json");

/// A KN-1811 on `firmware` with `change` applied to its builder; the client logs as
/// `log_id`, so the decode warning of each test is its own.
async fn served<F>(firmware: Firmware, change: F, log_id: &str) -> TestResult<(RouterCtx, Handle)>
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

/// The member `key` of the fixture `text`.
fn member(text: &str, key: &str) -> TestResult<Value> {
    let parsed: Value = serde_json::from_str(text)?;
    parsed
        .get(key)
        .cloned()
        .ok_or_else(|| format!("the fixture has no {key}").into())
}

/// The error text and decode path of an `UnreadableAnswer`.
fn unreadable<T>(outcome: kcc_domain::Result<T>) -> TestResult<(String, String)> {
    match outcome {
        Err(error @ DomainError::UnreadableAnswer(_)) => {
            let text = error.to_string();
            let DomainError::UnreadableAnswer(detail) = error else {
                return Err("matched above".into());
            };
            Ok((text, detail.path))
        }
        Err(other) => Err(format!("expected UnreadableAnswer, got {other:?}").into()),
        Ok(_) => Err("expected UnreadableAnswer, got rows".into()),
    }
}

/// Todo 20: the captured `show schedule`, an object keyed by schedule name, gives one row
/// per schedule named by its key, with the router's action rows kept.
#[tokio::test]
async fn the_captured_schedules_decode_by_name() -> TestResult {
    for firmware in PROFILES {
        let answer: Value = serde_json::from_str(SCHEDULE)?;
        let (router, handle) = served(
            firmware,
            |builder| builder.show_fixture("schedule", answer),
            "t20-schedules",
        )
        .await?;

        let read = schedules::read_schedules(&router).await;
        handle.shutdown().await?;
        let rows = read?;

        assert_eq!(
            rows.iter()
                .map(|row| row.name.as_deref())
                .collect::<Vec<_>>(),
            [Some("schedule-1")]
        );
        let actions = rows
            .first()
            .and_then(|row| row.extra.get("action"))
            .and_then(Value::as_array)
            .ok_or("the action rows")?;
        assert_eq!(actions.len(), 3);
        assert_eq!(
            actions.first().and_then(|action| action.get("type")),
            Some(&json!("start"))
        );
    }
    Ok(())
}

/// Todo 20: the captured `show ndns` reads `booked` from its text (a non-empty name is
/// booked, an empty one is not) and gives the new `domain` and `updated` fields.
#[tokio::test]
async fn the_captured_keendns_status_reads_booked_text_domain_and_updated() -> TestResult {
    for firmware in PROFILES {
        let captured: Value = serde_json::from_str(NDNS)?;
        let mut unbooked = captured.clone();
        if let Some(fields) = unbooked.as_object_mut() {
            drop(fields.insert("booked".to_owned(), json!("")));
        }
        for (answer, booked) in [(captured, true), (unbooked, false)] {
            let (router, handle) = served(
                firmware,
                |builder| builder.show_fixture("ndns", answer),
                "t20-ndns",
            )
            .await?;

            let read = keendns::read_status(&router).await;
            handle.shutdown().await?;
            let status = read?;

            assert_eq!(status.booked, Some(booked));
            assert_eq!(status.name.as_deref(), Some("host-1"));
            assert_eq!(status.domain.as_deref(), Some("example.invalid"));
            assert_eq!(status.updated, Some(true));
            let shown = serde_json::to_value(&status)?;
            assert_eq!(shown.get("domain"), Some(&json!("example.invalid")));
            assert_eq!(shown.get("updated"), Some(&json!(true)));
            assert_eq!(shown.get("booked"), Some(&json!(booked)));
        }
    }
    Ok(())
}

/// Todo 20: a `booked` flag of the previous shape still reads.
#[tokio::test]
async fn a_boolean_booked_flag_still_reads() -> TestResult {
    for firmware in PROFILES {
        let answer = json!({"name": "host-1.example.invalid", "booked": true});
        let (router, handle) = served(
            firmware,
            |builder| builder.show_fixture("ndns", answer),
            "t20-ndns-bool",
        )
        .await?;

        let read = keendns::read_status(&router).await;
        handle.shutdown().await?;
        let status = read?;

        assert_eq!(status.booked, Some(true));
        assert_eq!(status.domain, None);
    }
    Ok(())
}

/// Todo 20: the captured `show rc user`, keyed by login name, gives one account per key
/// with its tags, and no password material.
#[tokio::test]
async fn the_captured_router_users_decode_by_name() -> TestResult {
    for firmware in PROFILES {
        let users = member(USERS, "user")?;
        let (router, handle) = served(
            firmware,
            |builder| builder.rc_fixture("/user", users),
            "t20-users",
        )
        .await?;

        let read = router_users::read_users(&router).await;
        handle.shutdown().await?;
        let accounts = read?;

        assert_eq!(
            accounts
                .iter()
                .map(|account| account.name.as_deref())
                .collect::<Vec<_>>(),
            ["user-1", "user-2", "user-3", "user-4", "user-5"].map(Some)
        );
        assert_eq!(
            accounts.first().map(|account| account.tags.clone()),
            Some(
                ["cli", "http", "readonly", "opt", "ftp"]
                    .map(str::to_owned)
                    .to_vec()
            )
        );
        let shown = serde_json::to_string(&accounts)?;
        assert!(
            !shown.contains("password") && !shown.contains("hash"),
            "{shown}"
        );
    }
    Ok(())
}

/// Todo 20: the captured `show rc service`, an object of service name to `true`, gives
/// one enabled service per key.
#[tokio::test]
async fn the_captured_services_decode_by_name() -> TestResult {
    for firmware in PROFILES {
        let configured = member(SERVICES, "service")?;
        let (router, handle) = served(
            firmware,
            |builder| builder.rc_fixture("/service", configured),
            "t20-services",
        )
        .await?;

        let read = services::read_services(&router).await;
        handle.shutdown().await?;
        let rows = read?;

        assert_eq!(rows.len(), 13);
        assert!(rows.iter().all(|row| row.enabled == Some(true)));
        let names: Vec<_> = rows.iter().filter_map(|row| row.name.as_deref()).collect();
        assert_eq!(names.first(), Some(&"dhcp"));
        assert!(names.contains(&"sstp-server"), "{names:?}");
    }
    Ok(())
}

/// Todo 20: the previous list shapes of the three keyed reads still decode.
#[tokio::test]
async fn the_previous_list_shapes_still_decode() -> TestResult {
    for firmware in PROFILES {
        let (router, handle) = served(
            firmware,
            |builder| {
                builder
                    .show_fixture("schedule", json!([{"name": "schedule-9", "active": true}]))
                    .rc_fixture("/user", json!([{"name": "user-9", "tag": ["cli"]}]))
                    .rc_fixture("/service", json!([{"name": "ssh", "enabled": true}]))
            },
            "t20-previous",
        )
        .await?;

        let schedules = schedules::read_schedules(&router).await;
        let users = router_users::read_users(&router).await;
        let services = services::read_services(&router).await;
        handle.shutdown().await?;

        let schedule = schedules?;
        assert_eq!(
            schedule
                .first()
                .map(|row| (row.name.as_deref(), row.active)),
            Some((Some("schedule-9"), Some(true)))
        );
        let user = users?;
        assert_eq!(
            user.first()
                .map(|row| (row.name.as_deref(), row.tags.clone())),
            Some((Some("user-9"), vec!["cli".to_owned()]))
        );
        let service = services?;
        assert_eq!(
            service
                .first()
                .map(|row| (row.name.as_deref(), row.enabled)),
            Some((Some("ssh"), Some(true)))
        );
    }
    Ok(())
}

/// Asserts that neither `text` nor the captured `log` holds `planted`, and that the log
/// has the decode warning for `path` (so the check is not vacuous).
fn assert_unnamed(planted: &str, path: &str, text: &str, log: &str) {
    assert!(text.contains(path), "{text}");
    assert!(!text.contains(planted), "{text}");
    assert!(log.contains(&format!("path={path}")), "{log}");
    assert!(!log.contains(planted), "{log}");
}

/// Todo 20: a mistyped account names `$.user[0].tag`, never the account's name, in the
/// error and in the log.
#[tokio::test]
async fn a_mistyped_account_is_unreadable_without_its_name() -> TestResult {
    let planted = "planted-user-7";
    for (index, firmware) in PROFILES.into_iter().enumerate() {
        let (captured, _guard) = log_capture::start();
        let (router, handle) = served(
            firmware,
            |builder| builder.rc_fixture("/user", json!({planted: {"tag": 7_i32}})),
            &format!("t20-planted-user-{index}"),
        )
        .await?;

        let read = router_users::read_users(&router).await;
        handle.shutdown().await?;

        let (text, path) = unreadable(read)?;
        assert_eq!(path, "$.user[0].tag");
        assert_unnamed(planted, &path, &text, &captured.text());
    }
    Ok(())
}

/// Todo 20: a mistyped schedule names `$[0].description`, never the schedule's name, in
/// the error and in the log.
#[tokio::test]
async fn a_mistyped_schedule_is_unreadable_without_its_name() -> TestResult {
    let planted = "planted-schedule-7";
    for (index, firmware) in PROFILES.into_iter().enumerate() {
        let (captured, _guard) = log_capture::start();
        let (router, handle) = served(
            firmware,
            |builder| builder.show_fixture("schedule", json!({planted: {"description": 7_i32}})),
            &format!("t20-planted-schedule-{index}"),
        )
        .await?;

        let read = schedules::read_schedules(&router).await;
        handle.shutdown().await?;

        let (text, path) = unreadable(read)?;
        assert_eq!(path, "$[0].description");
        assert_unnamed(planted, &path, &text, &captured.text());
    }
    Ok(())
}

/// Todo 20: a service whose value is not a boolean names `$.service[0].enabled`, never the
/// service's name, in the error and in the log.
#[tokio::test]
async fn a_mistyped_service_is_unreadable_without_its_name() -> TestResult {
    let planted = "planted-service-7";
    for (index, firmware) in PROFILES.into_iter().enumerate() {
        let (captured, _guard) = log_capture::start();
        let (router, handle) = served(
            firmware,
            |builder| builder.rc_fixture("/service", json!({planted: 7_i32})),
            &format!("t20-planted-service-{index}"),
        )
        .await?;

        let read = services::read_services(&router).await;
        handle.shutdown().await?;

        let (text, path) = unreadable(read)?;
        assert_eq!(path, "$.service[0].enabled");
        assert_unnamed(planted, &path, &text, &captured.text());
    }
    Ok(())
}

/// Todo 20: schedule writes are verified on the assumed configuration shape.
///
/// A schedule created with a description and an action is checked in the router's
/// `show rc schedule`, an object keyed by schedule name whose action rows hold their
/// numbers as text (assumed: the capture has no such item), and the schedule reads back
/// from `show schedule`.
#[tokio::test]
async fn schedule_writes_verify_on_the_assumed_configuration_shape() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn(firmware).await?;
        let router = fixture.context();
        let operations = [
            schedules::plan_create(router, "night")?,
            schedules::plan_description(router, "night", "quiet")?,
            schedules::plan_action(
                router,
                "night",
                ActionTime::new(ScheduleAction::Start, 30, 7, 1),
            )?,
        ];
        for operation in &operations {
            let mut changes = fixture.changes().await?;
            drop(
                changes
                    .apply_cli(schedules::change_request(operation)?)
                    .await?,
            );
        }
        let configured = router.client.show_rc(json!({"schedule": {}})).await?;
        let rows = schedules::read_schedules(router).await?;
        fixture.shutdown().await?;

        assert_eq!(
            configured.configuration_tree().pointer("/schedule/night"),
            Some(&json!({"description": "quiet", "action": [
                {"action": "start", "min": "30", "hour": "7", "dow": "1"}
            ]}))
        );
        assert!(
            rows.iter().any(|row| row.name.as_deref() == Some("night")),
            "{rows:?}"
        );
    }
    Ok(())
}

/// Todo 20: the VPN server read takes its service states from the captured `show rc
/// service` object too.
#[tokio::test]
async fn vpn_server_services_read_the_captured_service_object() -> TestResult {
    for firmware in PROFILES {
        let configured = member(SERVICES, "service")?;
        let (router, handle) = served(
            firmware,
            |builder| builder.rc_fixture("/service", configured),
            "t20-vpn-services",
        )
        .await?;

        let read = vpn_servers::read_servers(&router).await;
        handle.shutdown().await?;
        let status = read?;

        let sstp = status
            .services
            .iter()
            .find(|service| service.name.as_deref() == Some("sstp-server"))
            .ok_or("the SSTP server service")?;
        assert_eq!(sstp.enabled, Some(true));
        assert_eq!(status.services.len(), 13);
    }
    Ok(())
}
