//! Mesh-domain integration coverage.

#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    clippy::tests_outside_test_module,
    reason = "integration tests use assertions and a boxed error result"
)]

mod support;

use kcc_config::config_text::{Token, flatten, parse};
use kcc_domain::{DomainError, mesh, mesh::RebootError};
use kcc_rci::{RciBody, RciPath};
use kcc_testkit::{
    FakeRouter, FaultInjection,
    model::{Firmware, Model, Profile},
};
use serde_json::{Value, json};

use crate::support::{Fixture, PROFILES, TestResult};

/// The real-shape `show mws member` answer of a KN-1811 on 5.1.10, synthetic values.
const REAL_MEMBERS: &str =
    include_str!("../../kcc-testkit/fixtures/KN-1811/real-5.1.10/show-mws-member.json");

#[tokio::test]
async fn member_fixture_is_read_into_tolerant_model() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn(firmware).await?;

        let members = mesh::read_members(fixture.context()).await?;

        assert_eq!(members.len(), 1);
        assert_eq!(
            members.first().and_then(|member| member.id.as_deref()),
            Some("Extender0")
        );
        assert_eq!(members.first().and_then(|member| member.online), None);
        fixture.shutdown().await?;
    }
    Ok(())
}

#[tokio::test]
async fn unconfirmed_member_reboot_sends_no_request() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn(firmware).await?;
        let mut changes = fixture.changes().await?;
        let requests_before = fixture.handle().request_count();

        let result =
            mesh::reboot_member(&mut changes, fixture.context(), "Extender0", "wrong").await;

        assert!(matches!(result, Err(RebootError::ConfirmationMismatch)));
        assert_eq!(fixture.handle().request_count(), requests_before);
        drop(changes);
        fixture.shutdown().await?;
    }
    Ok(())
}

/// A candidate carrying `"` and `\` is sent as the line the configuration printer writes
/// for it, and parses back to the same one word.
#[tokio::test]
async fn candidate_with_quote_and_backslash_is_sent_as_the_printer_writes_it() -> TestResult {
    let fixture = Fixture::spawn(PROFILES[0]).await?;
    let candidate = r#"cand "1" \ x"#;
    let operation = mesh::plan_acquire(fixture.context(), candidate)?;
    let request = mesh::change_request(&operation)?;
    let line = request
        .commands
        .first()
        .ok_or("one command")?
        .expose_for_send()?;

    let parsed = flatten(&parse(&line)?);
    let [printed] = parsed.as_slice() else {
        return Err("one line".into());
    };
    assert_eq!(*line, printed.to_string());
    let words = ["mws", "acquire", candidate];
    assert_eq!(
        printed.tokens,
        words.map(|word| Token::Word(word.to_owned()))
    );
    fixture.shutdown().await?;
    Ok(())
}

/// A member id carrying a control character is refused as an invalid CLI token.
#[tokio::test]
async fn member_with_a_control_character_is_refused() -> TestResult {
    let fixture = Fixture::spawn(PROFILES[0]).await?;
    for member in ["tab\there", "line\nfeed"] {
        let operation = mesh::plan_update_check(fixture.context(), member)?;
        let refused = mesh::change_request(&operation);
        assert!(
            matches!(refused, Err(DomainError::InvalidCliToken)),
            "{member:?}: {refused:?}"
        );
    }
    fixture.shutdown().await?;
    Ok(())
}

#[tokio::test]
async fn ordinary_actions_are_catalog_validated() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn(firmware).await?;

        let acquire = mesh::plan_acquire(fixture.context(), "candidate-1")?;
        let check = mesh::plan_update_check(fixture.context(), "Extender0")?;
        let start = mesh::plan_update_start(fixture.context(), "Extender0")?;

        assert_eq!(
            acquire
                .requests
                .first()
                .map(|request| request.path.as_str()),
            Some("mws acquire")
        );
        assert_eq!(
            check.requests.first().map(|request| request.path.as_str()),
            Some("mws member update check")
        );
        assert_eq!(
            start.requests.first().map(|request| request.path.as_str()),
            Some("mws member update start")
        );
        fixture.shutdown().await?;
    }
    Ok(())
}

/// Todo 15: the captured member rows (`cid`, `known-host`, no `online`) decode.
///
/// Identifier, name, model, mode, address, firmware, clients and internet state are
/// read, and the JSON output keeps the router's other fields.
#[tokio::test]
async fn real_member_rows_decode_with_their_details() -> TestResult {
    let answer: Value = serde_json::from_str(REAL_MEMBERS)?;
    let fixture = Fixture::spawn_with_show(Firmware::V5_1, [("mws/member", answer)]).await?;

    let members = mesh::read_members(fixture.context()).await?;
    let rows = serde_json::to_value(&members)?;

    assert_eq!(members.len(), 2);
    let member = members.first().ok_or("first member")?;
    assert_eq!(member.model.as_deref(), Some("model-1"));
    assert_eq!(member.mode.as_deref(), Some("extender"));
    assert_eq!(member.ip.as_deref(), Some("192.0.2.21"));
    assert_eq!(member.fw.as_deref(), Some("5.1.10"));
    assert_eq!(member.associations, Some(3));
    assert_eq!(member.internet_available, Some(true));
    assert_eq!(
        members.get(1).and_then(|second| second.internet_available),
        Some(false)
    );
    let first = |pointer: &str| rows.pointer(&format!("/0{pointer}")).cloned();
    assert_eq!(
        first("/id"),
        Some(json!("00000000-0000-0000-0000-000000000001"))
    );
    assert_eq!(first("/name"), Some(json!("host-1")));
    assert_eq!(first("/model"), Some(json!("model-1")));
    assert_eq!(first("/mode"), Some(json!("extender")));
    assert_eq!(first("/ip"), Some(json!("192.0.2.21")));
    assert_eq!(first("/fw"), Some(json!("5.1.10")));
    assert_eq!(first("/associations"), Some(json!(3_u32)));
    assert_eq!(first("/internet-available"), Some(json!(true)));
    assert_eq!(rows.pointer("/1/internet-available"), Some(&json!(false)));
    assert_eq!(first("/online"), Some(Value::Null));
    assert_eq!(first("/hw_id"), Some(json!("model-1")));
    fixture.shutdown().await?;
    Ok(())
}

/// Todo 15: a member without a name is named by its model.
#[tokio::test]
async fn a_member_without_a_name_is_named_by_its_model() -> TestResult {
    let answer = json!([{"cid": "member-9", "model": "model-9"}]);
    let fixture = Fixture::spawn_with_show(Firmware::V5_1, [("mws/member", answer)]).await?;

    let members = mesh::read_members(fixture.context()).await?;
    let rows = serde_json::to_value(&members)?;

    assert_eq!(rows.pointer("/0/name"), Some(&json!("model-9")));
    fixture.shutdown().await?;
    Ok(())
}

/// Todo 15: a router without extenders answers `show mws member` with `{}`: no members.
#[tokio::test]
async fn no_extenders_answered_as_an_empty_object_is_no_members() -> TestResult {
    let fixture = Fixture::spawn_with_show(Firmware::V5_1, [("mws/member", json!({}))]).await?;

    let members = mesh::read_members(fixture.context()).await?;

    assert!(members.is_empty(), "{members:?}");
    fixture.shutdown().await?;
    Ok(())
}

/// Todo 15: associations read as `{}`, a bare list or an object holding one list.
///
/// `{}` is the captured answer without any; an object of two lists is unreadable.
#[tokio::test]
async fn associations_accept_none_a_list_and_one_enveloped_list() -> TestResult {
    let row = json!({"member": "member-1", "mac": "02:00:00:00:15:11"});
    for (answer, count) in [
        (json!({}), 0_usize),
        (json!([row.clone()]), 1),
        (json!({"station": [row.clone(), row.clone()]}), 2),
    ] {
        let fixture =
            Fixture::spawn_with_show(Firmware::V5_1, [("mws/associations", answer)]).await?;
        let rows = mesh::read_associations(fixture.context()).await?;
        assert_eq!(rows.len(), count);
        fixture.shutdown().await?;
    }
    let two = json!({"station": [row.clone()], "other": [row]});
    let fixture = Fixture::spawn_with_show(Firmware::V5_1, [("mws/associations", two)]).await?;
    let refused = mesh::read_associations(fixture.context()).await;
    assert!(
        matches!(refused, Err(DomainError::UnreadableAnswer(_))),
        "{refused:?}"
    );
    fixture.shutdown().await?;
    Ok(())
}

/// The raw answer of `show mws <resource>`.
async fn raw(fixture: &Fixture, resource: &str) -> TestResult<Value> {
    let path = RciPath::from_segments(["show", "mws", resource])?;
    let RciBody::Json(response) = fixture.context().client.show(&path, &()).await? else {
        return Err(format!("show mws {resource}: not a JSON answer").into());
    };
    Ok(response.value)
}

/// Applies `mws acquire <candidate>` and returns whether it was verified and left unsaved.
async fn acquire(fixture: &Fixture, candidate: &str) -> TestResult<bool> {
    let request = mesh::change_request(&mesh::plan_acquire(fixture.context(), candidate)?)?;
    let mut changes = fixture.changes().await?;
    let unsaved = changes.apply_cli(request).await?.unsaved;
    drop(changes);
    Ok(unsaved)
}

/// Todo 15: the router lists an acquired member in the captured shape (`cid`, no `id`,
/// no `online`), and the acquire read-back accepts it.
#[tokio::test]
async fn an_acquired_member_in_the_captured_shape_passes_the_read_back() -> TestResult {
    let fixture = Fixture::spawn(Firmware::V5_1).await?;
    let candidate = "candidate-15";

    assert!(acquire(&fixture, candidate).await?, "reported unsaved");

    let members = raw(&fixture, "member").await?;
    let row = members
        .as_array()
        .and_then(|rows| {
            rows.iter()
                .find(|row| row.get("cid") == Some(&json!(candidate)))
        })
        .ok_or("the acquired row")?;
    assert_eq!(row.get("id"), None, "{row}");
    assert_eq!(row.get("online"), None, "{row}");
    fixture.shutdown().await?;
    Ok(())
}

/// Todo 15: a router that lists the acquired candidate under `id` still passes the
/// acquire read-back.
#[tokio::test]
async fn an_acquired_member_listed_by_id_still_passes_the_read_back() -> TestResult {
    let candidate = "candidate-16";
    let builder = FakeRouter::builder(Profile::new(Model::Kn1811, Firmware::V5_1)?)
        .show_fixture("mws/member", json!([{"id": candidate, "online": true}]))
        .faults(FaultInjection::default().silent_noop_path("parse"));
    let fixture = Fixture::spawn_builder(builder, None).await?;

    assert!(acquire(&fixture, candidate).await?, "reported unsaved");
    fixture.shutdown().await?;
    Ok(())
}

/// Todo 15: on every model and firmware line the default fake answers
/// `show mws associations` with `{}` and lists its members with the captured keys.
#[tokio::test]
async fn default_fake_answers_the_captured_mesh_shapes_on_every_profile() -> TestResult {
    for model in Model::ALL {
        for firmware in model.firmware_lines() {
            let label = format!("{model} {firmware:?}");
            let builder = FakeRouter::builder(Profile::new(model, *firmware)?);
            let fixture = Fixture::spawn_builder(builder, None).await?;

            assert_eq!(raw(&fixture, "associations").await?, json!({}), "{label}");
            let associations = mesh::read_associations(fixture.context()).await?;
            assert!(associations.is_empty(), "{label}: {associations:?}");
            let members = raw(&fixture, "member").await?;
            let rows = members
                .as_array()
                .filter(|rows| !rows.is_empty())
                .ok_or_else(|| format!("{label}: member rows in {members}"))?;
            for row in rows {
                assert!(row.get("cid").is_some(), "{label}: {row}");
                assert!(
                    row.get("known-host").is_some() || row.get("model").is_some(),
                    "{label}: {row}"
                );
                assert_eq!(row.get("id"), None, "{label}: {row}");
                assert_eq!(row.get("online"), None, "{label}: {row}");
            }
            fixture.shutdown().await?;
        }
    }
    Ok(())
}
