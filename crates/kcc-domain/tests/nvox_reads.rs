//! What kcc reads of the telephony node: the configuration in the real shape (a credential only
//! as present), the service's state without its identifiers, and the private tables one bounded
//! page at a time with nothing of a row in a log or a `Debug`.

#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    clippy::tests_outside_test_module,
    reason = "integration tests use assertions and a boxed error result"
)]

mod support;

use kcc_domain::{
    DomainError,
    nvox::{
        self,
        configured::Held,
        rows::{MAX_PAGE, Page},
        scope::Scope,
        spec::find,
    },
};
use kcc_testkit::{
    FakeRouter,
    leak::contains_secret,
    model::{Firmware, Model, Profile},
};
use serde_json::{Value, json};

use crate::support::{Fixture, PROFILES, TestResult, TraceCapture};

/// The real-shape fixture of `show rc nvox`.
const CONFIGURATION: &str =
    include_str!("../../kcc-testkit/fixtures/KN-1811/real-5.1.10/show-rc-nvox.json");

/// The real-shape fixture of `show nvox status`.
const STATUS: &str =
    include_str!("../../kcc-testkit/fixtures/KN-1811/real-5.1.10/show-nvox-status.json");

/// The real-shape fixture of `show nvox info`.
const INFO: &str =
    include_str!("../../kcc-testkit/fixtures/KN-1811/real-5.1.10/show-nvox-info.json");

/// A KN-1811 on 5.1 that answers `show rc nvox` with the real-shape fixture.
async fn real_shaped() -> TestResult<Fixture> {
    let node: Value = serde_json::from_str(CONFIGURATION)?;
    let builder = FakeRouter::builder(Profile::new(Model::Kn1811, Firmware::V5_1)?)
        .rc_fixture("/nvox", node.get("nvox").cloned().ok_or("an nvox node")?)
        .show_fixture("nvox/status", serde_json::from_str(STATUS)?)
        .show_fixture("nvox/info", serde_json::from_str(INFO)?);
    Fixture::spawn_builder(builder, None).await
}

/// The configuration decodes in the real shape.
///
/// Options by key for the node, for each SIP line, phone port and handset, and a credential only as set: the planted marker of the fixture's
/// password and PIN is nowhere in what is read.
#[tokio::test]
async fn the_configuration_reads_in_the_real_shape_and_keeps_no_credential() -> TestResult {
    let fixture = real_shaped().await?;

    let read = nvox::read_configuration(fixture.context()).await?;

    let line = read.item(Scope::Sip, "line-1").ok_or("a SIP line")?;
    let option = |key: &str| find(key).ok_or("an option of the table");
    assert_eq!(read.lines.len(), 2);
    assert_eq!(
        read.held(option("sip.login")?, Some(line)),
        Some(&Held::Values(vec!["user-1".to_owned()]))
    );
    assert_eq!(
        read.held(option("sip.password")?, Some(line)),
        Some(&Held::Flag(true))
    );
    assert_eq!(
        read.held(option("dect-base.pin")?, None),
        Some(&Held::Flag(true))
    );
    assert!(
        matches!(read.held(option("sip.codec")?, Some(line)), Some(Held::Rows(rows)) if rows.len() == 3)
    );
    assert_eq!(
        read.held(option("sip.reg-timeout")?, Some(line)),
        Some(&Held::Values(vec!["5".to_owned()]))
    );
    assert_eq!(
        read.ports
            .iter()
            .map(|port| port.id.as_str())
            .collect::<Vec<_>>(),
        ["1", "2"]
    );
    assert_eq!(
        read.handsets.first().map(|row| row.id.as_str()),
        Some("0000000001")
    );
    assert!(
        matches!(
            read.held(option("station.call-history.length")?, None),
            Some(Held::Values(_))
        ),
        "{read:?}"
    );
    let shown = [serde_json::to_string(&read)?, format!("{read:?}")].concat();
    assert!(
        !contains_secret(&shown, "marker-1"),
        "no credential is kept"
    );
    fixture.shutdown().await?;
    Ok(())
}

/// A router that has no telephony configuration answers "not found" for the node, which reads as
/// an empty configuration.
#[tokio::test]
async fn a_router_without_telephony_reads_as_empty() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn(firmware).await?;

        let read = nvox::read_configuration(fixture.context()).await?;

        assert!(read.lines.is_empty() && read.ports.is_empty() && read.handsets.is_empty());
        assert!(read.settings.is_empty(), "{firmware:?}");
        fixture.shutdown().await?;
    }
    Ok(())
}

/// A table the router answers "not found" for reads as an empty page.
///
/// The history of a router that kept no call and a phone book it never held are not a failure of
/// the page that shows them; a firmware whose catalog has no such table refuses the read before it asks.
#[tokio::test]
async fn a_table_the_router_does_not_hold_reads_as_an_empty_page() -> TestResult {
    let fixture = Fixture::spawn(Firmware::V5_1).await?;
    let calls = nvox::read_calls(fixture.context(), Page::default()).await?;
    let contacts = nvox::read_contacts(fixture.context(), Page::new(25, 25)).await?;
    assert!(calls.rows.is_empty() && !calls.more);
    assert!(contacts.rows.is_empty() && !contacts.more);
    assert_eq!(contacts.offset, 25);
    fixture.shutdown().await?;

    let older = Fixture::spawn(Firmware::V4_3).await?;
    let refused = nvox::read_calls(older.context(), Page::default()).await;
    assert!(
        matches!(refused, Err(DomainError::Validation { issues: _ })),
        "{refused:?}"
    );
    older.shutdown().await
}

/// A router that has just lost its last telephony line may answer the node as an empty object or
/// `null` instead of "not found": each reads as an empty configuration.
#[tokio::test]
async fn an_emptied_node_reads_as_empty_in_every_form() -> TestResult {
    for node in [
        json!({}),
        Value::Null,
        json!({"sip": {}}),
        json!({"sip": null, "fxs": {"port": {}}}),
    ] {
        let builder = FakeRouter::builder(Profile::new(Model::Kn1811, Firmware::V5_1)?)
            .rc_fixture("/nvox", node.clone());
        let fixture = Fixture::spawn_builder(builder, None).await?;

        let read = nvox::read_configuration(fixture.context()).await?;

        assert!(
            read.lines.is_empty() && read.ports.is_empty() && read.settings.is_empty(),
            "{node}: {read:?}"
        );
        fixture.shutdown().await?;
    }
    Ok(())
}

/// The service's state keeps versions and states and no identifier of the device.
#[tokio::test]
async fn the_live_state_keeps_no_identifier() -> TestResult {
    let fixture = real_shaped().await?;

    let live = nvox::read_live(fixture.context()).await?;

    assert!(live.available);
    assert_eq!(live.state.as_deref(), Some("DECT service is running"));
    assert!(live.info.contains_key("sip_status"));
    for identifier in ["tel_serial", "dect_rfpi", "dect_manic"] {
        assert!(!live.info.contains_key(identifier), "{identifier}");
    }
    fixture.shutdown().await?;

    let old = Fixture::spawn(Firmware::V4_3).await?;
    let none = nvox::read_live(old.context()).await?;
    assert!(!none.available, "a firmware without the read lists none");
    old.shutdown().await?;
    Ok(())
}

/// A table of a hundred and fifty rows is read as one page of at most [`MAX_PAGE`], whatever the
/// size asked for; the request carries the page, and no number or name of a row reaches a log or
/// a `Debug`.
#[tokio::test]
async fn a_private_table_is_read_one_bounded_page_at_a_time() -> TestResult {
    let trace = TraceCapture::install();
    let rows: Vec<Value> = (0_u32..150)
        .map(|index| json!({"number": format!("planted-number-{index}"), "name": "planted-name", "type": "in"}))
        .collect();
    let builder = FakeRouter::builder(Profile::new(Model::Kn1811, Firmware::V5_1)?)
        .show_fixture("nvox/call-history", json!({"call": rows}))
        .show_fixture(
            "nvox/phonebook",
            json!([{"name": "planted-name", "number": "planted-number"}]),
        );
    let fixture = Fixture::spawn_builder(builder, None).await?;

    let page = nvox::read_calls(fixture.context(), Page::new(0, 5000)).await?;
    let small = nvox::read_calls(fixture.context(), Page::new(2, 3)).await?;
    let contacts = nvox::read_contacts(fixture.context(), Page::default()).await?;

    assert_eq!(page.rows.len(), MAX_PAGE);
    assert!(page.more);
    assert_eq!(small.rows.len(), 3);
    assert_eq!(contacts.rows.len(), 1);
    let queries: Vec<Vec<(String, String)>> = fixture
        .handle()
        .request_log()
        .iter()
        .filter(|record| record.path() == "/rci/show/nvox/call-history")
        .map(|record| record.query().to_vec())
        .collect();
    assert!(
        queries.iter().any(|query| query
            .iter()
            .any(|(name, value)| name == "count" && value == "100")),
        "{queries:?}"
    );
    let shown = format!("{page:?} {small:?} {contacts:?}");
    assert!(!shown.contains("planted-"), "a row prints no member");
    assert!(
        !trace
            .text()
            .map_err(|error| error.to_string())?
            .contains("planted-")
    );
    fixture.shutdown().await?;
    Ok(())
}

/// A hostile row keeps at most sixteen members and clips each text member to a hundred and
/// twenty-eight characters.
#[tokio::test]
async fn a_row_is_kept_to_sixteen_members_of_at_most_128_characters() -> TestResult {
    let mut members = serde_json::Map::new();
    for index in 0_u32..40 {
        drop(members.insert(format!("member-{index:02}"), json!("y".repeat(1000))));
    }
    let builder = FakeRouter::builder(Profile::new(Model::Kn1811, Firmware::V5_1)?)
        .show_fixture("nvox/call-history", json!({"call": [members]}));
    let fixture = Fixture::spawn_builder(builder, None).await?;

    let page = nvox::read_calls(fixture.context(), Page::default()).await?;
    fixture.shutdown().await?;

    let row = page.rows.first().ok_or("a row")?;
    assert_eq!(row.members.len(), 16);
    assert!(
        row.members.values().all(|text| text.chars().count() == 128),
        "{:?}",
        row.members.values().map(String::len).collect::<Vec<_>>()
    );
    Ok(())
}
