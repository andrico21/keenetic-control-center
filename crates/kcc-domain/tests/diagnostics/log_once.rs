//! The router log read: one `show log` request with `once: true`, its answer unchanged.

use core::error::Error;

use kcc_domain::diagnostics;
use kcc_rci::OutboundPolicy;
use kcc_testkit::{
    FakeRouter,
    model::{Firmware, Model, Profile},
};
use serde_json::{Map, Value, json};

use crate::{Endpoint, connect, support::PROFILES};

/// The committed real-shape fixture of the captured one-shot log answer.
const REAL_LOG: &str =
    include_str!("../../../kcc-testkit/fixtures/KN-1811/real-5.1.10/show-log.json");

/// Todo 21: `read_log` returns the one-shot answer unchanged, never a stream.
///
/// One `show log` POST with `once: true`; the text is byte for byte the JSON the fake
/// serves for the captured record shape.
#[tokio::test]
async fn read_log_returns_the_one_shot_answer_byte_for_byte() -> Result<(), Box<dyn Error>> {
    let served = serde_json::to_string(&serde_json::from_str::<Value>(REAL_LOG)?)?;
    for firmware in PROFILES {
        let profile = Profile::new(Model::Kn1811, firmware)?;
        let (address, handle) = FakeRouter::builder(profile)
            .build()?
            .serve(([127, 0, 0, 1], 0).into())
            .await?;
        let outbound = OutboundPolicy::default().with_loopback(true);
        let client = connect(&Endpoint { address, outbound }).await?;

        let text = diagnostics::read_log(&client, 200).await?;
        let streams = handle.log_streams();
        handle.shutdown().await?;

        assert_eq!(text, served, "{firmware:?}");
        assert_eq!(streams, 0, "{firmware:?}: no stream started");
    }
    Ok(())
}

/// Todo 21: `max-lines` reaches the router: `read_log(_, 2)` answers exactly the two
/// newest records of the fixture.
#[tokio::test]
async fn read_log_asks_for_max_lines_records() -> Result<(), Box<dyn Error>> {
    let fixture = serde_json::from_str::<Value>(REAL_LOG)?;
    let newest: Value = ["10", "11"]
        .into_iter()
        .map(|id| {
            fixture
                .pointer(&format!("/log/{id}"))
                .map(|record| (id.to_owned(), record.clone()))
        })
        .collect::<Option<Map<_, _>>>()
        .ok_or("fixture records")?
        .into();
    let profile = Profile::new(Model::Kn1811, Firmware::V5_1)?;
    let (address, handle) = FakeRouter::builder(profile)
        .build()?
        .serve(([127, 0, 0, 1], 0).into())
        .await?;
    let outbound = OutboundPolicy::default().with_loopback(true);
    let client = connect(&Endpoint { address, outbound }).await?;

    let text = diagnostics::read_log(&client, 2).await?;
    handle.shutdown().await?;

    assert_eq!(
        serde_json::from_str::<Value>(&text)?,
        json!({ "log": newest })
    );
    Ok(())
}
