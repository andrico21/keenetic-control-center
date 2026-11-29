//! `components preview` sizes in either JSON kind: KN-1811 on 5.1.10 answers kcc's preview
//! with the size as a number, while an earlier capture held it as decimal text. Both read;
//! every other answer kcc does not understand is still refused.

#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    clippy::tests_outside_test_module,
    reason = "integration tests use assertions and a boxed error result"
)]

mod support;

use kcc_domain::{DomainError, components};
use kcc_testkit::{
    FakeRouter,
    model::{Firmware, Model, Profile},
};
use serde_json::{Value, json};

use crate::support::{Fixture, PROFILES, TestResult};

/// A KN-1811 fake on `firmware` whose `components preview` answers `answer`.
async fn previewing(firmware: Firmware, answer: Value) -> TestResult<Fixture> {
    Fixture::spawn_builder(
        FakeRouter::builder(Profile::new(Model::Kn1811, firmware)?)
            .continued_fixture("components/preview", vec![answer]),
        None,
    )
    .await
}

/// Todo 23: a preview whose size is a number (the kind the router sends kcc) or decimal
/// text (the kind the capture held) reads as nothing staged, or as its staged lists.
#[tokio::test]
async fn a_size_in_either_kind_reads() -> TestResult {
    for firmware in PROFILES {
        for (answer, install) in [
            (json!({"preview": {"size": 16_000_000_u64}}), Vec::new()),
            (json!({"preview": {"size": "16000000"}}), Vec::new()),
            (json!({"preview": {"size": 0_u8}}), Vec::new()),
            (
                json!({"preview": {"size": 1_u8}, "install": ["opkg"]}),
                vec!["opkg".to_owned()],
            ),
        ] {
            let fixture = previewing(firmware, answer.clone()).await?;

            let read = components::read_pending(fixture.context()).await;
            fixture.shutdown().await?;

            let pending = read.map_err(|error| format!("{firmware:?} {answer}: {error}"))?;
            assert_eq!(
                (pending.install, pending.remove),
                (install, Vec::<String>::new()),
                "{firmware:?} {answer}"
            );
        }
    }
    Ok(())
}

/// Todo 23: a size that is neither a whole number nor decimal text is refused, and a
/// numeric size does not make an extra member under `preview` readable.
#[tokio::test]
async fn a_size_of_another_kind_is_still_refused() -> TestResult {
    for firmware in PROFILES {
        for answer in [
            json!({"preview": {"size": "planted-size"}}),
            json!({"preview": {"size": true}}),
            json!({"preview": {"size": -1_i8}}),
            json!({"preview": {"size": null}}),
            json!({"preview": {"size": 1_u8, "install": ["opkg"]}}),
            json!({"preview": {"size": 1_u8}, "planted": 1_u8}),
        ] {
            let fixture = previewing(firmware, answer.clone()).await?;

            let read = components::read_pending(fixture.context()).await;
            fixture.shutdown().await?;

            let Err(error @ DomainError::UnreadableAnswer(_)) = read else {
                return Err(
                    format!("{firmware:?} {answer}: expected a refusal, got {read:?}").into(),
                );
            };
            assert!(!format!("{error} {error:?}").contains("planted"), "{error}");
        }
    }
    Ok(())
}
