//! Two members whose keys are distinct tokens collapse to one redacted key: the fidelity
//! check stops the run and nothing is written.
//!
//! Every planted value is built at run time so this file passes the repository secret
//! scanner (`tests/no_secrets.rs`). Assertion messages never carry a planted value.
#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    reason = "test code fails by panicking and is not rendered API documentation"
)]

use std::fs;

use kcc_testkit::{FakeRouter, model::Profile};
use serde_json::json;
use tempfile::TempDir;

use super::{
    leaks::serve,
    paths::paths_args,
    tests::{TestResult, run_capture},
};

/// A Base64-alphabet token of 40 characters holding a letter and a digit, from `seed`.
fn token(seed: &str) -> String {
    format!("Zq7{seed}{}", "kF/+".repeat(10))
        .chars()
        .take(40)
        .collect()
}

/// Two distinct token keys of one `show rc` answer make the run exit with status 4 and
/// write nothing.
#[tokio::test(flavor = "multi_thread")]
async fn two_distinct_token_keys_stop_the_run_with_nothing_written() -> TestResult {
    let builder = FakeRouter::builder(Profile::default()).rc_fixture(
        "/nvox",
        json!({token("A"): {"tag": 1_u8}, token("B"): {"tag": 2_u8}}),
    );
    let (address, handle) = serve(builder).await?;
    let scratch = TempDir::new()?;
    let extra = paths_args(scratch.path(), "show rc nvox\n")?;
    let output = run_capture(address, scratch.path(), &extra).await?;
    handle.shutdown().await?;
    assert_eq!(output.status.code(), Some(4_i32), "{output:?}");
    let out = scratch.path().join("out");
    let remaining = if out.exists() {
        fs::read_dir(&out)?.count()
    } else {
        0_usize
    };
    assert_eq!(remaining, 0, "nothing is written");
    Ok(())
}
