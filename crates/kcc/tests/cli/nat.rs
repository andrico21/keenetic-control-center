//! Active connections through the process-level CLI surface.

use kcc_testkit::{DEFAULT_PASSWORD, FakeRouter};
use serde_json::Value;

use super::support::{Env, TestResult, router};

/// Todo 17: `kcc --json nat sessions` carries the offset, the table's total and one page of rows.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sessions_carry_the_offset_the_total_and_one_page_of_rows() -> TestResult {
    let (address, handle) = FakeRouter::spawn().await?;
    let env = Env::new("")?;
    let password = env.write("router.password", DEFAULT_PASSWORD)?;
    env.write_config(&router("lab-1", address, &password))?;

    let run = env.kcc(&["--json", "nat", "sessions"])?;

    assert_eq!(run.code, 0_i32, "{run:?}");
    let document: Value = serde_json::from_str(&run.stdout)?;
    assert_eq!(
        document.get("total"),
        Some(&Value::from(450_u64)),
        "{document}"
    );
    assert_eq!(
        document.get("offset"),
        Some(&Value::from(0_u64)),
        "{document}"
    );
    assert_eq!(
        document.get("rows").and_then(Value::as_array).map(Vec::len),
        Some(200),
        "{document}"
    );
    handle.shutdown().await?;
    Ok(())
}
