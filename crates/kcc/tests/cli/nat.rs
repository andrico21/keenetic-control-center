//! Active connections through the process-level CLI surface.

use kcc_testkit::{DEFAULT_PASSWORD, FakeRouter, model::Profile};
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

/// `kcc --json nat conntrack ipv6` reads the router's text table into typed rows with the
/// table's total, the lines kcc could not read and one page; a bad table word is a usage error.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_ipv6_conntrack_table_reads_into_typed_rows() -> TestResult {
    let table: Value = serde_json::from_str(include_str!(
        "../../../kcc-testkit/fixtures/KN-1811/real-5.1.10/show-ipv6-conntrack.json"
    ))?;
    let builder = FakeRouter::builder(Profile::default())
        .show_fixture("ipv6/conntrack", table)
        .reached_directly();
    let (address, handle) = builder.build()?.serve(([127, 0, 0, 1], 0).into()).await?;
    let env = Env::new("")?;
    let password = env.write("router.password", DEFAULT_PASSWORD)?;
    env.write_config(&router("lab-1", address, &password))?;

    let run = env.kcc(&["--json", "nat", "conntrack", "ipv6"])?;

    assert_eq!(run.code, 0_i32, "{run:?}");
    let page: Value = serde_json::from_str(&run.stdout)?;
    assert_eq!(page.get("total"), Some(&Value::from(5_u64)), "{page}");
    assert_eq!(page.get("unread"), Some(&Value::from(0_u64)), "{page}");
    assert_eq!(page.get("family"), Some(&Value::from("ipv6")), "{page}");
    assert_eq!(
        page.pointer("/rows/0/original/destination_port"),
        Some(&Value::from(443_u64)),
        "{page}"
    );
    assert_eq!(
        page.pointer("/rows/4/protocol"),
        Some(&Value::from("ICMPv6")),
        "{page}"
    );
    let past = env.kcc(&["--json", "nat", "conntrack", "ipv6", "--offset", "9"])?;
    let empty: Value = serde_json::from_str(&past.stdout)?;
    assert_eq!(
        empty
            .pointer("/rows")
            .and_then(Value::as_array)
            .map(Vec::len),
        Some(0)
    );
    let bad = env.kcc(&["nat", "conntrack", "ipv5"])?;
    assert_eq!(bad.code, 2_i32, "{bad:?}");
    handle.shutdown().await?;
    Ok(())
}
