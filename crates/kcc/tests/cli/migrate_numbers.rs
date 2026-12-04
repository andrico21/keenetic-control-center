//! `kcc migrate` item numbers: `--include` names one line, and every number a plan or an
//! apply report prints is the line's number in the whole source, whatever is left out.

use std::fs;

use kcc_migrate::rules::{Disposition, reason::Reason};
use serde_json::{Value, json};

use super::{
    migrate_choices::{Lab, indices, item},
    support::TestResult,
};

/// Two phone ports, and a radio with three keyword-only flag lines: lines that differ only
/// in their last word.
const SIBLINGS: &str =
    "nvox fxs port 1\nnvox fxs port 2\ninterface WifiMaster7\n up\n tx-burst\n spatial-reuse\n!\n";

/// The `source_index` of every line of the plan phase `name`.
fn phase(document: &Value, name: &str) -> Vec<u64> {
    document
        .pointer(&format!("/phases/{name}"))
        .and_then(Value::as_array)
        .map_or_default(|lines| {
            lines
                .iter()
                .filter_map(|line| line.get("source_index").and_then(Value::as_u64))
                .collect()
        })
}

/// The numbers of the plan items whose disposition is `copy`.
fn copied(document: &Value) -> Vec<u64> {
    indices(document)
        .into_iter()
        .filter(|index| {
            item(document, &index.to_string())
                .and_then(|entry| entry.get("disposition"))
                .is_some_and(|found| found == &json!(Disposition::Copy))
        })
        .collect()
}

/// Todo 47: including one line includes that line and no other.
///
/// The phone ports and the flag lines of a radio differ only in their last word; including
/// one of them used to include all of its siblings, and send lines nobody chose.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn including_one_line_includes_that_line_only() -> TestResult {
    let lab = Lab::new(SIBLINGS).await?;
    let (base_run, base) = lab.plan("base.json", &[])?;
    assert_eq!(base_run.code, 0_i32, "{base_run:?}");
    assert_eq!(copied(&base), Vec::<u64>::new(), "{base}");
    for (choice, included) in [
        ("0", vec![0_u64]),
        ("1", vec![1]),
        ("2", vec![2]),
        ("3", vec![3]),
        ("4", vec![4]),
        ("1,3", vec![1, 3]),
    ] {
        let (run, plan) = lab.plan("plan.json", &["--include", choice])?;
        assert_eq!(run.code, 0_i32, "--include {choice}: {run:?}");
        assert_eq!(copied(&plan), included, "--include {choice}: {plan}");
        for number in &included {
            let line = item(&plan, &number.to_string()).ok_or("no item")?;
            assert_eq!(
                line.get("reason_key"),
                Some(&json!(Reason::OperatorIncluded.key())),
                "--include {choice}: {plan}"
            );
        }
        assert_eq!(
            phase(&plan, "additive").len(),
            included.len(),
            "only the chosen lines are sent: {plan}"
        );
    }
    lab.shutdown().await?;
    Ok(())
}

/// Todo 47: leaving a line out keeps every number of the plan file and of the apply report
/// the line's number in the whole source.
///
/// The phases of the plan file used to number the lines of the trimmed source, so a
/// failure was attributed to another line.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn excluding_a_line_keeps_the_numbers_of_the_phases_and_the_apply_report() -> TestResult {
    let lab = Lab::new(
        "interface Bridge11\n description a\n!\ninterface Bridge12\n description b\n!\ninterface Bridge13\n description c\n!\n",
    )
    .await?;
    let (run, plan) = lab.plan("left.json", &["--exclude", "0"])?;
    assert_eq!(run.code, 0_i32, "{run:?}");
    assert_eq!(indices(&plan), [1_u64, 2], "{plan}");
    assert_eq!(phase(&plan, "additive"), [1_u64, 2], "{plan}");
    let report = lab.env().path("apply-report.json");
    let shown = report.to_str().ok_or("non-UTF-8 path")?;
    let applied = lab.apply("left.json", &["--exclude", "0", "--report", shown])?;
    assert_eq!(applied.code, 0_i32, "{applied:?}");
    let document: Value = serde_json::from_slice(&fs::read(&report)?)?;
    assert_eq!(
        document.get("applied"),
        Some(&json!([1_u64, 2_u64])),
        "{document}"
    );
    assert_eq!(document.get("failed"), Some(&json!([])), "{document}");
    lab.shutdown().await?;
    Ok(())
}

/// Todo 47: the management phase keeps the source's numbers too, so the applier still
/// recognizes its line, and no number is shared by two phases.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_management_line_keeps_its_source_number_when_an_earlier_line_is_left_out() -> TestResult
{
    let lab = Lab::new(
        "interface Bridge11\n description a\n!\ninterface Bridge0\n ip address 198.51.100.7 255.255.255.0\n!\ninterface Bridge12\n description b\n!\n",
    )
    .await?;
    let reconnect = ["--reconnect-url", "http://198.51.100.7"];
    let (first, whole) = lab.plan("whole.json", &reconnect)?;
    assert_eq!(first.code, 0_i32, "{first:?}");
    assert_eq!(phase(&whole, "management"), [1_u64], "{whole}");
    assert_eq!(phase(&whole, "additive"), [0_u64, 2], "{whole}");
    let mut left = vec!["--exclude", "0"];
    left.extend(reconnect);
    let (run, plan) = lab.plan("left.json", &left)?;
    assert_eq!(run.code, 0_i32, "{run:?}");
    assert_eq!(indices(&plan), [1_u64, 2], "{plan}");
    assert_eq!(phase(&plan, "management"), [1_u64], "{plan}");
    assert_eq!(phase(&plan, "additive"), [2_u64], "{plan}");
    lab.shutdown().await?;
    Ok(())
}
