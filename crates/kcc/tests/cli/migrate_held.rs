//! A migration blocked by a line the rules hold names the line and the rule, never its text.

use kcc_testkit::model::Firmware;

use super::{migrate::target, support::TestResult};

/// A source with a plain line and then a line the rules hold for a decision.
///
/// The argument values of the held line stand for the text of a line, which a message must
/// not repeat. It is the fourth line and the second item, so its line number (4) and its
/// item number (1) differ.
const HELD_SOURCE: &str = "! $$$ Model: Keenetic Giga\n! $$$ Version: 5.1.0\nip host host-1 192.0.2.1\nauthentication tag tag-1 method method-1\n";

/// The numbers among the eight words before the rule id `review-authentication` in
/// `stderr`, in order; `None` when the rule is not named.
///
/// The message names the line number and the item number, in that order, ahead of the rule.
fn numbers_before_rule(stderr: &str) -> Option<Vec<usize>> {
    let words = stderr
        .split(|character: char| !(character.is_alphanumeric() || character == '-'))
        .filter(|word| !word.is_empty())
        .collect::<Vec<_>>();
    let rule = words
        .iter()
        .position(|word| *word == "review-authentication")?;
    let before = words.get(..rule)?;
    let start = before.len().saturating_sub(8);
    Some(
        before
            .get(start..)?
            .iter()
            .filter_map(|word| word.parse().ok())
            .collect(),
    )
}

/// A plan blocked by a held line names the line, its item number and the rule, and holds no
/// part of the line.
///
/// There is no input to ask for; the line may carry a secret, so the message gives its number
/// in the source text, its item number (the one `--exclude` takes) and the rule that holds it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_held_line_is_named_by_its_line_and_rule_never_by_its_text() -> TestResult {
    let (env, handle) = target(Firmware::V5_1).await?;
    drop(env.write("held.txt", HELD_SOURCE)?);
    let source = format!("file:{}", env.path("held.txt").display());
    let plan_path = env.path("plan.json");
    let plan_arg = plan_path.to_str().ok_or("non-UTF-8 path")?;

    let run = env.kcc(&["migrate", "plan", "--from", &source, "--out", plan_arg])?;

    assert_eq!(run.code, 4_i32, "{run:?}");
    assert_eq!(
        numbers_before_rule(&run.stderr),
        Some(vec![4, 1]),
        "the line number and the item number, then the rule: {run:?}"
    );
    for part in ["tag-1", "method-1"] {
        assert!(
            !run.stderr.contains(part),
            "the message repeats the line: {run:?}"
        );
    }
    handle.shutdown().await?;
    Ok(())
}

/// The item number of a held line is its number in the whole source, whatever is left out.
///
/// With the plain line before it left out, the held line is the first line the plan sees,
/// and the message still names the item `--exclude` takes for it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_held_line_keeps_its_item_number_when_lines_before_it_are_left_out() -> TestResult {
    let (env, handle) = target(Firmware::V5_1).await?;
    drop(env.write("held.txt", HELD_SOURCE)?);
    let source = format!("file:{}", env.path("held.txt").display());
    let plan_path = env.path("plan.json");
    let plan_arg = plan_path.to_str().ok_or("non-UTF-8 path")?;

    let run = env.kcc(&[
        "migrate",
        "plan",
        "--from",
        &source,
        "--exclude",
        "0",
        "--out",
        plan_arg,
    ])?;

    assert_eq!(run.code, 4_i32, "{run:?}");
    assert_eq!(
        numbers_before_rule(&run.stderr),
        Some(vec![4, 1]),
        "the line number and the item number, then the rule: {run:?}"
    );
    handle.shutdown().await?;
    Ok(())
}
