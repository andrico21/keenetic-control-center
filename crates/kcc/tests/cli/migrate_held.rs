//! A migration blocked by a line the rules hold names the line and the rule, never its text.

use kcc_testkit::model::Firmware;

use super::{migrate::target, support::TestResult};

/// A source whose third line the rules hold for a decision; its argument values stand for
/// the text of a line, which a message must not repeat.
const HELD_SOURCE: &str =
    "! $$$ Model: Keenetic Giga\n! $$$ Version: 5.1.0\nauthentication tag tag-1 method method-1\n";

/// A plan blocked by a held line names the line and the rule, and holds no part of the line.
///
/// There is no input to ask for; the line may carry a secret, so the message gives its number
/// in the source text and the rule that holds it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_held_line_is_named_by_its_line_and_rule_never_by_its_text() -> TestResult {
    let (env, handle) = target(Firmware::V5_1).await?;
    drop(env.write("held.txt", HELD_SOURCE)?);
    let source = format!("file:{}", env.path("held.txt").display());
    let plan_path = env.path("plan.json");
    let plan_arg = plan_path.to_str().ok_or("non-UTF-8 path")?;

    let run = env.kcc(&["migrate", "plan", "--from", &source, "--out", plan_arg])?;

    assert_eq!(run.code, 4_i32, "{run:?}");
    let words = run
        .stderr
        .split(|character: char| !(character.is_alphanumeric() || character == '-'))
        .collect::<Vec<_>>();
    assert!(words.contains(&"review-authentication"), "{run:?}");
    assert!(words.contains(&"3"), "{run:?}");
    for part in ["tag-1", "method-1"] {
        assert!(
            !run.stderr.contains(part),
            "the message repeats the line: {run:?}"
        );
    }
    handle.shutdown().await?;
    Ok(())
}
