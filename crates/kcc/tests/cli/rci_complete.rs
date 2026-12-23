//! `kcc rci complete`: the router's own command completion on the command line (todo 41).

use core::error::Error;

use kcc_app::audit::read_entries;
use kcc_i18n::{bundle::tr, keys, locale::Locale};
use kcc_testkit::{DEFAULT_PASSWORD, FakeRouter, FaultInjection, Handle, model::Profile};
use serde_json::{Value, json};

use super::support::{Env, TestResult, router};

/// A fake KN-1811 with `faults`, and an environment whose only router is it.
async fn lab(faults: FaultInjection) -> Result<(Env, Handle), Box<dyn Error>> {
    let (address, handle) = FakeRouter::builder(Profile::default())
        .faults(faults)
        .build()?
        .serve(([127, 0, 0, 1], 0).into())
        .await?;
    let env = Env::new("")?;
    let password = env.write("router.password", DEFAULT_PASSWORD)?;
    env.write_config(&router("lab-1", address, &password))?;
    Ok((env, handle))
}

/// Every `help` prefix the router saw.
fn helps(handle: &Handle) -> Vec<String> {
    handle
        .request_log()
        .iter()
        .flat_map(|record| {
            record
                .help_prefixes()
                .map(str::to_owned)
                .collect::<Vec<_>>()
        })
        .collect()
}

/// The text output has a line per keyword with its description; the router saw the
/// command words and ran nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn complete_prints_each_keyword_with_its_description() -> TestResult {
    let (env, handle) = lab(FaultInjection::default()).await?;
    let run = env.kcc(&["rci", "complete", "show i"])?;
    assert_eq!(run.code, 0_i32, "{run:?}");
    let lines = run.stdout.lines().collect::<Vec<_>>();
    assert!(lines.len() >= 2, "{}", run.stdout);
    for line in &lines {
        let (keyword, description) = line.split_once("  ").ok_or("keyword  description")?;
        assert!(keyword.trim_end().starts_with('i'), "{line}");
        assert!(
            description.trim().starts_with("Synthetic description of "),
            "{line}"
        );
    }
    assert_eq!(helps(&handle), ["", "show "], "the typed word is not sent");
    assert!(
        handle
            .request_log()
            .iter()
            .all(|record| record.commands().next().is_none()),
        "no command ran"
    );
    handle.shutdown().await?;
    Ok(())
}

/// `--json` carries the same answer as fields.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn complete_json_has_the_source_the_words_and_each_completion() -> TestResult {
    let (env, handle) = lab(FaultInjection::default()).await?;
    let run = env.kcc(&["--json", "rci", "complete", "show vers"])?;
    assert_eq!(run.code, 0_i32, "{run:?}");
    let answer: Value = serde_json::from_str(&run.stdout)?;
    let member = |pointer: &str| answer.pointer(pointer);
    assert_eq!(member("/source"), Some(&json!("router")), "{answer}");
    assert_eq!(member("/words"), Some(&json!(["show"])), "{answer}");
    assert_eq!(member("/partial"), Some(&json!("vers")), "{answer}");
    assert_eq!(
        member("/completions/0/keyword"),
        Some(&json!("version")),
        "{answer}"
    );
    assert_eq!(
        member("/completions/0/line"),
        Some(&json!("show version ")),
        "{answer}"
    );
    assert_eq!(member("/tab"), Some(&json!("show version ")), "{answer}");
    assert!(
        member("/completions/0/description")
            .and_then(Value::as_str)
            .is_some_and(|text| !text.is_empty()),
        "{answer}"
    );
    handle.shutdown().await?;
    Ok(())
}

/// An argument value, and what follows it, is never sent; the position's hint is shown.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn complete_sends_command_words_only() -> TestResult {
    let (env, handle) = lab(FaultInjection::default()).await?;
    let run = env.kcc(&[
        "rci",
        "complete",
        "user plantedname password plantedsecret ",
    ])?;
    assert_eq!(run.code, 0_i32, "{run:?}");
    assert_eq!(
        helps(&handle),
        ["", "user "],
        "only command words were sent"
    );
    assert!(
        run.stdout.contains("{name}")
            && !run.stdout.contains("planted")
            && !run.stderr.contains("planted"),
        "{run:?}"
    );
    let audit = format!("{:?}", read_entries(&env.state_dir())?);
    assert!(
        !audit.contains("planted"),
        "no typed word reached the audit log"
    );
    handle.shutdown().await?;
    Ok(())
}

/// A router without `help` is answered from the catalog, and both outputs say so.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn complete_marks_the_offline_catalogs_answer() -> TestResult {
    let (env, handle) = lab(FaultInjection::default().help_unknown()).await?;
    let text = env.kcc(&["rci", "complete", "show i"])?;
    assert_eq!(text.code, 0_i32, "{text:?}");
    let marker = tr(Locale::En, keys::CLI_COMPLETE_FROM_CATALOG, None);
    assert_eq!(
        text.stdout.lines().next(),
        Some(marker.as_str()),
        "{text:?}"
    );
    assert!(
        text.stdout
            .lines()
            .skip(1)
            .all(|line| line.starts_with('i')),
        "the keywords after the marker: {text:?}"
    );
    let json = env.kcc(&["--json", "rci", "complete", "show i"])?;
    let answer: Value = serde_json::from_str(&json.stdout)?;
    assert_eq!(answer.get("source"), Some(&json!("catalog")), "{answer}");
    handle.shutdown().await?;
    Ok(())
}

/// A line over the bound is a validation failure, and the router is not asked.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn complete_refuses_an_unusable_line_before_asking_the_router() -> TestResult {
    let (env, handle) = lab(FaultInjection::default()).await?;
    let long = "a".repeat(1025);
    let run = env.kcc(&["rci", "complete", &long])?;
    assert_eq!(run.code, 4_i32, "{run:?}");
    assert!(helps(&handle).is_empty(), "the router was not asked");
    handle.shutdown().await?;
    Ok(())
}

/// A router that lists thousands of keywords gets a bounded list and a note that more
/// exist; the JSON carries `truncated` and at most as many completions.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn complete_lists_a_bounded_number_and_says_more_exist() -> TestResult {
    let mut command = serde_json::Map::new();
    for index in 0..10_000_u32 {
        drop(command.insert(format!("kw{index:05}"), json!({"description": "d"})));
    }
    let planted = FaultInjection::default().help_answer("show ", json!({ "command": command }));
    let (env, handle) = lab(planted).await?;
    let text = env.kcc(&["rci", "complete", "show "])?;
    assert_eq!(text.code, 0_i32, "{}", text.code);
    let note = tr(Locale::En, keys::CLI_COMPLETE_MORE, None);
    assert_eq!(text.stdout.lines().last(), Some(note.as_str()));
    assert!(
        text.stdout.lines().count() <= 201,
        "a line each and the note"
    );
    let json = env.kcc(&["--json", "rci", "complete", "show "])?;
    let answer: Value = serde_json::from_str(&json.stdout)?;
    assert_eq!(answer.get("truncated"), Some(&json!(true)), "{answer}");
    let listed = answer
        .get("completions")
        .and_then(Value::as_array)
        .map(Vec::len)
        .ok_or("completions")?;
    assert!((1..=200).contains(&listed), "{listed}");
    handle.shutdown().await?;
    Ok(())
}

/// `catalog search` gives the router's description beside each path that has one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn catalog_search_shows_the_routers_descriptions() -> TestResult {
    let (env, handle) = lab(FaultInjection::default()).await?;
    let text = env.kcc(&["catalog", "search", "components", "list"])?;
    assert_eq!(text.code, 0_i32, "{text:?}");
    assert!(
        text.stdout
            .lines()
            .any(|line| line == "components list  show an available component list"),
        "{}",
        text.stdout
    );
    let run = env.kcc(&["--json", "catalog", "search", "components", "list"])?;
    let answer: Value = serde_json::from_str(&run.stdout)?;
    let found = answer
        .pointer("/results")
        .and_then(Value::as_array)
        .and_then(|results| {
            results
                .iter()
                .find(|result| result.get("path") == Some(&json!("components list")))
        })
        .ok_or("components list is found")?;
    assert_eq!(
        found.get("description"),
        Some(&json!("show an available component list")),
        "{found}"
    );
    handle.shutdown().await?;
    Ok(())
}
