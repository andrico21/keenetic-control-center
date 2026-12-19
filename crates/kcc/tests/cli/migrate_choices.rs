//! `kcc migrate --include` and `--exclude`: a hardware-bound line the target did not
//! confirm can be included, any line can be left out, and a plan is bound to both lists.

use std::fs;

use fluent_bundle::FluentArgs;
use kcc_app::audit::read_entries;
use kcc_i18n::{bundle::tr, keys, locale::Locale};
use kcc_migrate::rules::{Disposition, evidence::Evidence, reason::Reason};
use kcc_testkit::{
    Handle,
    model::Firmware,
    saved_config::{self, real_shape},
};
use serde_json::{Value, json};

use super::{
    migrate::target,
    support::{Env, Run, TestResult},
};

/// A copy row (0), a port the target lacks (1), a diagnostic capture (2) and a port the
/// target has (3).
const BODY: &str = "interface Bridge11\n description migrated-1\n!\ninterface GigabitEthernet0/9\n description spare-port\n!\nmonitor capture interface Bridge0 enable\ninterface GigabitEthernet0/4\n description uplink\n!\n";

/// The line numbers of [`BODY`].
const COPY: &str = "0";
/// The port line the target lacks.
const LACKING: &str = "1";
/// The diagnostic capture, a skip with no hardware evidence.
const CAPTURE: &str = "2";
/// The port the target has: copied, with evidence, so not includable.
const MATCHED: &str = "3";

/// A fake target with a source file `hardware.txt` holding `body`.
pub(super) struct Lab {
    /// The CLI environment.
    env: Env,
    /// The fake target.
    handle: Handle,
    /// The `--from` argument.
    source: String,
}

impl Lab {
    /// A target on firmware 5.1 and a source file holding `body`.
    pub(super) async fn new(body: &str) -> TestResult<Self> {
        let (env, handle) = target(Firmware::V5_1).await?;
        let saved = real_shape(&saved_config::header("Keenetic Giga", "4.3.0"), body);
        drop(env.write("hardware.txt", &saved)?);
        let source = format!("file:{}", env.path("hardware.txt").display());
        Ok(Self {
            env,
            handle,
            source,
        })
    }

    /// The CLI environment.
    pub(super) const fn env(&self) -> &Env {
        &self.env
    }

    /// Stops the fake target.
    pub(super) async fn shutdown(self) -> TestResult {
        self.handle.shutdown().await?;
        Ok(())
    }

    /// Runs `kcc migrate <verb> --from <source> <extra>`.
    pub(super) fn migrate(&self, verb: &str, extra: &[&str]) -> TestResult<Run> {
        let mut args = vec!["migrate", verb, "--from", self.source.as_str()];
        args.extend_from_slice(extra);
        self.env.kcc(&args)
    }

    /// Plans into `name` with `extra` and returns the run and the plan file's document.
    pub(super) fn plan(&self, name: &str, extra: &[&str]) -> TestResult<(Run, Value)> {
        let path = self.env.path(name);
        let shown = path.to_str().ok_or("non-UTF-8 path")?;
        let mut args = vec!["--out", shown];
        args.extend_from_slice(extra);
        let run = self.migrate("plan", &args)?;
        let document = fs::read(&path)
            .ok()
            .and_then(|bytes| serde_json::from_slice(&bytes).ok())
            .unwrap_or(Value::Null);
        Ok((run, document))
    }

    /// The JSON report of the unchosen plan.
    fn report(&self) -> TestResult<Value> {
        let path = self.env.path("report.json");
        let shown = path.to_str().ok_or("non-UTF-8 path")?;
        let run = self.migrate("report", &["--format", "json", "--out", shown])?;
        assert_eq!(run.code, 0_i32, "{run:?}");
        Ok(serde_json::from_slice(&fs::read(&path)?)?)
    }

    /// Applies the plan file `name` with `extra`; every option confirms.
    pub(super) fn apply(&self, name: &str, extra: &[&str]) -> TestResult<Run> {
        let path = self.env.path(name);
        let shown = path.to_str().ok_or("non-UTF-8 path")?;
        let mut args = vec!["--plan", shown, "--yes", "--finish", "commit"];
        args.extend_from_slice(extra);
        self.migrate("apply", &args)
    }

    /// The parser lines the target has been sent since the request log held `seen` records.
    fn lines_since(&self, seen: usize) -> Vec<Option<String>> {
        self.handle
            .request_log()
            .iter()
            .skip(seen)
            .flat_map(|record| record.commands().map(|line| line.map(str::to_owned)))
            .collect()
    }
}

/// The item of `document` whose `source_index` is `index`.
pub(super) fn item<'document>(document: &'document Value, index: &str) -> Option<&'document Value> {
    document.get("items")?.as_array()?.iter().find(|entry| {
        entry.get("source_index").and_then(Value::as_u64) == index.parse::<u64>().ok()
    })
}

/// The plan id of a plan or report document.
pub(super) fn plan_id(document: &Value) -> Option<&str> {
    document.get("plan_id").and_then(Value::as_str)
}

/// The plan's `source_index` values in order.
pub(super) fn indices(document: &Value) -> Vec<u64> {
    document
        .get("items")
        .and_then(Value::as_array)
        .map_or_default(|items| {
            items
                .iter()
                .filter_map(|entry| entry.get("source_index").and_then(Value::as_u64))
                .collect()
        })
}

/// How many lines the plan sends.
pub(super) fn sent(document: &Value) -> usize {
    ["additive", "prune", "management"]
        .iter()
        .filter_map(|phase| {
            document
                .pointer(&format!("/phases/{phase}"))
                .and_then(Value::as_array)
        })
        .map(Vec::len)
        .sum()
}

/// A port the target lacks is skipped with its evidence, and including it plans, sends and
/// binds the line to the plan.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn including_a_port_the_target_lacks_plans_and_sends_it_and_binds_the_plan() -> TestResult {
    let lab = Lab::new(BODY).await?;
    let report = lab.report()?;
    let lacking = item(&report, LACKING).ok_or("no report item for the port")?;
    assert_eq!(
        lacking.get("evidence"),
        Some(&json!(Evidence::TargetLacks.key())),
        "{report}"
    );
    assert_eq!(
        lacking.get("disposition"),
        Some(&json!(Disposition::SkipHardware)),
        "{report}"
    );
    let shown = lab.migrate("report", &["--include", LACKING])?;
    assert_eq!(shown.code, 0_i32, "{shown:?}");
    assert!(
        shown
            .stdout
            .contains(&tr(Locale::En, keys::MIGRATE_EVIDENCE_TARGET_LACKS, None)),
        "the printed report line states the evidence: {shown:?}"
    );
    let (planned, base) = lab.plan("base.json", &[])?;
    assert_eq!(planned.code, 0_i32, "{planned:?}");
    assert_eq!(sent(&base), 2, "the copy rows are sent: {base}");

    let (run, included) = lab.plan("included.json", &["--include", LACKING])?;
    assert_eq!(run.code, 0_i32, "{run:?}");
    let line = item(&included, LACKING).ok_or("no plan item for the port")?;
    assert_eq!(
        line.get("disposition"),
        Some(&json!(Disposition::Copy)),
        "{included}"
    );
    assert_eq!(
        line.get("reason_key"),
        Some(&json!(Reason::OperatorIncluded.key())),
        "{included}"
    );
    assert_eq!(
        line.get("evidence"),
        Some(&json!(Evidence::TargetLacks.key())),
        "the evidence stays on the included line: {included}"
    );
    assert_eq!(sent(&included), 3, "{included}");
    assert_ne!(
        plan_id(&included),
        plan_id(&base),
        "the choice changes the id"
    );

    let seen = lab.handle.request_log().len();
    for (file, extra) in [
        ("included.json", &[][..]),
        ("base.json", &["--include", LACKING][..]),
    ] {
        let refused = lab.apply(file, extra)?;
        assert_eq!(refused.code, 5_i32, "{file}: {refused:?}");
        assert!(
            refused
                .stderr
                .contains(&tr(Locale::En, keys::CLI_PLAN_CHANGED, None)),
            "{file}: {refused:?}"
        );
    }
    assert!(
        lab.lines_since(seen).is_empty(),
        "a changed plan sends nothing"
    );

    let applied = lab.apply("included.json", &["--include", LACKING])?;
    assert_eq!(applied.code, 0_i32, "{applied:?}");
    assert!(
        lab.lines_since(seen)
            .iter()
            .flatten()
            .any(|text| text.contains("GigabitEthernet0/9") && text.contains("spare-port")),
        "the included line reached the target: {:?}",
        lab.lines_since(seen)
    );
    lab.handle.shutdown().await?;
    Ok(())
}

/// Every refused choice is exit 4, names the item and nothing else, and sends nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_choice_that_names_no_item_or_cannot_be_included_is_refused_before_anything_is_sent()
-> TestResult {
    let lab = Lab::new(BODY).await?;
    let seen = lab.handle.request_log().len();
    for (name, given, refusal, index) in [
        (
            "a copy row",
            vec!["--include", COPY],
            keys::CLI_PLAN_INCLUDE_REFUSED,
            COPY,
        ),
        (
            "a copied line that has hardware evidence",
            vec!["--include", MATCHED],
            keys::CLI_PLAN_INCLUDE_REFUSED,
            MATCHED,
        ),
        (
            "the diagnostic capture",
            vec!["--include", CAPTURE],
            keys::CLI_PLAN_INCLUDE_REFUSED,
            CAPTURE,
        ),
        (
            "an unknown index",
            vec!["--include", "99"],
            keys::CLI_PLAN_INDEX_UNKNOWN,
            "99",
        ),
        (
            "an unknown exclusion",
            vec!["--exclude", "98"],
            keys::CLI_PLAN_INDEX_UNKNOWN,
            "98",
        ),
        (
            "an index in both lists",
            vec!["--include", LACKING, "--exclude", LACKING],
            keys::CLI_PLAN_INDEX_BOTH,
            LACKING,
        ),
    ] {
        let mut args = FluentArgs::new();
        args.set("index", index);
        let message = tr(Locale::En, refusal, Some(&args));
        for verb in ["plan", "report"] {
            let out = lab.env.path("never.out");
            let shown = out.to_str().ok_or("non-UTF-8 path")?;
            let mut all = given.clone();
            all.extend(["--out", shown]);
            let run = lab.migrate(verb, &all)?;
            assert_eq!(run.code, 4_i32, "{name} {verb}: {run:?}");
            assert!(run.stderr.contains(&message), "{name} {verb}: {run:?}");
            for text in ["spare-port", "migrated-1", "Bridge0"] {
                assert!(
                    !run.stderr.contains(text),
                    "{name} {verb} repeats a line: {run:?}"
                );
            }
            assert!(!out.exists(), "{name} {verb} wrote a file");
        }
    }
    assert!(lab.lines_since(seen).is_empty(), "nothing was sent");
    lab.handle.shutdown().await?;
    Ok(())
}

/// Leaving a row out removes its line, and the rows keep the numbers `report` printed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn excluding_a_copy_row_removes_its_line_and_keeps_the_source_numbering() -> TestResult {
    let lab = Lab::new(BODY).await?;
    let (_run, base) = lab.plan("base.json", &[])?;
    assert_eq!(indices(&base), [0_u64, 1, 2, 3], "{base}");

    let (left_run, left) = lab.plan("left.json", &["--exclude", COPY])?;
    assert_eq!(left_run.code, 0_i32, "{left_run:?}");
    assert_eq!(sent(&left), 1, "{left}");
    assert_eq!(
        indices(&left),
        [1_u64, 2, 3],
        "numbers are the source's: {left}"
    );
    assert_ne!(plan_id(&left), plan_id(&base));

    let (both_run, both) = lab.plan("both.json", &["--exclude", COPY, "--include", LACKING])?;
    assert_eq!(both_run.code, 0_i32, "{both_run:?}");
    let line = item(&both, LACKING).ok_or("no plan item for the port")?;
    assert_eq!(
        line.get("reason_key"),
        Some(&json!(Reason::OperatorIncluded.key())),
        "the key comes from the source line, not from a shifted index: {both}"
    );
    assert_eq!(sent(&both), 2, "{both}");
    assert_eq!(indices(&both), [1_u64, 2, 3], "{both}");
    lab.handle.shutdown().await?;
    Ok(())
}

/// A DECT PIN included by the operator is planned and sent, and shown nowhere.
///
/// The fake router does not know `nvox`, so the apply may fail; what it prints still counts.
#[expect(
    clippy::expect_used,
    clippy::absolute_paths,
    clippy::integer_division_remainder_used,
    reason = "test PIN generation with time nanoseconds"
)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_included_dect_pin_is_shown_by_no_output_file_or_audit_entry() -> TestResult {
    // Use a PIN that starts with 07, so it cannot collide with ephemeral TCP ports (49152+)
    // or typical log timestamps. Generated at runtime to avoid hardcoded constants.
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("time should work")
        .subsec_nanos();
    let pin = format!("07{:06}", nanos % 1_000_000);
    let lab = Lab::new(&format!("nvox dect base pin {pin}\n")).await?;
    let report = lab.report()?;
    let held = item(&report, "0").ok_or("no report item for the PIN line")?;
    assert_eq!(
        held.get("evidence"),
        Some(&json!(Evidence::NotAsked.key())),
        "{report}"
    );
    let (planned, plan) = lab.plan("plan.json", &["--include", "0"])?;
    assert_eq!(planned.code, 0_i32, "{planned:?}");
    assert_eq!(sent(&plan), 1, "the PIN line is planned: {plan}");
    let applied = lab.apply("plan.json", &["--include", "0"])?;
    let entries = read_entries(&lab.env.state_dir())?;
    assert!(!entries.is_empty(), "the apply was audited");

    let mut surfaces = vec![
        report.to_string(),
        plan.to_string(),
        format!("{planned:?}{applied:?}"),
        format!("{entries:?}"),
    ];
    for (name, format) in [("md", "markdown"), ("html", "html")] {
        let out = lab.env.path(&format!("report.{name}"));
        let shown = out.to_str().ok_or("non-UTF-8 path")?;
        let run = lab.migrate(
            "report",
            &["--include", "0", "--format", format, "--out", shown],
        )?;
        assert_eq!(run.code, 0_i32, "{run:?}");
        surfaces.push(fs::read_to_string(&out)?);
    }
    for (number, surface) in surfaces.iter().enumerate() {
        assert!(!surface.contains(&pin), "surface {number} shows the PIN");
    }
    lab.handle.shutdown().await?;
    Ok(())
}

/// A viewer and a router outside the scope are refused before any request, include or not.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn permission_and_scope_are_checked_before_the_choices_or_any_request() -> TestResult {
    let lab = Lab::new(BODY).await?;
    let config = lab.env.path("kcc.toml");
    let original = fs::read_to_string(&config)?;
    for (settings, name) in [
        ("role = \"viewer\"\n", "viewer"),
        ("role = \"admin\"\nrouter_scope = [\"other-*\"]\n", "scope"),
    ] {
        fs::write(&config, format!("{original}\n[cli]\n{settings}"))?;
        let before = lab.handle.request_count();
        for choice in [
            vec!["--include", LACKING],
            vec!["--exclude", "99"],
            vec!["--include", LACKING, "--exclude", LACKING],
        ] {
            let out = lab.env.path("never.json");
            let shown = out.to_str().ok_or("non-UTF-8 path")?;
            let mut args = choice.clone();
            args.extend(["--out", shown]);
            let run = lab.migrate("plan", &args)?;
            assert_eq!(run.code, 10_i32, "{name} {choice:?}: {run:?}");
            assert!(!out.exists(), "{name} {choice:?} wrote a plan");
        }
        assert_eq!(lab.handle.request_count(), before, "{name}: router traffic");
    }
    lab.handle.shutdown().await?;
    Ok(())
}
