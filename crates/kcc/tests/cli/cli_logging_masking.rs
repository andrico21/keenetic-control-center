//! A value typed into an MCP call never reaches kcc's log, whatever `RUST_LOG` or
//! `[observability] log_level` asks for, unless the operator set `reveal_secrets_in_logs`
//! (todo 48).

use core::error::Error;
use std::{io::Write as _, process::Stdio};

use kcc_testkit::{DEFAULT_PASSWORD, FakeRouter};
use serde_json::{Value, json};

use super::{
    spawning,
    support::{Env, Run, TestResult, finish, router},
};

/// What a client typed: the line of a completion and the secret of a Wi-Fi change.
struct Typed {
    /// The word typed into the `prefix` of `kcc_rci_help`.
    prefix: String,
    /// The value given as the `secret` of `kcc_wifi_write`.
    secret: String,
}

impl Typed {
    /// Two values built at run time.
    fn planted() -> Self {
        Self {
            prefix: format!("prefix{}", 3_u16.pow(5)),
            secret: format!("secret{}", 7_u16.pow(3)),
        }
    }
}

/// Runs `kcc mcp stdio` on `env` with `filter` as `RUST_LOG` (none when empty), lets a client
/// initialize and make the two calls that carry `typed`, and returns what the process wrote.
fn stdio(env: &Env, filter: &str, typed: &Typed) -> Result<Run, Box<dyn Error>> {
    let config = env.path("kcc.toml");
    let mut command = env.command(&[
        "--config",
        config.to_str().ok_or("non-UTF-8 path")?,
        "mcp",
        "stdio",
    ]);
    if !filter.is_empty() {
        let _: &mut _ = command.env("RUST_LOG", filter);
    }
    let _: &mut _ = command.stdin(Stdio::piped());
    let mut child = spawning::spawn(&mut command)?;
    let mut stdin = child.stdin.take().ok_or("child stdin")?;
    let lines = [
        json!({"jsonrpc":"2.0","id":1_u32,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"logging","version":"1"}}}),
        json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
        json!({"jsonrpc":"2.0","id":2_u32,"method":"tools/call","params":{"name":"kcc_rci_help","arguments":{"host":"lab-1","prefix":format!("user admin password {} ", typed.prefix)}}}),
        json!({"jsonrpc":"2.0","id":3_u32,"method":"tools/call","params":{"name":"kcc_wifi_write","arguments":{"host":"lab-1","op":"wpa_psk","member":"WifiMaster0/AccessPoint0","secret":typed.secret}}}),
    ];
    for line in lines {
        writeln!(stdin, "{line}")?;
    }
    stdin.flush()?;
    drop(stdin);
    finish(child)
}

/// An environment that serves stdio MCP to an administrator, with `extra` config.
fn lab(extra: &str) -> Result<Env, Box<dyn Error>> {
    Env::new(&format!(
        "[mcp]\nstdio_enabled = true\nstdio_role = \"admin\"\n{extra}"
    ))
}

/// The start WARN that says a filter asks `rmcp` for more than INFO.
const RAISED: &str = "rmcp logging above INFO";

/// The start WARN that says the opt-in is on.
const REVEALED: &str = "reveal_secrets_in_logs is on";

/// The WARN lines of `run` that mention `word`.
fn warnings(run: &Run, word: &str) -> usize {
    run.stderr
        .lines()
        .filter(|line| line.contains(" WARN ") && line.contains(word))
        .count()
}

/// Whatever the filter asks `rmcp` for, the server runs, answers, logs one WARN that says the
/// values are masked, and no typed value is in a line.
///
/// `rmcp` writes a call's arguments at TRACE only, so only those filters have something to mask.
#[test]
fn a_filter_that_raises_rmcp_runs_the_server_and_masks_what_was_typed() -> TestResult {
    let env = lab("")?;
    for (filter, writes_payloads) in [
        ("trace", true),
        ("debug", false),
        ("info,rmcp=debug", false),
        ("info,rmcp::service=trace,rmcp_server_kit=info", true),
        ("rmcp=debug", false),
        ("r=debug", false),
        ("info,[serve_inner]=trace", true),
        ("[{request}]=trace", true),
    ] {
        let typed = Typed::planted();
        let run = stdio(&env, filter, &typed)?;
        assert_eq!(run.code, 0_i32, "{filter}: {run:?}");
        assert!(
            run.stdout.contains("\"id\":3"),
            "{filter}: the calls were answered: {}",
            run.stdout
        );
        for value in [&typed.prefix, &typed.secret] {
            assert!(
                !run.stderr.contains(value),
                "{filter}: a typed value is in the log"
            );
        }
        assert_eq!(
            run.stderr.contains("<redacted>"),
            writes_payloads,
            "{filter}: something was masked"
        );
        assert_eq!(warnings(&run, RAISED), 1_usize, "{filter}: {}", run.stderr);
        assert_eq!(
            warnings(&run, REVEALED),
            0_usize,
            "{filter}: {}",
            run.stderr
        );
    }
    Ok(())
}

/// A configured `log_level` of `trace` is masked the same way.
#[test]
fn a_configured_trace_filter_is_masked_too() -> TestResult {
    let env = lab("\n[observability]\nlog_level = \"trace\"\n")?;
    let typed = Typed::planted();
    let run = stdio(&env, "", &typed)?;
    assert_eq!(run.code, 0_i32, "{run:?}");
    assert!(run.stdout.contains("\"id\":3"), "{run:?}");
    for value in [&typed.prefix, &typed.secret] {
        assert!(!run.stderr.contains(value), "a typed value is in the log");
    }
    assert_eq!(warnings(&run, RAISED), 1_usize, "{}", run.stderr);
    assert_eq!(warnings(&run, REVEALED), 0_usize, "{}", run.stderr);
    Ok(())
}

/// A filter that does not raise `rmcp` writes no warning about it, and masks nothing it did
/// not log.
#[test]
fn a_filter_that_does_not_raise_rmcp_says_nothing_about_it() -> TestResult {
    let env = lab("")?;
    for filter in [
        "",
        "info",
        "info,rmcp=warn,rmcp_server_kit=info,kcc_rci=debug,kcc_domain=debug",
    ] {
        let typed = Typed::planted();
        let run = stdio(&env, filter, &typed)?;
        assert_eq!(run.code, 0_i32, "{filter}: {run:?}");
        assert!(run.stdout.contains("\"id\":3"), "{filter}: {run:?}");
        assert_eq!(
            warnings(&run, REVEALED),
            0_usize,
            "{filter}: {}",
            run.stderr
        );
        assert_eq!(warnings(&run, RAISED), 0_usize, "{filter}: {}", run.stderr);
    }
    Ok(())
}

/// With the opt-in the typed values are in the log, as `rmcp` writes them, and one WARN says
/// so; the filter that raises `rmcp` adds no second one.
#[test]
fn the_opt_in_shows_the_typed_values_and_says_so_once() -> TestResult {
    let env = lab("\n[observability]\nreveal_secrets_in_logs = true\n")?;
    let typed = Typed::planted();
    for filter in ["trace", "rmcp=trace"] {
        let run = stdio(&env, filter, &typed)?;
        assert_eq!(run.code, 0_i32, "{filter}: {run:?}");
        assert!(run.stdout.contains("\"id\":3"), "{filter}: {run:?}");
        for value in [&typed.prefix, &typed.secret] {
            assert!(
                run.stderr.contains(value),
                "{filter}: the opt-in shows a typed value"
            );
        }
        assert_eq!(
            warnings(&run, REVEALED),
            1_usize,
            "{filter}: {}",
            run.stderr
        );
        assert_eq!(warnings(&run, RAISED), 0_usize, "{filter}: {}", run.stderr);
    }
    let default = stdio(&lab("")?, "trace", &typed)?;
    assert!(
        !default.stderr.contains(&typed.secret),
        "without the opt-in the same session hides them"
    );
    Ok(())
}

/// `log_format = "json"` writes JSON lines, masked like the text ones.
#[test]
fn json_lines_are_masked_too() -> TestResult {
    let env = lab("\n[observability]\nlog_format = \"json\"\n")?;
    let typed = Typed::planted();
    let run = stdio(&env, "trace", &typed)?;
    assert_eq!(run.code, 0_i32, "{run:?}");
    let lines = run.stderr.lines().collect::<Vec<_>>();
    assert!(!lines.is_empty(), "{run:?}");
    for line in lines {
        let record: Value = serde_json::from_str(line)
            .map_err(|failure| format!("stderr line {line:?} is not JSON: {failure}"))?;
        assert!(record.get("level").is_some(), "{line}");
    }
    for value in [&typed.prefix, &typed.secret] {
        assert!(
            !run.stderr.contains(value),
            "a typed value is in the JSON log"
        );
    }
    Ok(())
}

/// The short-lived commands run with a trace filter, log their router requests and stay
/// silent about `rmcp`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_short_lived_commands_run_with_a_trace_filter() -> TestResult {
    let (address, fake) = FakeRouter::spawn().await?;
    let env = Env::new("")?;
    let password = env.write("router.password", DEFAULT_PASSWORD)?;
    env.write_config(&router("lab", address, &password))?;
    let config = env.path("kcc.toml");
    let mut command = env.command(&[
        "--config",
        config.to_str().ok_or("non-UTF-8 path")?,
        "--json",
        "show",
        "version",
    ]);
    let _: &mut _ = command.env("RUST_LOG", "trace");
    let run = finish(spawning::spawn(&mut command)?)?;
    assert_eq!(run.code, 0_i32, "{run:?}");
    assert!(run.stderr.contains("path=/rci/show/version"), "{run:?}");
    assert_eq!(warnings(&run, RAISED), 0_usize, "{run:?}");
    fake.shutdown().await?;
    Ok(())
}
