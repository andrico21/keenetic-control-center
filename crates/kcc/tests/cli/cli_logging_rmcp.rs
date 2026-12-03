//! kcc holds `rmcp`, which logs the arguments of every MCP call at DEBUG and TRACE, at INFO
//! in every filter it builds (todo 41 fix round).

use core::error::Error;
use std::{io::Write as _, process::Stdio};

use kcc_testkit::{DEFAULT_PASSWORD, FakeRouter};
use serde_json::json;

use super::{
    spawning,
    support::{Env, Run, TestResult, finish, router},
};

/// Runs `kcc mcp stdio` on `env` with `filter` as `RUST_LOG` (none when empty), feeds it
/// `lines` and returns what it wrote.
fn stdio(env: &Env, filter: &str, lines: &[String]) -> Result<Run, Box<dyn Error>> {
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
    for line in lines {
        writeln!(stdin, "{line}")?;
    }
    stdin.flush()?;
    drop(stdin);
    finish(child)
}

/// The messages of a client that initializes and then calls `kcc_rci_help` with a line
/// holding `marker`.
fn session(marker: &str) -> Vec<String> {
    vec![
        json!({"jsonrpc":"2.0","id":1_u32,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"logging","version":"1"}}}).to_string(),
        json!({"jsonrpc":"2.0","method":"notifications/initialized"}).to_string(),
        json!({"jsonrpc":"2.0","id":2_u32,"method":"tools/call","params":{"name":"kcc_rci_help","arguments":{"host":"lab-1","prefix":format!("user admin password {marker} ")}}}).to_string(),
    ]
}

/// An environment that serves stdio MCP to an administrator, with `extra` config.
fn lab(extra: &str) -> Result<Env, Box<dyn Error>> {
    Env::new(&format!(
        "[mcp]\nstdio_enabled = true\nstdio_role = \"admin\"\n{extra}"
    ))
}

/// A `RUST_LOG` that would make `rmcp` log the arguments of a call stops `kcc mcp stdio`
/// before it serves, and says why; one that holds `rmcp` down is served.
#[test]
fn a_rust_log_that_raises_rmcp_is_refused_by_the_servers() -> TestResult {
    let env = lab("")?;
    for filter in [
        "trace",
        "debug",
        "info,rmcp=debug",
        "rmcp_server_kit::auth=trace",
    ] {
        let run = stdio(&env, filter, &[])?;
        assert_ne!(run.code, 0_i32, "{filter}: {run:?}");
        assert!(
            run.stderr.contains("RUST_LOG") && run.stderr.contains("rmcp=info"),
            "{filter}: {run:?}"
        );
    }
    let served = stdio(
        &env,
        "debug,rmcp=info,rmcp_server_kit=info",
        &session("planted"),
    )?;
    assert_eq!(served.code, 0_i32, "{served:?}");
    assert!(served.stdout.contains("\"id\":1"), "{served:?}");
    Ok(())
}

/// A configured `log_level` of `trace` is held down for `rmcp` with one WARN, and the line a
/// client typed into a tool reaches no log line.
#[test]
fn a_configured_trace_filter_does_not_log_the_typed_line() -> TestResult {
    let env = lab("\n[observability]\nlog_level = \"trace\"\n")?;
    let marker = format!("planted{}", 6_u8.pow(3));
    let run = stdio(&env, "", &session(&marker))?;
    assert_eq!(run.code, 0_i32, "{run:?}");
    assert!(
        run.stdout.contains("\"id\":2"),
        "the call was answered: {run:?}"
    );
    assert!(
        run.stderr.contains("held at INFO"),
        "one WARN says the filter was held: {run:?}"
    );
    assert!(
        !run.stderr.contains(&marker),
        "no typed word in the log: {}",
        run.stderr
    );
    Ok(())
}

/// The short-lived commands drop an `rmcp` directive above INFO from `RUST_LOG` and say so.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_short_lived_commands_hold_rmcp_and_say_so() -> TestResult {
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
    assert!(
        run.stderr.contains("held at INFO") && run.stderr.contains("rmcp=info"),
        "{run:?}"
    );
    fake.shutdown().await?;
    Ok(())
}
