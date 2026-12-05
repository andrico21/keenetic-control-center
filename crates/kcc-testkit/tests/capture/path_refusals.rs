//! `kcc-capture --paths-file` refusals against the fake router.
//!
//! A refused list reads nothing: a malformed one never contacts the router, one with a path
//! above a read stops after the session start, and the serial allow-list still gates the
//! run. Assertion messages never carry a planted value.
#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    reason = "test code fails by panicking and is not rendered API documentation"
)]

use core::{error::Error, net::SocketAddr};
use std::{
    fs,
    path::Path,
    process::{Command, Output},
};

use kcc_testkit::{
    DEFAULT_PASSWORD, FakeRouter,
    model::{Model, Profile},
};
use tempfile::TempDir;
use tokio::task::spawn_blocking;

use super::{
    leaks::serve,
    paths::{lines, paths_args, session_start, session_start_of},
    tests::{TestResult, run_capture},
};

/// The serial of the KN-3810 fake router.
const HOPPER_SERIAL: &str = "S0000000000003";

/// A list with one path above a read refuses the whole run: nothing but the session start
/// reaches the router, and nothing is written.
#[tokio::test(flavor = "multi_thread")]
async fn a_path_above_read_refuses_the_whole_run_before_any_item_is_read() -> TestResult {
    let baseline = session_start().await?;
    let (address, handle) = serve(FakeRouter::builder(Profile::default())).await?;
    let scratch = TempDir::new()?;
    let identifiers = scratch.path().join("identifiers.txt");
    let mut extra = paths_args(scratch.path(), "show rc mdns\nip http port\n")?;
    extra.extend([
        "--identifiers-out".to_owned(),
        identifiers.display().to_string(),
    ]);
    let output = run_capture(address, scratch.path(), &extra).await?;
    let log = lines(&handle.request_log());
    handle.shutdown().await?;
    assert_eq!(output.status.code(), Some(1_i32), "{output:?}");
    assert!(
        log.iter().all(|line| baseline.contains(line)),
        "a request beyond the session start: {log:?}"
    );
    assert!(!scratch.path().join("out").exists(), "nothing is written");
    assert!(!identifiers.exists(), "no identifiers file");
    Ok(())
}

/// A read of the deny list is refused like a path above a read: the whole run, after the
/// session start and before the first item, with nothing written.
///
/// The whole configuration, a radio scan and two active tests are reads of the catalog that
/// a capture under the read-only protocol never sends.
#[tokio::test(flavor = "multi_thread")]
async fn a_read_on_the_deny_list_refuses_the_whole_run_before_any_item_is_read() -> TestResult {
    let mut baseline = session_start().await?;
    baseline.sort();
    for denied in [
        "show running-config",
        "show startup-config",
        "show site-survey",
        "show self-test",
        "show interface cable-diagnostics",
    ] {
        let (address, handle) = serve(FakeRouter::builder(Profile::default())).await?;
        let scratch = TempDir::new()?;
        let extra = paths_args(scratch.path(), &format!("show rc mdns\n{denied}\n"))?;
        let output = run_capture(address, scratch.path(), &extra).await?;
        let mut log = lines(&handle.request_log());
        handle.shutdown().await?;
        assert_eq!(output.status.code(), Some(1_i32), "{output:?}");
        log.sort();
        assert_eq!(log, baseline, "a request beyond the session start");
        assert!(!scratch.path().join("out").exists(), "nothing is written");
    }
    Ok(())
}

/// A path the router's own catalog does not know refuses the whole run, though another
/// model's catalog knows it: nothing but the session start reaches the router.
///
/// `show system caption` is a read of a KN-1811 on 5.1 and unknown to a KN-3810 on 5.1, so
/// a check against the commands of every model together would admit it.
#[tokio::test(flavor = "multi_thread")]
async fn a_path_unknown_to_the_routers_own_model_refuses_the_whole_run() -> TestResult {
    let profile = Profile::latest(Model::Kn3810);
    let mut baseline = session_start_of(profile, HOPPER_SERIAL).await?;
    let (address, handle) = serve(FakeRouter::builder(profile)).await?;
    let scratch = TempDir::new()?;
    let mut extra = paths_args(scratch.path(), "show system caption\n")?;
    extra.extend(["--allow-serial".to_owned(), HOPPER_SERIAL.to_owned()]);
    let output = run_capture(address, scratch.path(), &extra).await?;
    let mut log = lines(&handle.request_log());
    handle.shutdown().await?;
    assert_eq!(output.status.code(), Some(1_i32), "{output:?}");
    baseline.sort();
    log.sort();
    assert_eq!(log, baseline, "a request beyond the session start");
    assert!(!scratch.path().join("out").exists(), "nothing is written");
    Ok(())
}

/// A malformed list (a repeated path, an over-long line, a `no` form, no path) is refused
/// before the router is contacted.
#[tokio::test(flavor = "multi_thread")]
async fn a_malformed_list_is_refused_before_the_router_is_contacted() -> TestResult {
    let (address, handle) = serve(FakeRouter::builder(Profile::default())).await?;
    let long = format!("show {}", "a".repeat(120));
    for text in [
        "show rc mdns\nshow rc mdns\n".to_owned(),
        format!("{long}\n"),
        "no show version\n".to_owned(),
        "# nothing\n".to_owned(),
    ] {
        let scratch = TempDir::new()?;
        let extra = paths_args(scratch.path(), &text)?;
        let output = run_capture(address, scratch.path(), &extra).await?;
        assert_eq!(output.status.code(), Some(1_i32), "{output:?}");
        assert!(!scratch.path().join("out").exists(), "nothing is written");
    }
    assert!(handle.request_log().is_empty(), "the router was contacted");
    handle.shutdown().await?;
    Ok(())
}

/// Runs `kcc-capture` with `--paths-file` and the given serial argument (none when `None`).
#[expect(
    clippy::disallowed_methods,
    reason = "the test runs the kcc-capture binary itself: its exit status is the contract"
)]
async fn run_with_serial(
    address: SocketAddr,
    scratch: &Path,
    serial: Option<&str>,
) -> Result<Output, Box<dyn Error>> {
    let password = scratch.join("password");
    fs::write(&password, format!("{DEFAULT_PASSWORD}\n"))?;
    let mut command = Command::new(env!("CARGO_BIN_EXE_kcc-capture"));
    let _: &mut Command = command
        .arg("--url")
        .arg(format!("http://{address}"))
        .arg("--password-file")
        .arg(&password)
        .arg("--out")
        .arg(scratch.join("out"))
        .arg("--allow-loopback")
        .args(paths_args(scratch, "show rc mdns\n")?);
    if let Some(listed) = serial {
        let _: &mut Command = command.arg("--allow-serial").arg(listed);
    }
    Ok(spawn_blocking(move || command.output()).await??)
}

/// The live contract is unchanged: a serial outside the allow-list stops a paths run before
/// any item is read, and a run without `--allow-serial` never contacts the router.
#[tokio::test(flavor = "multi_thread")]
async fn the_serial_allow_list_still_gates_a_paths_run() -> TestResult {
    let baseline = session_start().await?;
    let (address, handle) = serve(FakeRouter::builder(Profile::default())).await?;
    let scratch = TempDir::new()?;
    let unlisted = run_with_serial(address, scratch.path(), None).await?;
    assert!(!unlisted.status.success(), "{unlisted:?}");
    assert!(handle.request_log().is_empty(), "the router was contacted");
    let other = run_with_serial(address, scratch.path(), Some("S9999999999999")).await?;
    let log = lines(&handle.request_log());
    handle.shutdown().await?;
    assert_eq!(other.status.code(), Some(1_i32), "{other:?}");
    assert!(
        log.iter().all(|line| baseline.contains(line)),
        "a request beyond the session start: {log:?}"
    );
    assert!(!scratch.path().join("out").exists(), "nothing is written");
    Ok(())
}
