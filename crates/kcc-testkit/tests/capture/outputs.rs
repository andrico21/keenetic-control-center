//! Where `kcc-capture` writes: an existing capture is refused before any item is read, and
//! everything it creates is owner-only on Unix. Assertion messages never carry a planted
//! value.
#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    reason = "test code fails by panicking and is not rendered API documentation"
)]

use std::fs;

use kcc_testkit::{FakeRouter, model::Profile};
use tempfile::TempDir;

use super::{
    leaks::{CAPTURE, serve},
    paths::{lines, session_start},
    tests::{TestResult, run_capture},
};

/// An `--out` that already holds the capture directory is refused after the session start
/// and before the first item, and the directory is left as it was.
#[tokio::test(flavor = "multi_thread")]
async fn an_existing_capture_directory_is_refused_before_any_item_is_read() -> TestResult {
    let baseline = session_start().await?;
    let (address, handle) = serve(FakeRouter::builder(Profile::default())).await?;
    let scratch = TempDir::new()?;
    let existing = scratch.path().join("out").join(CAPTURE);
    fs::create_dir_all(&existing)?;
    fs::write(existing.join("kept.txt"), "earlier capture")?;
    let output = run_capture(address, scratch.path(), &[]).await?;
    let mut log = lines(&handle.request_log());
    handle.shutdown().await?;
    assert_eq!(output.status.code(), Some(1_i32), "{output:?}");
    let mut session = baseline;
    session.sort();
    log.sort();
    assert_eq!(log, session, "a request beyond the session start");
    assert_eq!(
        fs::read_to_string(existing.join("kept.txt"))?,
        "earlier capture",
        "the earlier capture is untouched"
    );
    assert_eq!(fs::read_dir(&existing)?.count(), 1, "nothing was added");
    Ok(())
}

/// The output root and the capture directory are owner-only, the files are 0600, and an
/// identifiers file that exists already loses its group and other permissions.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn written_directories_are_owner_only_and_an_existing_list_is_narrowed() -> TestResult {
    use std::{io, os::unix::fs::PermissionsExt as _, path::Path};
    let mode = |path: &Path| -> Result<u32, io::Error> {
        Ok(fs::metadata(path)?.permissions().mode() & 0o777)
    };
    let (address, handle) = serve(FakeRouter::builder(Profile::default())).await?;
    let scratch = TempDir::new()?;
    let identifiers = scratch.path().join("identifiers.txt");
    fs::write(&identifiers, "earlier-line\n")?;
    fs::set_permissions(&identifiers, fs::Permissions::from_mode(0o664))?;
    let extra = [
        "--identifiers-out".to_owned(),
        identifiers.display().to_string(),
    ];
    let output = run_capture(address, scratch.path(), &extra).await?;
    handle.shutdown().await?;
    assert!(output.status.success(), "{output:?}");
    let out = scratch.path().join("out");
    let capture = out.join(CAPTURE);
    assert_eq!(mode(&out)?, 0o700, "the output root");
    assert_eq!(mode(&capture)?, 0o700, "the capture directory");
    for entry in fs::read_dir(&capture)? {
        assert_eq!(mode(&entry?.path())?, 0o600, "a written file");
    }
    assert_eq!(mode(&identifiers)?, 0o600, "the identifiers file");
    assert!(
        fs::read_to_string(&identifiers)?.starts_with("earlier-line\n"),
        "earlier lines are kept"
    );
    Ok(())
}
