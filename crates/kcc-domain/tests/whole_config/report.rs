//! The value-free coverage report each check appends to.

use std::{env, fs::OpenOptions, io::Write as _, path::PathBuf};

use crate::capture::TestResult;

/// The variable naming the Markdown report file (an absolute path).
const REPORT: &str = "KCC_COVERAGE_REPORT";

/// Appends `section` to the report file when `KCC_COVERAGE_REPORT` names one, and logs
/// it at INFO either way.
pub(crate) fn append(section: &str) -> TestResult {
    tracing::info!("coverage report section:\n{section}");
    let Some(raw) = env::var_os(REPORT) else {
        return Ok(());
    };
    let path = PathBuf::from(raw);
    if !path.is_absolute() {
        return Err(format!("{REPORT} must be an absolute path").into());
    }
    let mut file = OpenOptions::new().create(true).append(true).open(path)?;
    file.write_all(section.as_bytes())?;
    file.write_all(b"\n")?;
    Ok(())
}
