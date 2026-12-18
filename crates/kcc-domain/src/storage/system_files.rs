//! The user-storage rule: what a destructive file manager operation may reach.
//!
//! `erase` and `copy` reach only a path that is both
//!
//! 1. on a volume `show media` lists, by the exact id the router gives it (`flash:`, a volume
//!    the router does not list as media and a case variant of a listed one are system storage
//!    for this rule), and
//! 2. made of names that are not firmware names: with its case folded, no name at any depth
//!    starts with `startup-config`, `running-config`, `default-config` or `firmware` (a prefix
//!    match, so a trailing dot or any suffix does not escape it).
//!
//! The rule is derived from the router's own media listing and a name pattern, never from a
//! model table; the Web, the CLI and MCP reach it through the one planner. Reading (`ls`,
//! `more`) is not bound by it.

use super::{path::FilePath, read_media};
use crate::{DomainError, Result, RouterCtx};

/// The name prefixes of firmware and configuration files, lower case.
const FIRMWARE_NAMES: [&str; 4] = [
    "startup-config",
    "running-config",
    "default-config",
    "firmware",
];

/// Whether `name`, case folded as a lenient file system would, starts with a firmware name.
fn is_firmware_name(name: &str) -> bool {
    let folded = name.to_ascii_lowercase();
    FIRMWARE_NAMES
        .iter()
        .any(|prefix| folded.starts_with(prefix))
}

/// Requires that `path` is user storage: a firmware name nowhere in it, and a listed medium for
/// its volume.
///
/// # Errors
///
/// Returns [`DomainError::SystemFile`] for a firmware name or a volume `show media` does not
/// list, and the read errors of `show media`.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, a single read request; cancellation changes nothing on the router.
pub(super) async fn require_user_storage(router: &RouterCtx, path: &FilePath) -> Result<()> {
    let mut names = path.as_str().split('/');
    let volume = names.next().unwrap_or_default().trim_end_matches(':');
    if names.any(is_firmware_name) {
        return Err(DomainError::SystemFile);
    }
    let listed = read_media(router)
        .await?
        .iter()
        .any(|medium| medium.id.as_deref() == Some(volume));
    if listed {
        Ok(())
    } else {
        Err(DomainError::SystemFile)
    }
}
