//! Which system options the router applies only after it restarts.

use crate::ChangeOp;

/// The catalog commands the router applies only after it restarts.
const AT_RESTART: [&str; 3] = ["cloud webui cdn", "system zram", "ppe"];

/// Whether the router applies the catalog command `path` only after it restarts: kcc never
/// restarts it, so the caller says that the change waits for one.
#[inline]
#[must_use]
pub fn needed(path: &str) -> bool {
    AT_RESTART.contains(&path)
}

/// Whether the router applies the change `operation` plans only after it restarts.
#[inline]
#[must_use]
pub fn waits(operation: &ChangeOp) -> bool {
    operation
        .requests
        .iter()
        .any(|request| needed(&request.path))
}
