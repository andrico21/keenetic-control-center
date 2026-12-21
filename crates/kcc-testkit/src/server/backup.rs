//! The simulated `system backup reset` and `system backup commit`.
//!
//! Both end a restored configuration backup and both refuse when nothing is restored (assumed:
//! marked in `BEHAVIOUR.md`).

use serde_json::Value;

use super::{Shared, lock};
use crate::tree;

/// Answers `system backup reset` and `system backup commit` for `shared`; none for another
/// command.
pub(super) fn command(shared: &Shared, words: &[&str]) -> Option<Value> {
    let commit = match words {
        ["system", "backup", "reset"] => false,
        ["system", "backup", "commit"] => true,
        _ => return None,
    };
    let restored = lock(&shared.backup_restored).take();
    if restored.is_none() {
        return Some(tree::status("error", "no restored configuration."));
    }
    if commit {
        shared.reboot();
        return Some(tree::status(
            "message",
            "restored configuration committed; rebooting.",
        ));
    }
    Some(tree::status("message", "restored configuration discarded."))
}
