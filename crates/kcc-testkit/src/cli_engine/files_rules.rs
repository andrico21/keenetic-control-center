//! Simulator grammar of the file manager's `access` permission rows.

use super::{engine::Shape, tokens::starts_with};

/// Classifies `access <directory> <user> [<mode>]`: a row is named by its directory and user,
/// and a later mode replaces the earlier one.
pub(super) fn shape(command: &[String]) -> Option<Shape> {
    (starts_with(command, &["access"]) && matches!(command.len(), 3 | 4)).then_some(Shape {
        context_words: 0,
        identity_words: 3,
        exact_removal: false,
    })
}
