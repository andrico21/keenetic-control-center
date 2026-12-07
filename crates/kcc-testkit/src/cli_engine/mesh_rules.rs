//! Simulator grammar of the mesh settings and the automatic-update policy.

use super::{engine::Shape, tokens::starts_with};

/// Classifies the mesh setting and automatic-update lines.
///
/// That is `mws backhaul shutdown`, `mws auto-ap-shutdown`, `mws member <id> update
/// channel <name>` and `components auto-update ...`: a later line of a setting replaces the
/// earlier one, and `no <setting>` removes it.
pub(super) fn shape(command: &[String]) -> Option<Shape> {
    let (identity_words, most) = if starts_with(command, &["mws", "backhaul", "shutdown"]) {
        (3, 3)
    } else if starts_with(command, &["mws", "auto-ap-shutdown"]) {
        (2, 2)
    } else if starts_with(command, &["mws", "member"])
        && command.get(3).is_some_and(|word| word == "update")
        && command.get(4).is_some_and(|word| word == "channel")
    {
        (5, 6)
    } else if starts_with(command, &["components", "auto-update", "disable"]) {
        (3, 3)
    } else if starts_with(command, &["components", "auto-update", "channel"])
        || starts_with(command, &["components", "auto-update", "schedule"])
    {
        (3, 4)
    } else {
        return None;
    };
    (command.len() >= identity_words && command.len() <= most).then_some(Shape {
        context_words: 0,
        identity_words,
        exact_removal: false,
    })
}
