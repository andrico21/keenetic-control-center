//! Dynamic DNS profile shapes and the wireless access-list address lines of an interface.

use super::{LeafRule, leaf, starts_with};

/// Dynamic DNS profile context shapes: each option is one line, set or cleared.
pub(super) const PROFILE_RULES: &[LeafRule] = &[
    leaf(&["type"], 1, Some(2), 1),
    leaf(&["domain"], 1, Some(2), 1),
    leaf(&["username"], 1, Some(2), 1),
    leaf(&["password"], 1, Some(3), 1),
    leaf(&["url"], 1, Some(2), 1),
    leaf(&["send-address"], 1, Some(1), 1),
    leaf(&["update-interval"], 1, Some(9), 1),
];

/// Whether `words` is one address line of a wireless access list: each address is its own
/// line, replaced and removed by itself.
pub(super) fn is_access_list_address(words: &[String]) -> bool {
    starts_with(words, &["mac", "access-list", "address"])
}
