//! The one argument the catalog types as hexadecimal digits: the KeenDNS transfer code.

use serde_json::Value;

use crate::{Argument, ArgumentKind};

/// The keyword value that marks an argument written as hexadecimal digits (the manuals'
/// `Hex`).
pub(crate) const HEX_KIND: &str = "Hex";

/// The one argument typed as hexadecimal digits: the transfer code of `ndns book-name`.
///
/// The manuals use the same placeholder for an EEPROM offset and value and a call-history
/// index: a hexadecimal type would make those writable from every surface, so they keep the
/// word the manual gives.
const HEX_ARGUMENT: &str = "transfer-code";

/// The most hexadecimal digits one such argument holds.
pub(crate) const HEX_DIGITS: usize = 128;

/// Whether a keyword argument takes hexadecimal digits: the transfer code, as its documented
/// value says.
pub(crate) fn takes_hex(argument: &Argument) -> bool {
    argument.kind == ArgumentKind::Keyword
        && argument.name == HEX_ARGUMENT
        && argument.values.iter().any(|value| value == HEX_KIND)
}

/// Whether `value` is hexadecimal text of 1 to [`HEX_DIGITS`] digits.
pub(crate) fn hex_text(value: &Value) -> bool {
    value.as_str().is_some_and(|text| {
        (1..=HEX_DIGITS).contains(&text.len()) && text.bytes().all(|byte| byte.is_ascii_hexdigit())
    })
}
