//! Router CLI tokens: conservative unquoted ones, and quoted words.

use kcc_config::quoting::{quote_cli_text, quote_cli_word};
use kcc_rci::ObjectName;
use secrecy::ExposeSecret as _;

use crate::{DomainError, Result};

/// Refuses characters that would introduce another CLI token or command.
///
/// # Errors
///
/// Returns an error when an argument cannot be one safe router CLI word
/// ([`DomainError::InvalidCliToken`]).
pub(crate) fn validate(value: &str) -> Result<()> {
    if value.is_empty()
        || value
            .chars()
            .any(|character| character.is_whitespace() || character.is_control())
        || value.contains(['\'', '"', '\\', ';', '|'])
    {
        return Err(DomainError::InvalidCliToken);
    }
    Ok(())
}

/// The longest a name or an identifier of a router object may be, as the Web forms bound it.
const SHORT_WORD_CHARS: usize = 64;

/// [`validate`] for a name or an identifier: one safe CLI word of at most 64 characters.
///
/// # Errors
///
/// Returns an error when an argument cannot be one such word
/// ([`DomainError::InvalidCliToken`]).
pub(crate) fn validate_short(value: &str) -> Result<()> {
    if value.chars().nth(SHORT_WORD_CHARS).is_some() {
        return Err(DomainError::InvalidCliToken);
    }
    validate(value)
}

/// `value` once [`validate`] accepts it as one unquoted CLI token.
///
/// # Errors
///
/// Returns an error when the catalog refuses a planned request
/// ([`DomainError::Validation`]).
pub(crate) fn token(value: &str) -> Result<&str> {
    validate(value).map(|()| value)
}

/// `value` as a router object name (an identifier such as a pool or access-list name).
///
/// # Errors
///
/// Returns an error when an argument cannot be one safe router CLI word
/// ([`DomainError::InvalidCliToken`]).
pub(crate) fn object_name(value: &str) -> Result<ObjectName> {
    value.parse().map_err(|_error| DomainError::InvalidCliToken)
}

/// `value` as one double-quoted CLI word with `"` and `\` escaped, for a short value (a
/// name, an identifier, an SSID); refuses control characters and values over the shared
/// 256-byte bound.
///
/// # Errors
///
/// Returns an error when an argument cannot be one safe router CLI word
/// ([`DomainError::InvalidCliToken`]).
pub(crate) fn quoted(value: &str) -> Result<String> {
    quote_cli_word(value)
        .map(|word| word.expose_secret().to_owned())
        .map_err(|_error| DomainError::InvalidCliToken)
}

/// `text` as one double-quoted CLI word like [`quoted`], for free text (a description)
/// with no byte bound of its own; refuses control characters.
///
/// # Errors
///
/// Returns an error when an argument cannot be one safe router CLI word
/// ([`DomainError::InvalidCliToken`]).
pub(crate) fn quoted_text(text: &str) -> Result<String> {
    quote_cli_text(text).map_err(|_error| DomainError::InvalidCliToken)
}
