//! The days of a timed schedule action, in the router's own notation.

use core::{fmt, str::FromStr};

use crate::DomainError;

/// The days a schedule action runs on: `*` for every day, or day numbers from 0 (Sunday) to
/// 6 (Saturday) separated by commas, as the router's manual and configuration write them.
///
/// The text is kept as written, so a removal names the router's own row exactly.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ScheduleDays(String);

impl ScheduleDays {
    /// The router's notation.
    #[inline]
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl FromStr for ScheduleDays {
    type Err = DomainError;

    /// # Errors
    ///
    /// Returns [`DomainError::InvalidCliToken`] for any other text.
    #[inline]
    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let listed = || {
            text.split(',')
                .all(|day| matches!(day.as_bytes(), [b'0'..=b'6']))
        };
        if text == "*" || listed() {
            Ok(Self(text.to_owned()))
        } else {
            Err(DomainError::InvalidCliToken)
        }
    }
}

impl fmt::Display for ScheduleDays {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

#[cfg(test)]
#[expect(
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
mod tests {
    use super::ScheduleDays;

    #[test]
    fn a_day_list_or_every_day_is_kept_as_written_and_anything_else_refused() {
        for text in ["*", "0", "1,2,3,4,5", "6,0"] {
            let parsed = text.parse::<ScheduleDays>();
            assert_eq!(parsed.as_ref().map(ScheduleDays::as_str).ok(), Some(text));
        }
        for text in ["", "7", "62", "1,", ",1", "1, 2", "*,1", "mon"] {
            assert!(text.parse::<ScheduleDays>().is_err(), "{text:?}");
        }
    }
}
