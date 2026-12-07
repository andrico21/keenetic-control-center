//! The validated values of a dynamic DNS profile.
//!
//! Every surface builds a value here before it reaches a planner, so a rule lives once: a
//! profile name, a domain name, an account name, an update URL and an update interval.

use core::fmt;

use serde::Serialize;

/// The most bytes a profile name, a domain label or an account name may have, and the
/// bounds of the other values.
const NAME_BYTES: usize = 32;
/// The longest domain name, as DNS bounds it.
const DOMAIN_BYTES: usize = 253;
/// The longest label of a domain name.
const LABEL_BYTES: usize = 63;
/// The longest account name.
const ACCOUNT_BYTES: usize = 128;
/// The longest update URL.
const URL_BYTES: usize = 512;
/// The shortest update interval, in seconds: a service bans a client that asks more often.
const MINIMUM_SECONDS: u32 = 60;

/// The name of a profile: 1 to 32 letters, digits, `_`, `.` or `-`.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
#[non_exhaustive]
pub struct ProfileName(String);

impl ProfileName {
    /// `text` as a profile name, when it is one.
    #[inline]
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        (1..=NAME_BYTES)
            .contains(&text.len())
            .then_some(text)
            .filter(|name| {
                name.bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b'-'))
            })
            .map(|name| Self(name.to_owned()))
    }

    /// The name.
    #[inline]
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ProfileName {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// The domain name a profile keeps up to date: dot-separated labels of letters, digits, `_`
/// and `-`, none longer than 63 bytes and none starting or ending with `-`, 253 bytes in all.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct DomainName(String);

impl DomainName {
    /// `text` as a domain name, when it is one.
    #[inline]
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        let labels_ok = text.split('.').all(|label| {
            (1..=LABEL_BYTES).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
        });
        (text.len() <= DOMAIN_BYTES && labels_ok).then(|| Self(text.to_owned()))
    }

    /// The name.
    #[inline]
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// The account name of a service: 1 to 128 printable ASCII characters without a space, a
/// quote, a backslash, a semicolon or a pipe.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct AccountName(String);

impl AccountName {
    /// `text` as an account name, when it is one.
    #[inline]
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        printable(text, ACCOUNT_BYTES).then(|| Self(text.to_owned()))
    }

    /// The name.
    #[inline]
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// The URL a custom service is updated through: `http://` or `https://`, then printable ASCII
/// without a space, a quote, a backslash, a semicolon or a pipe, 512 bytes at most.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct UpdateUrl(String);

impl UpdateUrl {
    /// `text` as an update URL, when it is one.
    #[inline]
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        let scheme = text
            .strip_prefix("http://")
            .or_else(|| text.strip_prefix("https://"));
        scheme
            .is_some_and(|rest| !rest.is_empty() && printable(text, URL_BYTES))
            .then(|| Self(text.to_owned()))
    }

    /// The URL.
    #[inline]
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Whether `text` is 1 to `limit` printable ASCII bytes with no space and none of the
/// characters that end or quote a router CLI word.
fn printable(text: &str, limit: usize) -> bool {
    (1..=limit).contains(&text.len())
        && text.bytes().all(|byte| {
            byte.is_ascii_graphic() && !matches!(byte, b'"' | b'\'' | b'\\' | b';' | b'|')
        })
}

/// How often a profile updates its address: whole days, hours, minutes and seconds.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize)]
#[non_exhaustive]
pub struct Interval {
    /// Whole days.
    pub days: u32,
    /// Hours past the days.
    pub hours: u32,
    /// Minutes past the hours.
    pub minutes: u32,
    /// Seconds past the minutes.
    pub seconds: u32,
}

impl Interval {
    /// The interval of `days` (at most 365), `hours` (23), `minutes` (59) and `seconds` (59),
    /// when it is at least a minute.
    #[inline]
    #[must_use]
    pub fn new(days: u32, hours: u32, minutes: u32, seconds: u32) -> Option<Self> {
        let within = days <= 365 && hours <= 23 && minutes <= 59 && seconds <= 59;
        let total = days
            .saturating_mul(86_400)
            .saturating_add(hours.saturating_mul(3_600))
            .saturating_add(minutes.saturating_mul(60))
            .saturating_add(seconds);
        (within && total >= MINIMUM_SECONDS).then_some(Self {
            days,
            hours,
            minutes,
            seconds,
        })
    }

    /// The interval a router reports, as it reports it; no bound applies.
    pub(super) const fn reported(days: u32, hours: u32, minutes: u32, seconds: u32) -> Self {
        Self {
            days,
            hours,
            minutes,
            seconds,
        }
    }

    /// The words of the router's `update-interval` line after its keyword.
    pub(super) fn words(self) -> [String; 8] {
        [
            self.days.to_string(),
            "days".to_owned(),
            self.hours.to_string(),
            "hours".to_owned(),
            self.minutes.to_string(),
            "minutes".to_owned(),
            self.seconds.to_string(),
            "seconds".to_owned(),
        ]
    }
}

#[cfg(test)]
#[expect(
    clippy::missing_panics_doc,
    reason = "test assertions are not rendered API documentation"
)]
mod tests;
