//! Router file paths: `<volume>:/<name>/<name>`, parsed once at the boundary.

use core::fmt;

use serde::Serialize;

use crate::{DomainError, Result};

/// The most bytes of a path.
const MAX_BYTES: usize = 512;

/// The most names below the volume.
const MAX_DEPTH: usize = 12;

/// The most bytes of one name.
const MAX_NAME: usize = 128;

/// Whether `text` is one safe name: ASCII letters, digits and `_ . + -`, not `.`, `..` or
/// starting with `-` (the router CLI could read that as an option).
fn safe_name(text: &str, longest: usize) -> bool {
    !text.is_empty()
        && text.len() <= longest
        && !text.starts_with('-')
        && !text.bytes().all(|byte| byte == b'.')
        && text
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b'+' | b'-'))
}

/// A file or directory on a router volume, with no traversal, no hostile name and a bounded
/// size; a volume root is `<volume>:`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[expect(
    clippy::module_name_repetitions,
    reason = "front ends import the type unqualified next to other path types"
)]
pub struct FilePath(String);

impl FilePath {
    /// Parses `text` (`Media0:/docs/a.txt`; a trailing slash is dropped).
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::InvalidFilePath`] for a path that is empty, too long or deep,
    /// has no volume, an empty, `.` or `..` name, or a character outside the safe set.
    #[inline]
    pub fn parse(text: &str) -> Result<Self> {
        let invalid = || DomainError::InvalidFilePath;
        let (volume, rest) = text.split_once(':').ok_or_else(invalid)?;
        let names = match rest.trim_end_matches('/') {
            "" => Vec::new(),
            below => below
                .strip_prefix('/')
                .ok_or_else(invalid)?
                .split('/')
                .collect(),
        };
        if text.len() > MAX_BYTES
            || names.len() > MAX_DEPTH
            || !safe_name(volume, 32)
            || !names.iter().all(|name| safe_name(name, MAX_NAME))
        {
            return Err(invalid());
        }
        Ok(Self(
            names
                .iter()
                .fold(format!("{volume}:"), |path, name| format!("{path}/{name}")),
        ))
    }

    /// The path as the router words it.
    #[inline]
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Whether this is a volume root.
    #[inline]
    #[must_use]
    pub fn is_volume(&self) -> bool {
        !self.0.contains('/')
    }

    /// The directory that holds this path; none for a volume root.
    #[inline]
    #[must_use]
    pub fn parent(&self) -> Option<Self> {
        self.0
            .rsplit_once('/')
            .map(|(head, _name)| Self(head.to_owned()))
    }

    /// The last name; the volume's for a root.
    #[inline]
    #[must_use]
    pub fn name(&self) -> &str {
        self.0.rsplit_once('/').map_or(&self.0, |(_, name)| name)
    }

    /// The path of `name` inside this directory.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::InvalidFilePath`] when `name` is not one safe name or the
    /// result is too long or deep.
    #[inline]
    pub fn child(&self, name: &str) -> Result<Self> {
        if !safe_name(name, MAX_NAME) {
            return Err(DomainError::InvalidFilePath);
        }
        Self::parse(&format!("{}/{name}", self.0))
    }
}

impl fmt::Display for FilePath {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}
