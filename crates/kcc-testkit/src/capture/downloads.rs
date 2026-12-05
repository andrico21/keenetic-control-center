//! The configuration downloads of a capture, and the choice not to request them.
//!
//! `GET /ci/running-config.txt` and `GET /ci/startup-config.txt` are file downloads, not RCI
//! reads, and a hardware protocol may permit the RCI reads only. [`Downloads::Skip`] (the
//! flag `--no-config-download` of `kcc-capture`) leaves every fixed item whose request
//! downloads a configuration file unread, found by its [`Request`] kind and never by its name,
//! and the manifest lists each of them as skipped with [`NOT_REQUESTED`]. Nothing else of the
//! capture changes: the structured items, the statistics of every interface and the paths of a
//! paths file are read as usual, and the anonymizer learns from them as it always did.

use super::Request;

/// The manifest status of an item the capture was told not to request.
///
/// It is a class of its own: the item was never asked for, so it is neither an error nor a
/// refusal by the router. The router errors keep their own statuses (`not-found`,
/// `Rci { ident, code }`, ...).
pub const NOT_REQUESTED: &str = "not-requested";

/// Whether a capture downloads the router's configuration files.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
#[non_exhaustive]
pub enum Downloads {
    /// Read them like every other item.
    #[default]
    Fetch,
    /// Request none of them; the manifest records each as [`NOT_REQUESTED`].
    Skip,
}

impl Downloads {
    /// Whether an item with `request` is read under this choice.
    #[inline]
    #[must_use]
    pub const fn admits(self, request: &Request) -> bool {
        match self {
            Self::Fetch => true,
            Self::Skip => !request.is_config_download(),
        }
    }
}

#[cfg(test)]
mod plan_tests;
