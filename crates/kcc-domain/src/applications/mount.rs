//! A place on a volume, `<volume>:/<path>`: how a share, a media directory and the torrent
//! client's downloads name where they are.

use crate::{DomainError, Result, cli_token};

/// The longest place kcc writes, in bytes.
const MOUNT_BYTES: usize = 256;

/// A place on a volume that is one safe CLI word and cannot climb out of its volume.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct Mount(String);

impl Mount {
    /// The place `text` names.
    ///
    /// The volume is whatever the router calls its volumes (a label or an id); kcc does not
    /// check it against the volumes the router lists.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::InvalidCliToken`] for text that is not one word, is longer than
    /// [`MOUNT_BYTES`], has no volume before the first `:` or no path starting with `/` after
    /// it, or has a `..` segment.
    pub(super) fn parse(text: &str) -> Result<Self> {
        cli_token::validate(text)?;
        let Some((volume, path)) = text.split_once(':') else {
            return Err(DomainError::InvalidCliToken);
        };
        let climbs = path.split('/').any(|segment| segment == "..");
        if text.len() > MOUNT_BYTES || volume.is_empty() || !path.starts_with('/') || climbs {
            return Err(DomainError::InvalidCliToken);
        }
        Ok(Self(text.to_owned()))
    }

    /// The place as the router's word.
    pub(super) fn word(&self) -> &str {
        &self.0
    }
}
