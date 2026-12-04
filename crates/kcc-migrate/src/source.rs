//! Read-only migration source loading.

use alloc::collections::BTreeSet;
use core::{fmt, fmt::Write as _, str, str::FromStr as _};

use kcc_config::config_text::{Ast, ConfigHeader, Node, ParseError, parse};
use kcc_rci::{RciError, capabilities::RouterInfo, version::FirmwareVersion};
use md5::{Digest as _, Md5};
use thiserror::Error;

use crate::refusal::{PathKind, RefusalClass};

/// One item that must be supplied by an operator before migration can continue safely.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum NeededInput {
    /// Source firmware version is absent or malformed.
    FirmwareVersion,
}

impl fmt::Display for NeededInput {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::FirmwareVersion => f.write_str("needs-input: firmware-version"),
        }
    }
}

/// Parsed migration source and any identity detected without mutating a router.
#[derive(Clone, Debug)]
#[non_exhaustive]
#[expect(
    clippy::module_name_repetitions,
    reason = "the plan names the parsed aggregate SourceConfig"
)]
pub struct SourceConfig {
    /// Parsed configuration header.
    pub header: ConfigHeader,
    /// Parsed startup configuration.
    pub ast: Ast,
    /// Live-router identity, or header-derived identity when enough data is known.
    pub info: Option<RouterInfo>,
    /// Parsed source firmware version.
    pub firmware: Option<FirmwareVersion>,
    /// Operator inputs still required.
    pub needs_input: Vec<NeededInput>,
}

impl SourceConfig {
    /// Parses configuration bytes and validates an advertised MD5 checksum.
    ///
    /// The checksum covers the exact bytes after the leading `! $$$ ` header lines (a
    /// router's file uses CRLF line endings and its digest keeps them).
    ///
    /// # Errors
    ///
    /// Returns an error for non-UTF-8 input, a carriage return that does not end a CRLF,
    /// malformed configuration text, or a checksum mismatch.
    #[inline]
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, SourceError> {
        let text = str::from_utf8(bytes).map_err(|_error| SourceError::InvalidUtf8)?;
        if let Some(line) = bare_cr_line(bytes) {
            return Err(SourceError::BareCarriageReturn { line });
        }
        let ast = parse(text)?;
        verify_checksum(bytes, &ast.header)?;
        let header = ast.header.clone();
        let firmware = header
            .version
            .as_deref()
            .and_then(|value| FirmwareVersion::from_str(value).ok());
        let mut needs_input = Vec::new();
        if firmware.is_none() {
            needs_input.push(NeededInput::FirmwareVersion);
        }
        Ok(Self {
            header,
            ast,
            info: None,
            firmware,
            needs_input,
        })
    }

    /// Parses the configuration that came by `path` (from `router`, when known).
    ///
    /// As [`from_bytes`](Self::from_bytes), and logs one WARN naming the cause class when
    /// the configuration is refused.
    ///
    /// # Errors
    ///
    /// The errors of [`from_bytes`](Self::from_bytes).
    #[inline]
    pub fn read(bytes: &[u8], path: PathKind, router: Option<&str>) -> Result<Self, SourceError> {
        Self::from_bytes(bytes).inspect_err(|error| {
            if let Some(class) = error.class() {
                class.warn(path, router);
            }
        })
    }

    /// Whether the header's `Model` names the router that reports `model` in `show version`
    /// or `hw_id` as its hardware id: a saved configuration spells either.
    ///
    /// The names are compared as the routers print them, ignoring case and surrounding
    /// space; no table of models stands between them.
    #[inline]
    #[must_use]
    pub fn is_saved_from(&self, model: Option<&str>, hw_id: Option<&str>) -> bool {
        self.header
            .model
            .as_deref()
            .map(str::trim)
            .filter(|saved| !saved.is_empty())
            .is_some_and(|saved| {
                [model, hw_id]
                    .into_iter()
                    .flatten()
                    .any(|actual| actual.trim().eq_ignore_ascii_case(saved))
            })
    }

    /// The source without the lines numbered in `left_out` and the contexts they empty, and
    /// the number in `self` of each line kept.
    ///
    /// Lines are numbered in configuration order, as [`flatten`](kcc_config::config_text::flatten)
    /// numbers them. The second value holds, for each line of the first, its number in
    /// `self`. A number the source has no line for names nothing.
    #[inline]
    #[must_use]
    pub fn without(&self, left_out: &BTreeSet<usize>) -> (Self, Vec<usize>) {
        let mut kept = Vec::new();
        let mut trimmed = self.clone();
        retain_lines(&mut trimmed.ast.nodes, left_out, &mut 0_usize, &mut kept);
        (trimmed, kept)
    }

    /// Returns the source firmware after applying an explicit operator override.
    #[inline]
    #[must_use]
    pub const fn firmware_or(&self, explicit: Option<FirmwareVersion>) -> Option<FirmwareVersion> {
        match self.firmware {
            Some(version) => Some(version),
            None => explicit,
        }
    }
}

/// Source loading failures.
#[derive(Debug, Error)]
#[non_exhaustive]
#[expect(
    clippy::module_name_repetitions,
    reason = "the public error type identifies its source domain"
)]
pub enum SourceError {
    /// Uploaded bytes are not UTF-8 configuration text.
    #[error("source configuration is not UTF-8")]
    InvalidUtf8,
    /// Configuration syntax is malformed.
    #[error("source configuration does not parse at line {}", .0.line())]
    Parse(#[from] ParseError),
    /// A carriage return that does not end a CRLF: the parser would read such text as one
    /// line.
    #[error("source configuration has a bare carriage return at line {line}")]
    BareCarriageReturn {
        /// One-based line of the first one.
        line: usize,
    },
    /// Header checksum differs from the configuration body.
    #[error("source configuration checksum does not match its text")]
    ChecksumMismatch,
    /// Live authentication failed; upload a configuration file instead.
    #[error("live source authentication failed; use an uploaded configuration file")]
    UseUploadedFile,
    /// Other read-only RCI failure.
    #[error("live source could not be read")]
    Rci(#[from] RciError),
    /// Backup ids require the caller's backup store.
    #[error("backup source must be resolved by the backup store")]
    BackupNotResolved,
}

impl SourceError {
    /// The class of a refusal of the configuration itself; `None` for a failure to reach
    /// or authenticate to its source.
    #[inline]
    #[must_use]
    pub const fn class(&self) -> Option<RefusalClass> {
        match self {
            Self::InvalidUtf8 => Some(RefusalClass::NotUtf8),
            Self::Parse(error) => Some(RefusalClass::DoesNotParse { line: error.line() }),
            Self::BareCarriageReturn { line } => Some(RefusalClass::DoesNotParse { line: *line }),
            Self::ChecksumMismatch => Some(RefusalClass::DigestDiffers),
            Self::UseUploadedFile | Self::Rci(_) | Self::BackupNotResolved => None,
        }
    }
}

/// Removes the lines numbered in `left_out` below `nodes`, counting lines in configuration
/// order from `next` and recording the numbers of the lines kept.
fn retain_lines(
    nodes: &mut Vec<Node>,
    left_out: &BTreeSet<usize>,
    next: &mut usize,
    kept: &mut Vec<usize>,
) {
    nodes.retain_mut(|node| {
        if node.children.is_empty() {
            let index = *next;
            *next = next.saturating_add(1);
            let keep = !left_out.contains(&index);
            if keep {
                kept.push(index);
            }
            keep
        } else {
            retain_lines(&mut node.children, left_out, next, kept);
            !node.children.is_empty()
        }
    });
}

/// The one-based line of the first carriage return in `bytes` that does not end a CRLF.
fn bare_cr_line(bytes: &[u8]) -> Option<usize> {
    let at = (0..bytes.len()).find(|index| {
        bytes.get(*index) == Some(&b'\r') && bytes.get(index.saturating_add(1)) != Some(&b'\n')
    })?;
    Some(bytes.get(..at)?.split(|byte| *byte == b'\n').count())
}

/// The bytes after the leading header lines of a configuration.
///
/// A line is a header line when it starts, after optional whitespace, with `! $$$ `; the
/// header ends at the first line that is not one. Every byte is kept, line endings included.
pub(crate) fn body_of(bytes: &[u8]) -> &[u8] {
    let mut start = 0_usize;
    for line in bytes.split_inclusive(|byte| *byte == b'\n') {
        if !line.trim_ascii_start().starts_with(b"! $$$ ") {
            break;
        }
        start = start.saturating_add(line.len());
    }
    bytes.get(start..).unwrap_or_default()
}

/// The lowercase hex MD5 of `bytes`.
pub(crate) fn md5_hex(bytes: &[u8]) -> String {
    let mut hex = String::with_capacity(32);
    for byte in Md5::digest(bytes) {
        let _result = write!(hex, "{byte:02x}");
    }
    hex
}

/// Checks the header checksum against the exact bytes after the header lines.
///
/// # Errors
///
/// Returns [`SourceError::ChecksumMismatch`] when the advertised digest differs.
fn verify_checksum(bytes: &[u8], header: &ConfigHeader) -> Result<(), SourceError> {
    let Some(expected) = header.md5.as_deref() else {
        return Ok(());
    };
    if md5_hex(body_of(bytes)).eq_ignore_ascii_case(expected.trim()) {
        Ok(())
    } else {
        Err(SourceError::ChecksumMismatch)
    }
}
