//! Read-only migration source loading.

use alloc::collections::BTreeSet;
use core::{fmt, fmt::Write as _, str, str::FromStr as _};

use kcc_config::config_text::{
    Ast, CliLine, ConfigHeader, Node, ParseError, Token, flatten, parse,
};
use kcc_rci::{RciError, capabilities::RouterInfo, version::FirmwareVersion};
use md5::{Digest as _, Md5};
use thiserror::Error;

use crate::{
    refusal::{PathKind, RefusalClass},
    rules::telephony::lists_numbered,
};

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
    clippy::partial_pub_fields,
    reason = "the plan names the parsed aggregate SourceConfig; its line numbering is set only by `without`"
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
    /// The whole-source numbers of the lines kept, when lines were left out
    /// ([`without`](Self::without)).
    numbering: Option<Numbering>,
    /// The call filter lists left out, as SIP line and list.
    left_out_lists: BTreeSet<(String, String)>,
}

/// How the lines of a source with lines left out are numbered in the whole source.
#[derive(Clone, Debug)]
struct Numbering {
    /// The number in the whole source of each line kept.
    kept: Vec<usize>,
    /// How many lines the whole source has.
    whole: usize,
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
            numbering: None,
            left_out_lists: BTreeSet::new(),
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

    /// Whether this configuration was saved by the router whose own configuration names
    /// `target_model` in the `Model` of its header.
    ///
    /// Both must name a model and spell it exactly alike: a saved configuration spells its
    /// router's model as that router's own configuration does (`show version` spells it
    /// another way, so it is never compared), and a model one letter apart is another model.
    /// No table of models stands between them.
    #[inline]
    #[must_use]
    pub fn is_saved_from(&self, target_model: Option<&str>) -> bool {
        self.header
            .model
            .as_deref()
            .zip(target_model)
            .is_some_and(|(saved, own)| !saved.trim().is_empty() && saved == own)
    }

    /// The source without the lines numbered in `left_out` and the contexts they empty.
    ///
    /// Lines are numbered in configuration order, as [`flatten`] numbers them. The result
    /// keeps the numbers its lines had: [`number_of`](Self::number_of) gives a line's
    /// number in the whole source, and everything the planner reports about the source
    /// (items, phases, blocked lines) is numbered that way. A number the source has no line
    /// for names nothing. A call filter list left out is remembered, so that the planner
    /// still holds its switches.
    #[inline]
    #[must_use]
    pub fn without(&self, left_out: &BTreeSet<usize>) -> Self {
        let mut kept = Vec::new();
        let mut trimmed = self.clone();
        trimmed
            .left_out_lists
            .extend(lists_numbered(&flatten(&self.ast), left_out));
        retain_lines(&mut trimmed.ast.nodes, left_out, &mut 0_usize, &mut kept);
        trimmed.numbering = Some(Numbering {
            kept: kept.iter().map(|&index| self.number_of(index)).collect(),
            whole: self.whole_len(),
        });
        trimmed
    }

    /// The call filter lists left out of this source ([`without`](Self::without)).
    pub(crate) const fn left_out_lists(&self) -> &BTreeSet<(String, String)> {
        &self.left_out_lists
    }

    /// How many lines the whole source has: this source's lines and those left out of it.
    #[inline]
    #[must_use]
    pub fn whole_len(&self) -> usize {
        self.numbering
            .as_ref()
            .map_or_else(|| flatten(&self.ast).len(), |numbering| numbering.whole)
    }

    /// The number in the whole source of this source's line `index`.
    #[inline]
    #[must_use]
    pub fn number_of(&self, index: usize) -> usize {
        self.numbering.as_ref().map_or(index, |numbering| {
            numbering.kept.get(index).copied().unwrap_or(index)
        })
    }

    /// The lines of this source whose number in the whole source is in `numbers`, as
    /// indices of this source's own lines.
    #[inline]
    #[must_use]
    pub fn positions_of(&self, numbers: &BTreeSet<usize>) -> BTreeSet<usize> {
        self.numbering.as_ref().map_or_else(
            || numbers.clone(),
            |numbering| {
                numbering
                    .kept
                    .iter()
                    .enumerate()
                    .filter(|(_, number)| numbers.contains(number))
                    .map(|(index, _)| index)
                    .collect()
            },
        )
    }

    /// The scalar keys of the lines numbered in `overwrite`: each line's words without the
    /// last one, its value, as the engine compares a setting with the target's.
    ///
    /// The numbers are this source's own lines, in configuration order.
    #[inline]
    #[must_use]
    pub fn overwrite_keys(&self, overwrite: &BTreeSet<usize>) -> BTreeSet<String> {
        flatten(&self.ast)
            .iter()
            .enumerate()
            .filter(|(index, _line)| overwrite.contains(index))
            .filter_map(|(_index, line)| scalar_key(line))
            .collect()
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

/// A setting's words without its last one, the value.
fn scalar_key(line: &CliLine) -> Option<String> {
    let words = line
        .tokens
        .iter()
        .flat_map(|token| match token {
            Token::Word(word) => vec![word.as_str()],
            Token::Ns3(payload) => vec!["ns3", payload.as_str()],
            _ => Vec::new(),
        })
        .collect::<Vec<_>>();
    words.split_last().map(|(_value, key)| key.join(" "))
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
