//! Why a configuration is refused, as a class that names no value.
//!
//! A refusal never carries the file's text, a hash, a name or a value of the
//! configuration: only the class, where the file came from and, for text that does not
//! parse, the line number.

/// Where a refused configuration came from.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum PathKind {
    /// Downloaded from a router.
    Router,
    /// Uploaded by the operator.
    Upload,
    /// Read from a stored backup.
    Backup,
}

impl PathKind {
    /// The name the log carries.
    #[inline]
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Router => "router",
            Self::Upload => "upload",
            Self::Backup => "backup",
        }
    }
}

/// Why kcc refuses a configuration.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
#[expect(
    clippy::module_name_repetitions,
    reason = "the class of a refusal is named for what it classifies"
)]
pub enum RefusalClass {
    /// The bytes are not UTF-8 text.
    NotUtf8,
    /// The `Md5 checksum` header differs from the MD5 of the exact bytes after the header
    /// lines.
    DigestDiffers,
    /// The text does not parse as a configuration.
    DoesNotParse {
        /// The one-based line that does not parse.
        line: usize,
    },
    /// The configuration is larger than kcc accepts.
    TooLarge,
}

impl RefusalClass {
    /// The name the log carries.
    #[inline]
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::NotUtf8 => "not_utf8",
            Self::DigestDiffers => "digest_differs",
            Self::DoesNotParse { line: _ } => "does_not_parse",
            Self::TooLarge => "too_large",
        }
    }

    /// Logs the refusal once at WARN: where the configuration came from, the router when
    /// known, the class and, for text that does not parse, the line.
    #[inline]
    pub fn warn(self, path: PathKind, router: Option<&str>) {
        match self {
            Self::DoesNotParse { line } => tracing::warn!(
                path = path.name(),
                router,
                cause = self.name(),
                line,
                "configuration refused"
            ),
            Self::NotUtf8 | Self::DigestDiffers | Self::TooLarge => tracing::warn!(
                path = path.name(),
                router,
                cause = self.name(),
                "configuration refused"
            ),
        }
    }
}
