//! What a refused source says: the message naming the cause class, and the line a
//! configuration that does not parse stops at. Never a value of the file.

use fluent_bundle::FluentArgs;
use kcc_i18n::{
    bundle::{MessageKey, tr},
    keys,
    locale::Locale,
};
use kcc_migrate::{
    refusal::{PathKind, RefusalClass},
    source::SourceConfig,
};

use super::source::Source;

/// A refusal of a source and the words it is told in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Refused {
    /// The message.
    key: MessageKey,
    /// The line of a configuration that does not parse.
    line: Option<usize>,
}

impl Refused {
    /// The refusal of a configuration of class `class` that came by `path`.
    pub(crate) const fn of(class: RefusalClass, path: PathKind) -> Self {
        let (key, line) = match class {
            RefusalClass::NotUtf8 => (keys::WEB_MIGRATE_SOURCE_ERROR_UTF8, None),
            RefusalClass::DigestDiffers => (keys::WEB_MIGRATE_SOURCE_ERROR_DIGEST, None),
            RefusalClass::DoesNotParse { line } => {
                (keys::WEB_MIGRATE_SOURCE_ERROR_PARSE, Some(line))
            }
            RefusalClass::TooLarge | _ => match path {
                PathKind::Router => (keys::WEB_MIGRATE_SOURCE_ERROR_ROUTER_LARGE, None),
                PathKind::Upload | PathKind::Backup | _ => {
                    (keys::WEB_MIGRATE_SOURCE_ERROR_LARGE, None)
                }
            },
        };
        Self { key, line }
    }

    /// The message in `locale`.
    pub(crate) fn text(self, locale: Locale) -> String {
        let mut args = FluentArgs::new();
        if let Some(line) = self.line {
            args.set("line", line);
        }
        tr(locale, self.key, Some(&args))
    }
}

impl From<MessageKey> for Refused {
    fn from(key: MessageKey) -> Self {
        Self { key, line: None }
    }
}

/// The configuration in `bytes`, the text of `source`.
///
/// # Errors
///
/// Returns the refusal naming the cause class, after logging it once at WARN.
pub(crate) fn parsed(bytes: &[u8], source: &Source) -> Result<SourceConfig, Refused> {
    SourceConfig::read(bytes, source.path(), source.router()).map_err(|error| {
        error.class().map_or_else(
            || Refused::from(keys::WEB_MIGRATE_SOURCE_ERROR_READ),
            |class| Refused::of(class, source.path()),
        )
    })
}
