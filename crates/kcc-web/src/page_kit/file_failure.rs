//! The failures of the file manager's refusals.

use kcc_domain::DomainError;
use kcc_i18n::{bundle::tr, keys, locale::Locale};

use super::outcome::Failure;

/// The failure of a file manager refusal: its sentence and audit reason.
pub(super) fn of(locale: Locale, error: &DomainError) -> Failure {
    let (key, audit) = match error {
        DomainError::InvalidFilePath => (keys::DOMAINS_FILE_INVALID_PATH, "invalid_path"),
        DomainError::FileKindMismatch => (keys::DOMAINS_FILE_KIND_MISMATCH, "file_kind_mismatch"),
        DomainError::DirectoryNotEmpty => (keys::DOMAINS_FILE_DIR_NOT_EMPTY, "directory_not_empty"),
        DomainError::SystemFile => (keys::DOMAINS_FILE_SYSTEM, "system_file"),
        DomainError::FileTooLarge | _ => (keys::DOMAINS_FILE_TOO_LARGE, "file_too_large"),
    };
    Failure::new(tr(locale, key, None), audit)
}
