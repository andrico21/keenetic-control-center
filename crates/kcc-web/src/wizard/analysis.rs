//! What every wizard's analysis shares: why a source or a target cannot be used, the
//! parsed source configuration, and how the target's model and mode read.

use kcc_i18n::{bundle::tr, keys, locale::Locale};
use kcc_migrate::{inventory::InventoryError, source::SourceConfig};
use kcc_rci::capabilities::{RouterInfo, SystemMode};
use secrecy::{ExposeSecret as _, SecretString};

use super::{refused::parsed, source::Source};

/// Why the analysis could not be made.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Problem {
    /// The source configuration cannot be read.
    Source,
    /// The source names no firmware, and none was typed in.
    FirmwareRequired,
    /// The target runs older firmware than the source.
    FirmwareOlder {
        /// The source's firmware.
        source: String,
        /// The target's firmware.
        target: String,
    },
    /// The target's firmware is below 4.3 or unknown.
    Unsupported,
    /// The target did not answer.
    Unreachable,
}

/// The source configuration in `text`, which `source` supplied.
///
/// # Errors
///
/// Returns [`Problem::Source`] when it does not parse or its checksum does not match; the
/// cause class is logged once.
pub(crate) fn parse_source(text: &SecretString, source: &Source) -> Result<SourceConfig, Problem> {
    parsed(text.expose_secret().as_bytes(), source).map_err(|_refused| Problem::Source)
}

/// The problem an inventory failure means.
pub(crate) fn inventory_problem(error: &InventoryError) -> Problem {
    match error {
        InventoryError::SourceVersionRequired => Problem::FirmwareRequired,
        InventoryError::TargetFirmwareOlder {
            source_version,
            target_version,
        } => Problem::FirmwareOlder {
            source: source_version.to_string(),
            target: target_version.to_string(),
        },
        InventoryError::UnsupportedFirmware | InventoryError::Catalog => Problem::Unsupported,
        other @ (InventoryError::Rci(_)
        | InventoryError::ConfigEncoding
        | InventoryError::Parse(_)
        | _) => {
            tracing::warn!(error = %other, "migration target inventory failed");
            Problem::Unreachable
        }
    }
}

/// The model name and hardware id `info` reports, as far as it does.
pub(crate) fn model_text(info: &RouterInfo) -> String {
    match (info.version.model.as_deref(), info.hw_id()) {
        (Some(name), Some(id)) if !names_hw_id(name, id) => format!("{name} ({id})"),
        (Some(name), _) => name.to_owned(),
        (None, Some(id)) => id.to_owned(),
        (None, None) => String::new(),
    }
}

/// Whether the model name `name` already shows the hardware id `id`: it is `id`, or it
/// carries `(id)` as `Ultra (KN-1811)` does.
pub(crate) fn names_hw_id(name: &str, id: &str) -> bool {
    name == id || name.contains(&format!("({id})"))
}

/// The localized operating mode.
pub(crate) fn mode_text(mode: &SystemMode, locale: Locale) -> String {
    match mode {
        SystemMode::Router => tr(locale, keys::WEB_MIGRATE_MODE_ROUTER, None),
        SystemMode::Extender => tr(locale, keys::WEB_MIGRATE_MODE_EXTENDER, None),
        SystemMode::Ap => tr(locale, keys::WEB_MIGRATE_MODE_AP, None),
        SystemMode::Repeater => tr(locale, keys::WEB_MIGRATE_MODE_REPEATER, None),
        SystemMode::Other(name) => name.clone(),
        _ => tr(locale, keys::WEB_KIT_NOT_REPORTED, None),
    }
}

#[cfg(test)]
#[expect(
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
mod tests {
    use super::names_hw_id;

    /// todo 6: a model names its hardware id when it is the id or carries it in brackets.
    #[test]
    fn a_model_names_its_hardware_id_only_as_itself_or_in_brackets() {
        assert!(names_hw_id("Ultra (KN-1811)", "KN-1811"));
        assert!(names_hw_id("KN-1811", "KN-1811"));
        assert!(!names_hw_id("Keenetic Ultra", "KN-1811"));
        assert!(!names_hw_id("Ultra KN-1811", "KN-1811"));
        assert!(!names_hw_id("Ultra (KN-1811A)", "KN-1811"));
    }
}
