//! A report words every reason the planner can give, and each in its own words.
#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    reason = "test contracts"
)]

use core::error::Error;

use kcc_i18n::{bundle::tr, keys, locale::Locale};
use toml::Table;

use super::localized_reason;
use crate::{presets::plan::reason::PresetReason, rules::reason::Reason};

/// The reason keys of every rule of the embedded rule file.
fn rule_reason_keys() -> Result<Vec<String>, Box<dyn Error>> {
    let document: Table = toml::from_str(include_str!("../../rules/rules.toml"))?;
    document
        .get("rule")
        .and_then(toml::Value::as_array)
        .ok_or("the rule file has no rules")?
        .iter()
        .map(|rule| {
            rule.get("reason_key")
                .and_then(toml::Value::as_str)
                .map(str::to_owned)
                .ok_or_else(|| "a rule has no reason key".into())
        })
        .collect()
}

/// The reason keys the engine gives without a rule and that do not mean "unsupported": the
/// fixed ones and the presets'.
fn fixed_reason_keys() -> [&'static str; 10] {
    [
        Reason::DefaultCopy.key(),
        Reason::CopySecret.key(),
        Reason::InstallComponent.key(),
        Reason::ScalarConflict.key(),
        Reason::ManagementReconnect.key(),
        "migration-reason-operator-prune",
        PresetReason::Add.key(),
        PresetReason::AlreadyPresent.key(),
        PresetReason::MirrorRemove.key(),
        PresetReason::NeedsInput.key(),
    ]
}

/// A reason key that falls to the catch-all arm of the report reads "unsupported" on a
/// setting that is skipped, held or copied: only the two reasons that mean it may.
#[test]
fn every_reason_key_has_its_own_text_unless_it_means_unsupported() -> Result<(), Box<dyn Error>> {
    let keys_of_rules = rule_reason_keys()?;
    assert!(!keys_of_rules.is_empty(), "no rule was read");
    for locale in Locale::ALL {
        let unsupported = tr(locale, keys::MIGRATE_REASON_UNSUPPORTED, None);
        for key in keys_of_rules
            .iter()
            .map(String::as_str)
            .chain(fixed_reason_keys())
        {
            assert!(
                localized_reason(key, locale) != unsupported,
                "{key} reads as unsupported in {}",
                locale.tag()
            );
        }
        for key in [
            Reason::UnsupportedCommand.key(),
            PresetReason::Unsupported.key(),
        ] {
            assert_eq!(localized_reason(key, locale), unsupported, "{key}");
        }
    }
    Ok(())
}

/// A one-off action of the source is not part of its identity.
#[test]
fn a_source_action_reads_as_an_action_not_as_identity() {
    for locale in Locale::ALL {
        let action = localized_reason(Reason::SourceAction.key(), locale);
        assert_eq!(action, tr(locale, keys::MIGRATE_REASON_SKIP_ACTION, None));
        assert_ne!(action, tr(locale, keys::MIGRATE_REASON_SKIP_IDENTITY, None));
    }
}
