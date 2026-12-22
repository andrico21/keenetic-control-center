//! How the wizard words a classified setting: what happens to it and why.

use fluent_bundle::FluentArgs;
use kcc_i18n::{
    bundle::{MessageKey, tr},
    keys,
    locale::Locale,
};
use kcc_migrate::rules::{
    ClassifiedItem, Disposition,
    evidence::Evidence,
    reason::{NeededInput, Reason},
};

use super::warnings::component;

/// What the review says happens to a setting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Fate {
    /// Migrated as it is, or changed by a map or a typed password.
    Migrated,
    /// Its value differs from the router's; a choice is needed.
    Conflict,
    /// It waits for an input: a password or a component.
    Input,
    /// Left out: it describes the source's hardware or identity.
    Skipped,
    /// The router's firmware has no such command.
    Unsupported,
    /// The user left it out.
    Excluded,
}

impl Fate {
    /// Every fate, in filter order.
    pub(super) const ALL: [Self; 6] = [
        Self::Migrated,
        Self::Conflict,
        Self::Input,
        Self::Skipped,
        Self::Unsupported,
        Self::Excluded,
    ];

    /// The fate named `slug`.
    pub(super) fn from_slug(slug: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|fate| fate.slug() == slug)
    }

    /// The fate of `item`, given whether it conflicts and whether it was left out.
    pub(super) const fn of(item: &ClassifiedItem, conflict: bool, excluded: bool) -> Self {
        if excluded {
            return Self::Excluded;
        }
        if conflict {
            return Self::Conflict;
        }
        match item.disposition {
            Disposition::Copy | Disposition::Remap => Self::Migrated,
            Disposition::Conflict => Self::Conflict,
            Disposition::NeedsInput => Self::Input,
            Disposition::SkipHardware | Disposition::SkipIdentity => Self::Skipped,
            Disposition::Unsupported | _ => Self::Unsupported,
        }
    }

    /// The fate's name in links and data attributes.
    pub(super) const fn slug(self) -> &'static str {
        match self {
            Self::Migrated => "migrated",
            Self::Conflict => "conflict",
            Self::Input => "input",
            Self::Skipped => "skipped",
            Self::Unsupported => "unsupported",
            Self::Excluded => "excluded",
        }
    }

    /// The fate's label.
    pub(super) const fn label(self) -> MessageKey {
        match self {
            Self::Migrated => keys::WEB_MIGRATE_FATE_MIGRATED,
            Self::Conflict => keys::WEB_MIGRATE_FATE_CONFLICT,
            Self::Input => keys::WEB_MIGRATE_FATE_INPUT,
            Self::Skipped => keys::WEB_MIGRATE_FATE_SKIPPED,
            Self::Unsupported => keys::WEB_MIGRATE_FATE_UNSUPPORTED,
            Self::Excluded => keys::WEB_MIGRATE_FATE_EXCLUDED,
        }
    }
}

/// The choice made for a setting whose value differs from the router's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Resolution {
    /// No choice yet.
    Undecided,
    /// The source's value replaces the router's.
    Source,
    /// The router keeps its value.
    Router,
}

/// Why `item` has its fate, in `locale`; `conflict` holds the choice made for a setting
/// whose value differs from the router's.
pub(super) fn reason(
    item: &ClassifiedItem,
    conflict: Option<Resolution>,
    locale: Locale,
) -> String {
    let mut args = FluentArgs::new();
    let key = match (conflict, item.reason) {
        (Some(Resolution::Source), _) => keys::WEB_MIGRATE_REASON_CONFLICT_SOURCE,
        (Some(Resolution::Router), _) => keys::WEB_MIGRATE_REASON_CONFLICT_ROUTER,
        (Some(Resolution::Undecided), _) | (None, Reason::ScalarConflict) => {
            keys::WEB_MIGRATE_REASON_CONFLICT
        }
        (None, Reason::PasswordRealm) => {
            args.set("name", password_user(item).to_owned());
            if item.disposition == Disposition::NeedsInput {
                keys::WEB_MIGRATE_REASON_PASSWORD
            } else {
                keys::WEB_MIGRATE_REASON_PASSWORD_SET
            }
        }
        (None, Reason::InstallComponent) => {
            args.set("name", component(item).unwrap_or_default().to_owned());
            keys::WEB_MIGRATE_REASON_COMPONENT
        }
        (None, Reason::DefaultCopy | Reason::CopySecret | Reason::NonCriticalDescription) => {
            keys::MIGRATE_REASON_COPY
        }
        (None, Reason::PrivateNumbersCopy) => keys::MIGRATE_REASON_PRIVATE_NUMBERS,
        (None, Reason::RemapReference) => keys::MIGRATE_REASON_REMAP,
        (
            None,
            Reason::HardwareLed
            | Reason::HardwareButton
            | Reason::HardwareUsb
            | Reason::HardwareRadio
            | Reason::HardwarePrinter
            | Reason::HardwareInterface
            | Reason::HardwareTelephony
            | Reason::BoundMwsMember
            | Reason::HardwareEntware,
        ) => keys::MIGRATE_REASON_SKIP_HARDWARE,
        (None, Reason::DiagnosticCapture) => keys::MIGRATE_REASON_SKIP_DIAGNOSTICS,
        (
            None,
            Reason::IdentityNdns
            | Reason::IdentityCloud
            | Reason::IdentityCertificate
            | Reason::IdentityMws
            | Reason::PreflightAgreement
            | Reason::KernelTunable
            | Reason::IdentityMac,
        ) => keys::MIGRATE_REASON_SKIP_IDENTITY,
        (None, Reason::SourceAction) => keys::MIGRATE_REASON_SKIP_ACTION,
        (None, Reason::ManagementReconnect | Reason::ReviewRequired) => {
            keys::MIGRATE_REASON_NEEDS_INPUT
        }
        (None, Reason::UnsupportedCommand) => keys::MIGRATE_REASON_UNSUPPORTED,
        (None, Reason::HardwareOnTarget) => keys::MIGRATE_REASON_HARDWARE_ON_TARGET,
        (None, Reason::HardwareOnTargetByName) => keys::MIGRATE_REASON_HARDWARE_ON_TARGET_BY_NAME,
        (None, Reason::HardwareMissingOnTarget) => keys::MIGRATE_REASON_HARDWARE_MISSING,
        (None, Reason::OperatorIncluded) => keys::MIGRATE_REASON_INCLUDED,
        (None, Reason::WifiPasswordHeld) => keys::MIGRATE_REASON_WIFI_PASSWORD_HELD,
        (None, Reason::NtceProfileHeld) => keys::MIGRATE_REASON_NTCE_PROFILE_HELD,
        (None, Reason::KeywordProfileHeld) => keys::MIGRATE_REASON_KEYWORD_PROFILE_HELD,
        (None, Reason::VolumePath) => keys::MIGRATE_REASON_VOLUME_PATH,
        (None, Reason::NvoxLineHeld) => keys::MIGRATE_REASON_NVOX_LINE_HELD,
        (None, Reason::NvoxFilterHeld) => keys::MIGRATE_REASON_NVOX_FILTER_HELD,
        (None, Reason::TunnelHeld) => keys::MIGRATE_REASON_TUNNEL_HELD,
        (None, Reason::UplinkHeld) => keys::MIGRATE_REASON_UPLINK_HELD,
        (None, Reason::TrackingHeld) => keys::MIGRATE_REASON_TRACKING_HELD,
    };
    tr(locale, key, Some(&args))
}

/// What the target answered about the hardware of a setting, as the review says it.
pub(super) const fn evidence_text(evidence: Evidence) -> MessageKey {
    match evidence {
        Evidence::Matches => keys::MIGRATE_EVIDENCE_MATCHES,
        Evidence::Differs => keys::MIGRATE_EVIDENCE_DIFFERS,
        Evidence::TargetLacks => keys::MIGRATE_EVIDENCE_TARGET_LACKS,
        Evidence::NotAsked => keys::MIGRATE_EVIDENCE_NOT_ASKED,
    }
}

/// The router user whose password `item` depends on, or nothing.
pub(super) fn password_user(item: &ClassifiedItem) -> &str {
    match &item.input {
        Some(NeededInput::Password { user }) => user,
        Some(NeededInput::Install { component: _ } | NeededInput::ReconnectUrl) | None => "",
    }
}

#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
#[expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
mod tests {
    use alloc::collections::{BTreeMap, BTreeSet};
    use core::error::Error;

    use kcc_config::config_text::parse;
    use kcc_i18n::{bundle::tr, keys, locale::Locale};
    use kcc_migrate::{
        maps::{InterfaceMap, PortMap, RadioMap},
        rules::{
            ClassificationChoices, ClassificationTarget, ClassifiedItem, InterfaceInventory,
            classify,
        },
    };

    use super::reason;

    /// The last classified line of `text` against a target with one port and no components.
    fn last_item(text: &str) -> Result<ClassifiedItem, Box<dyn Error>> {
        let source = parse(text)?;
        let target = parse("")?;
        let (installed, overwrites) = (BTreeSet::new(), BTreeSet::new());
        let interfaces = BTreeSet::from(["GigabitEthernet0/3".to_owned()]);
        let (ports, radios, names) = (
            PortMap::default(),
            RadioMap::default(),
            InterfaceMap::default(),
        );
        let passwords = BTreeMap::new();
        let choices = ClassificationChoices::new(&ports, &radios, &names, &passwords, &overwrites);
        let view = ClassificationTarget::new(
            None,
            &target,
            &installed,
            None,
            InterfaceInventory::Available(&interfaces),
        );
        let items = classify(&source, view, &choices)?;
        Ok(items.last().ok_or("no item")?.clone())
    }

    /// W5-08: a bridge member the target lacks reads as skipped hardware.
    ///
    /// The wizard did not list this engine reason, so it read as "unsupported" through a
    /// wildcard arm.
    #[test]
    fn a_missing_bridge_member_reads_as_skipped_hardware() -> Result<(), Box<dyn Error>> {
        let member = last_item("interface Bridge0 include GigabitEthernet0/4\n")?;

        assert_eq!(
            reason(&member, None, Locale::En),
            tr(Locale::En, keys::MIGRATE_REASON_SKIP_HARDWARE, None)
        );
        Ok(())
    }

    /// A one-off action of the source reads as an action, not as part of its identity.
    #[test]
    fn a_source_action_reads_as_an_action() -> Result<(), Box<dyn Error>> {
        let action = last_item("easyconfig pppoe start\n")?;

        assert_eq!(
            reason(&action, None, Locale::En),
            tr(Locale::En, keys::MIGRATE_REASON_SKIP_ACTION, None)
        );
        Ok(())
    }
}
