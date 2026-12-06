//! The router options the general page edits: what each is called, which catalog command and
//! descriptor write it is, and whether it can return to the router's default.

use kcc_domain::{
    DomainDescriptor,
    system::{self, conntrack::Kind},
};
use kcc_i18n::{bundle::MessageKey, keys};

use crate::page_kit::action::Operation;

/// A router option of the general page.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Setting {
    /// The caption template.
    Caption,
    /// The CDN mode.
    Cdn,
    /// zRAM.
    Zram,
    /// The hardware accelerator engine.
    Hardware,
    /// The software accelerator engine.
    Software,
    /// The most connections tracked at once.
    MaxEntries,
    /// Whether the connection lockout is switched off.
    LockoutDisable,
    /// How long a locked-out client stays locked out.
    LockoutDuration,
    /// How many connections a public client may hold before the lockout.
    LockoutThreshold,
    /// How many connections trigger the sweep of stale ones.
    SweepThreshold,
}

impl Setting {
    /// Every option, in page order.
    pub(crate) const ALL: [Self; 10] = [
        Self::Caption,
        Self::Cdn,
        Self::Zram,
        Self::Hardware,
        Self::Software,
        Self::MaxEntries,
        Self::LockoutDisable,
        Self::LockoutDuration,
        Self::LockoutThreshold,
        Self::SweepThreshold,
    ];

    /// The conntrack setting, for the five of them.
    pub(crate) const fn kind(self) -> Option<Kind> {
        match self {
            Self::MaxEntries => Some(Kind::MaxEntries),
            Self::LockoutDisable => Some(Kind::LockoutDisable),
            Self::LockoutDuration => Some(Kind::LockoutDuration),
            Self::LockoutThreshold => Some(Kind::LockoutThreshold),
            Self::SweepThreshold => Some(Kind::SweepThreshold),
            Self::Caption | Self::Cdn | Self::Zram | Self::Hardware | Self::Software => None,
        }
    }

    /// The route segment.
    pub(crate) const fn slug(self) -> &'static str {
        match self {
            Self::Caption => "caption",
            Self::Cdn => "cdn",
            Self::Zram => "zram",
            Self::Hardware => "ppe-hardware",
            Self::Software => "ppe-software",
            Self::MaxEntries => "max-entries",
            Self::LockoutDisable => "lockout-disable",
            Self::LockoutDuration => "lockout-duration",
            Self::LockoutThreshold => "lockout-threshold",
            Self::SweepThreshold => "sweep-threshold",
        }
    }

    /// The option named by the route segment `slug`.
    pub(crate) fn from_slug(slug: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|setting| setting.slug() == slug)
    }

    /// The system domain's write, with its audit action id.
    pub(crate) const fn operation(self) -> Operation {
        const SYSTEM: &DomainDescriptor = &system::DESCRIPTOR;
        match self {
            Self::Caption => Operation::write(SYSTEM, "caption", "web.system_caption"),
            Self::Cdn => Operation::write(SYSTEM, "cdn", "web.system_cdn"),
            Self::Zram => Operation::write(SYSTEM, "zram", "web.system_zram"),
            Self::Hardware | Self::Software => {
                Operation::write(SYSTEM, "accelerator", "web.system_accelerator")
            }
            Self::MaxEntries => {
                Operation::write(SYSTEM, "conntrack_max_entries", "web.system_conntrack")
            }
            Self::LockoutDisable => {
                Operation::write(SYSTEM, "conntrack_lockout_disable", "web.system_conntrack")
            }
            Self::LockoutDuration => {
                Operation::write(SYSTEM, "conntrack_lockout_duration", "web.system_conntrack")
            }
            Self::LockoutThreshold => Operation::write(
                SYSTEM,
                "conntrack_lockout_threshold",
                "web.system_conntrack",
            ),
            Self::SweepThreshold => {
                Operation::write(SYSTEM, "conntrack_sweep_threshold", "web.system_conntrack")
            }
        }
    }

    /// The catalog command of the write.
    pub(crate) const fn catalog_path(self) -> &'static str {
        match self {
            Self::Caption => "system caption",
            Self::Cdn => "cloud webui cdn",
            Self::Zram => "system zram",
            Self::Hardware | Self::Software => "ppe",
            Self::MaxEntries => Kind::MaxEntries.catalog_path(),
            Self::LockoutDisable => Kind::LockoutDisable.catalog_path(),
            Self::LockoutDuration => Kind::LockoutDuration.catalog_path(),
            Self::LockoutThreshold => Kind::LockoutThreshold.catalog_path(),
            Self::SweepThreshold => Kind::SweepThreshold.catalog_path(),
        }
    }

    /// The name of the write in the system descriptor.
    pub(crate) const fn write_name(self) -> &'static str {
        match self {
            Self::Caption => "caption",
            Self::Cdn => "cdn",
            Self::Zram => "zram",
            Self::Hardware | Self::Software => "accelerator",
            Self::MaxEntries => Kind::MaxEntries.operation(),
            Self::LockoutDisable => Kind::LockoutDisable.operation(),
            Self::LockoutDuration => Kind::LockoutDuration.operation(),
            Self::LockoutThreshold => Kind::LockoutThreshold.operation(),
            Self::SweepThreshold => Kind::SweepThreshold.operation(),
        }
    }

    /// The row's label and the dialog's title.
    pub(crate) const fn label(self) -> MessageKey {
        match self {
            Self::Caption => keys::WEB_SYSTEM_OPTIONS_CAPTION,
            Self::Cdn => keys::WEB_SYSTEM_OPTIONS_CDN,
            Self::Zram => keys::WEB_SYSTEM_OPTIONS_ZRAM,
            Self::Hardware => keys::WEB_SYSTEM_OPTIONS_PPE_HARDWARE,
            Self::Software => keys::WEB_SYSTEM_OPTIONS_PPE_SOFTWARE,
            Self::MaxEntries => keys::WEB_SYSTEM_OPTIONS_MAX_ENTRIES,
            Self::LockoutDisable => keys::WEB_SYSTEM_OPTIONS_LOCKOUT_DISABLE,
            Self::LockoutDuration => keys::WEB_SYSTEM_OPTIONS_LOCKOUT_DURATION,
            Self::LockoutThreshold => keys::WEB_SYSTEM_OPTIONS_LOCKOUT_THRESHOLD,
            Self::SweepThreshold => keys::WEB_SYSTEM_OPTIONS_SWEEP_THRESHOLD,
        }
    }

    /// The dialog's title.
    pub(super) const fn title(self) -> MessageKey {
        match self {
            Self::Caption => keys::WEB_SYSTEM_OPTIONS_CAPTION_TITLE,
            Self::Cdn => keys::WEB_SYSTEM_OPTIONS_CDN_TITLE,
            Self::Zram => keys::WEB_SYSTEM_OPTIONS_ZRAM_TITLE,
            Self::Hardware | Self::Software => keys::WEB_SYSTEM_OPTIONS_PPE_TITLE,
            Self::MaxEntries
            | Self::LockoutDisable
            | Self::LockoutDuration
            | Self::LockoutThreshold
            | Self::SweepThreshold => keys::WEB_SYSTEM_OPTIONS_CONNTRACK_TITLE,
        }
    }

    /// Whether the router applies a change only after it restarts.
    pub(crate) const fn restart(self) -> bool {
        matches!(
            self,
            Self::Cdn | Self::Zram | Self::Hardware | Self::Software
        )
    }

    /// Whether the row has a Reset: the options with a value of their own that return to
    /// the router's default (zRAM, the engines and the lockout switch are switched off in
    /// their own dialog).
    pub(crate) const fn resettable(self) -> bool {
        match self {
            Self::Caption
            | Self::LockoutDuration
            | Self::LockoutThreshold
            | Self::SweepThreshold => true,
            Self::Cdn
            | Self::Zram
            | Self::Hardware
            | Self::Software
            | Self::MaxEntries
            | Self::LockoutDisable => false,
        }
    }
}
