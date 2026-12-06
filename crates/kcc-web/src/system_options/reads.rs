//! What the router reports for the options, and the value each option holds.

use kcc_domain::{
    RouterCtx,
    system::{
        self,
        caption::{self, Caption, Template as CaptionTemplate},
        conntrack::{self, Conntrack},
        models::SystemMode,
        performance::{self, CdnMode, Performance},
    },
};

use super::{form::Current, setting::Setting};

/// What the router reports for the options; a read that failed leaves its part unreported.
#[derive(Debug, Default)]
pub(super) struct Reads {
    /// The caption.
    caption: Option<Caption>,
    /// The performance options.
    performance: Option<Performance>,
    /// The conntrack limits.
    conntrack: Option<Conntrack>,
    /// The operating mode.
    mode: Option<SystemMode>,
}

impl Reads {
    /// Reads the options of the router of `domain`.
    // NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned
    // router session. Apart from that, reads only.
    pub(super) async fn read(domain: &RouterCtx) -> Self {
        let mode = if domain.catalog.lookup("show system mode").is_some() {
            system::read_system_mode(domain).await.ok()
        } else {
            None
        };
        Self {
            caption: caption::read(domain).await.ok(),
            performance: performance::read(domain).await.ok(),
            conntrack: conntrack::read(domain).await.ok(),
            mode,
        }
    }

    /// The configured value of `setting`: its word or number and whether it is on.
    pub(super) fn current(&self, setting: Setting) -> Current {
        let performance = self.performance.as_ref();
        let limits = self.conntrack.as_ref().map(|state| &state.limits);
        match setting {
            Setting::Caption => Current::new(
                self.caption
                    .as_ref()
                    .and_then(|read| read.template.clone())
                    .unwrap_or_else(|| CaptionTemplate::Default.word().to_owned()),
                false,
            ),
            Setting::Cdn => Current::new(
                performance
                    .and_then(|read| read.cdn.clone())
                    .unwrap_or_else(|| CdnMode::Auto.word().to_owned()),
                false,
            ),
            Setting::Zram => Current::new(
                performance
                    .and_then(|read| read.zram.size)
                    .map_or_else(String::new, |size| size.to_string()),
                performance.is_some_and(|read| read.zram.enabled == Some(true)),
            ),
            Setting::Hardware | Setting::Software => {
                let word = if setting == Setting::Hardware {
                    "hardware"
                } else {
                    "software"
                };
                Current::new(
                    String::new(),
                    performance.is_some_and(|read| read.engines.iter().any(|on| on == word)),
                )
            }
            Setting::MaxEntries
            | Setting::LockoutDisable
            | Setting::LockoutDuration
            | Setting::LockoutThreshold
            | Setting::SweepThreshold => {
                let configured = setting
                    .kind()
                    .zip(limits)
                    .and_then(|(kind, found)| conntrack::configured(found, kind));
                Current::new(
                    configured
                        .as_ref()
                        .and_then(serde_json::Value::as_u64)
                        .map_or_else(String::new, |number| number.to_string()),
                    configured.and_then(|value| value.as_bool()) == Some(true),
                )
            }
        }
    }

    /// The operating mode, when the router reports one.
    pub(super) const fn mode(&self) -> Option<&SystemMode> {
        self.mode.as_ref()
    }

    /// Whether `setting` has a value of its own, so a reset would change something.
    pub(super) fn configured(&self, setting: Setting) -> bool {
        let held = self.current(setting);
        match setting {
            Setting::Caption => held.text() != CaptionTemplate::Default.word(),
            Setting::LockoutDisable => held.on(),
            Setting::MaxEntries
            | Setting::LockoutDuration
            | Setting::LockoutThreshold
            | Setting::SweepThreshold => !held.text().is_empty(),
            Setting::Cdn | Setting::Zram | Setting::Hardware | Setting::Software => false,
        }
    }
}

/// The current value of `setting` on the router of `domain`, for its dialog.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned
// router session. Apart from that, reads only.
pub(crate) async fn current(domain: &RouterCtx, setting: Setting) -> Current {
    Reads::read(domain).await.current(setting)
}
