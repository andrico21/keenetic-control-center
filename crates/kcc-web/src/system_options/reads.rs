//! What the router reports for the options, and the value each option holds.

use kcc_domain::{
    DomainError, RouterCtx,
    system::{
        self,
        caption::{self, Caption, Template as CaptionTemplate},
        conntrack::{self, Conntrack},
        models::SystemMode,
        performance::{self, CdnMode, Performance},
    },
};

use super::{form::Current, setting::Setting};
use crate::page_kit::read_failure::{ReadProblem, domain_problem};

/// What the router reports for the options; each part holds why its read failed, so an
/// option is never shown from a read that did not happen.
#[derive(Debug)]
pub(super) struct Reads {
    /// The caption.
    caption: Result<Caption, ReadProblem>,
    /// The performance options.
    performance: Result<Performance, ReadProblem>,
    /// The conntrack limits.
    conntrack: Result<Conntrack, ReadProblem>,
    /// The operating mode; none on firmware that has none.
    mode: Result<Option<SystemMode>, ReadProblem>,
}

impl Reads {
    /// Reads the options of the router of `domain`.
    // NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned
    // router session. Apart from that, reads only.
    pub(super) async fn read(domain: &RouterCtx) -> Self {
        let problem = |error: DomainError| domain_problem(&error);
        let mode = if domain.catalog.lookup("show system mode").is_some() {
            system::read_system_mode(domain)
                .await
                .map(Some)
                .map_err(problem)
        } else {
            Ok(None)
        };
        Self {
            caption: caption::read(domain).await.map_err(problem),
            performance: performance::read(domain).await.map_err(problem),
            conntrack: conntrack::read(domain).await.map_err(problem),
            mode,
        }
    }

    /// The configured value of `setting`: its word or number and whether it is on.
    ///
    /// # Errors
    ///
    /// Returns why the read that holds the value failed.
    pub(super) fn current(&self, setting: Setting) -> Result<Current, &ReadProblem> {
        Ok(match setting {
            Setting::Caption => Current::new(
                self.caption
                    .as_ref()?
                    .template
                    .clone()
                    .unwrap_or_else(|| CaptionTemplate::Default.word().to_owned()),
                false,
            ),
            Setting::Cdn => Current::new(
                self.performance
                    .as_ref()?
                    .cdn
                    .clone()
                    .unwrap_or_else(|| CdnMode::Auto.word().to_owned()),
                false,
            ),
            Setting::Zram => {
                let zram = &self.performance.as_ref()?.zram;
                Current::new(
                    zram.size.map_or_else(String::new, |size| size.to_string()),
                    zram.enabled == Some(true),
                )
            }
            Setting::Hardware | Setting::Software => {
                let word = if setting == Setting::Hardware {
                    "hardware"
                } else {
                    "software"
                };
                Current::new(
                    String::new(),
                    self.performance
                        .as_ref()?
                        .engines
                        .iter()
                        .any(|on| on == word),
                )
            }
            Setting::MaxEntries
            | Setting::LockoutDisable
            | Setting::LockoutDuration
            | Setting::LockoutThreshold
            | Setting::SweepThreshold => {
                let limits = &self.conntrack.as_ref()?.limits;
                let configured = setting
                    .kind()
                    .and_then(|kind| conntrack::configured(limits, kind));
                Current::new(
                    configured
                        .as_ref()
                        .and_then(serde_json::Value::as_u64)
                        .map_or_else(String::new, |number| number.to_string()),
                    configured.and_then(|value| value.as_bool()) == Some(true),
                )
            }
        })
    }

    /// The operating mode, when the router has one.
    ///
    /// # Errors
    ///
    /// Returns why the mode could not be read.
    pub(super) fn mode(&self) -> Result<Option<&SystemMode>, &ReadProblem> {
        self.mode.as_ref().map(Option::as_ref)
    }

    /// The distinct reasons reads failed, in reading order.
    pub(super) fn problems(&self) -> Vec<ReadProblem> {
        let mut found = Vec::new();
        for problem in [
            self.caption.as_ref().err(),
            self.performance.as_ref().err(),
            self.conntrack.as_ref().err(),
            self.mode.as_ref().err(),
        ]
        .into_iter()
        .flatten()
        {
            if !found.contains(problem) {
                found.push(problem.clone());
            }
        }
        found
    }

    /// Whether `held`, the value of `setting`, is one of its own, so a reset would change
    /// something.
    pub(super) fn configured(setting: Setting, held: &Current) -> bool {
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
///
/// # Errors
///
/// Returns why the read that holds the value failed.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned
// router session. Apart from that, reads only.
pub(crate) async fn current(domain: &RouterCtx, setting: Setting) -> Result<Current, ReadProblem> {
    Reads::read(domain)
        .await
        .current(setting)
        .map_err(Clone::clone)
}
