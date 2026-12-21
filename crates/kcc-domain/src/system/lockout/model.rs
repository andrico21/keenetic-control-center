//! The values of a lockout policy: the policy kcc sets, the counters a service reports, the policy
//! a configuration line holds and one service's row.

use serde::{Deserialize, Serialize};

use super::{MAX_SECONDS, MAX_THRESHOLD, Service};
use crate::{Result, lenient, system::setting::invalid};

/// A lockout policy kcc sets: after `threshold` failed sign-ins within the observation window
/// the source is locked out for the duration. Every number is at least 1.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub struct Policy {
    /// The failed sign-ins that trigger the lockout.
    threshold: u32,
    /// The seconds a source stays locked out.
    duration: u32,
    /// The seconds the failed sign-ins are counted over.
    observation_window: u32,
}

impl Policy {
    /// The policy of `threshold` failures in `observation_window` seconds, locking for
    /// `duration` seconds.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::Validation`] for a number that is 0 or above its bound
    /// ([`MAX_THRESHOLD`], [`MAX_SECONDS`]).
    #[inline]
    pub fn new(threshold: u32, duration: u32, observation_window: u32) -> Result<Self> {
        if !(1..=MAX_THRESHOLD).contains(&threshold) {
            return Err(invalid("threshold"));
        }
        if !(1..=MAX_SECONDS).contains(&duration) {
            return Err(invalid("duration"));
        }
        if !(1..=MAX_SECONDS).contains(&observation_window) {
            return Err(invalid("observation-window"));
        }
        Ok(Self {
            threshold,
            duration,
            observation_window,
        })
    }

    /// The failed sign-ins that trigger the lockout.
    #[inline]
    #[must_use]
    pub const fn threshold(self) -> u32 {
        self.threshold
    }

    /// The seconds a source stays locked out.
    #[inline]
    #[must_use]
    pub const fn duration(self) -> u32 {
        self.duration
    }

    /// The seconds the failed sign-ins are counted over.
    #[inline]
    #[must_use]
    pub const fn observation_window(self) -> u32 {
        self.observation_window
    }
}

/// The counters a service reports, as `show ... lockout-policy` answers them.
#[derive(Clone, Debug, Default, PartialEq, Deserialize, Serialize)]
#[serde(default)]
#[non_exhaustive]
pub struct Stats {
    /// Sources locked out now.
    #[serde(rename = "current-blocked", deserialize_with = "lenient::opt_number")]
    pub current_blocked: Option<u64>,
    /// Sources under observation now.
    #[serde(
        rename = "current-quarantine",
        deserialize_with = "lenient::opt_number"
    )]
    pub current_quarantine: Option<u64>,
    /// Sources locked out since the router started.
    #[serde(rename = "total-blocked", deserialize_with = "lenient::opt_number")]
    pub total_blocked: Option<u64>,
    /// The hourly rate of lockouts.
    #[serde(
        rename = "total-blocked-per-hour",
        deserialize_with = "lenient::opt_number"
    )]
    pub total_blocked_per_hour: Option<u64>,
}

/// The policy a configuration line holds; a number the line lacks is `None`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize)]
#[non_exhaustive]
pub struct Configured {
    /// The failed sign-ins that trigger the lockout.
    pub threshold: Option<u64>,
    /// The seconds a source stays locked out.
    pub duration: Option<u64>,
    /// The seconds the failed sign-ins are counted over.
    pub observation_window: Option<u64>,
}

/// One service's policy and counters.
#[derive(Clone, Debug, PartialEq, Serialize)]
#[non_exhaustive]
pub struct Lockout {
    /// The service.
    pub service: Service,
    /// The configured policy, none while the service runs the router's default.
    pub configured: Option<Configured>,
    /// The counters, when the router reports them.
    pub stats: Option<Stats>,
}
