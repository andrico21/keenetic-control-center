//! The values of a lockout policy: the policy kcc sets, the counters a service reports, the policy
//! a configuration line holds and one service's row.

use core::ops::RangeInclusive;

use serde::{Deserialize, Serialize};

use super::Service;
use crate::{Result, lenient, system::setting::invalid};

/// The numbers the router's own default policy holds: 5 failed sign-ins, 15 minutes locked out,
/// 3 minutes observed (the CLI manual's defaults, and the sample configuration it prints).
pub const DEFAULT: (u32, u32, u32) = (5, 15, 3);

/// The ranges the CLI manual gives one service's policy numbers.
///
/// Duration and observation window are in minutes. They are read from the KeeneticOS 5.1 manual
/// of the catalog's sources; the 5.2 manual is assumed to hold the same ranges.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct Bounds {
    /// The failed sign-ins that trigger the lockout.
    pub threshold: RangeInclusive<u32>,
    /// The minutes a source stays locked out.
    pub duration: RangeInclusive<u32>,
    /// The minutes the failed sign-ins are counted over.
    pub observation_window: RangeInclusive<u32>,
}

impl Bounds {
    /// The ranges of `service`: the web interface, SSH and Telnet take 4 to 20 failed sign-ins,
    /// the FTP server 3 to 20 and the VPN server 2 to 20, a lockout of 1 to 60 minutes (the VPN
    /// server 1 to 120) and an observation window of 1 to 10 minutes (the VPN server 1 to 20).
    pub(super) const fn of(service: Service) -> Self {
        match service {
            Service::Http | Service::Ssh | Service::Telnet => Self {
                threshold: 4..=20,
                duration: 1..=60,
                observation_window: 1..=10,
            },
            Service::Ftp => Self {
                threshold: 3..=20,
                duration: 1..=60,
                observation_window: 1..=10,
            },
            Service::VpnServer => Self {
                threshold: 2..=20,
                duration: 1..=120,
                observation_window: 1..=20,
            },
        }
    }

    /// The first number of `policy` outside its range, named as the catalog names the argument.
    #[inline]
    #[must_use]
    pub fn refused(&self, policy: Policy) -> Option<&'static str> {
        if !self.threshold.contains(&policy.threshold) {
            Some("threshold")
        } else if !self.duration.contains(&policy.duration) {
            Some("duration")
        } else if !self.observation_window.contains(&policy.observation_window) {
            Some("observation-window")
        } else {
            None
        }
    }
}

/// A lockout policy kcc sets.
///
/// After `threshold` failed sign-ins within the observation window the source is locked out for
/// the duration. Every number is at least 1: the router reads a 0 as the return to its default,
/// so kcc never sends one as a number.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub struct Policy {
    /// The failed sign-ins that trigger the lockout.
    threshold: u32,
    /// The minutes a source stays locked out.
    duration: u32,
    /// The minutes the failed sign-ins are counted over.
    observation_window: u32,
}

impl Policy {
    /// The policy of `threshold` failures in `observation_window` minutes, locking for
    /// `duration` minutes. The range of each number belongs to the service
    /// ([`Service::bounds`]) and is checked by the planner.
    ///
    /// # Errors
    ///
    /// Returns [`crate::DomainError::Validation`] for a number that is 0.
    #[inline]
    pub fn new(threshold: u32, duration: u32, observation_window: u32) -> Result<Self> {
        if threshold == 0 {
            return Err(invalid("threshold"));
        }
        if duration == 0 {
            return Err(invalid("duration"));
        }
        if observation_window == 0 {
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

    /// The minutes a source stays locked out.
    #[inline]
    #[must_use]
    pub const fn duration(self) -> u32 {
        self.duration
    }

    /// The minutes the failed sign-ins are counted over.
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
    /// The minutes a source stays locked out.
    pub duration: Option<u64>,
    /// The minutes the failed sign-ins are counted over.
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
