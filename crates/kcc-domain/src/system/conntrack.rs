//! Connection tracking limits (`ip conntrack`).
//!
//! Evidence (run-9 capture of a KN-1811 on 5.1.10): `show rc ip conntrack` answers
//! `{ip: {conntrack: {max-entries, lockout: {disable, duration, threshold: {public}},
//! sweep: {threshold}}}}` and `show ip conntrack lockout` `{active, enabled, max-size,
//! time-left, usage}` (the counts: [`usage`]). Catalog: `ip conntrack max-entries <n>` has no `no` form;
//! `lockout disable`, `lockout duration <n>`, `lockout threshold public <n>` and
//! `sweep threshold <n>` have one, which returns the limit to the router's default.

use kcc_app::permissions::Permission;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::setting::{self, invalid, without, words};
use crate::{ChangeOp, DomainError, Result, RouterCtx, decode, rc_nodes, read_show};

pub mod usage;

/// The connections the router tracks now.
pub type Usage = usage::Usage;

/// One conntrack setting.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[non_exhaustive]
pub enum Kind {
    /// The most connections tracked at once.
    MaxEntries,
    /// Whether the lockout of overloading clients is off.
    LockoutDisable,
    /// How long a locked-out client stays locked out.
    LockoutDuration,
    /// How many connections a public client may hold before the lockout.
    LockoutThreshold,
    /// How many connections trigger the sweep of stale ones.
    SweepThreshold,
}

impl Kind {
    /// Every setting.
    pub const ALL: [Self; 5] = [
        Self::MaxEntries,
        Self::LockoutDisable,
        Self::LockoutDuration,
        Self::LockoutThreshold,
        Self::SweepThreshold,
    ];

    /// The catalog command words of the setting.
    #[inline]
    #[must_use]
    pub const fn words(self) -> &'static [&'static str] {
        match self {
            Self::MaxEntries => &["ip", "conntrack", "max-entries"],
            Self::LockoutDisable => &["ip", "conntrack", "lockout", "disable"],
            Self::LockoutDuration => &["ip", "conntrack", "lockout", "duration"],
            Self::LockoutThreshold => &["ip", "conntrack", "lockout", "threshold", "public"],
            Self::SweepThreshold => &["ip", "conntrack", "sweep", "threshold"],
        }
    }

    /// The catalog command of the setting.
    #[inline]
    #[must_use]
    pub const fn catalog_path(self) -> &'static str {
        match self {
            Self::MaxEntries => "ip conntrack max-entries",
            Self::LockoutDisable => "ip conntrack lockout disable",
            Self::LockoutDuration => "ip conntrack lockout duration",
            Self::LockoutThreshold => "ip conntrack lockout threshold public",
            Self::SweepThreshold => "ip conntrack sweep threshold",
        }
    }

    /// The write operation's name in the system descriptor.
    #[inline]
    #[must_use]
    pub const fn operation(self) -> &'static str {
        match self {
            Self::MaxEntries => "conntrack_max_entries",
            Self::LockoutDisable => "conntrack_lockout_disable",
            Self::LockoutDuration => "conntrack_lockout_duration",
            Self::LockoutThreshold => "conntrack_lockout_threshold",
            Self::SweepThreshold => "conntrack_sweep_threshold",
        }
    }

    /// Whether the setting is a number (the other is a switch).
    #[inline]
    #[must_use]
    pub const fn numeric(self) -> bool {
        !matches!(self, Self::LockoutDisable)
    }

    /// Whether the catalog documents a `no` form that returns the setting to its default.
    #[inline]
    #[must_use]
    pub const fn resettable(self) -> bool {
        !matches!(self, Self::MaxEntries)
    }
}

/// The smallest connection table kcc sets: a table below it fills with the connections of a
/// few clients and drops new ones, kcc's own session included.
pub const MIN_MAX_ENTRIES: u32 = 4_096;

/// A conntrack limit: a count from 1 to `i32::MAX`.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub struct Limit(u32);

impl Limit {
    /// The limit `value`.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::Validation`] for 0 or a value above `i32::MAX`.
    #[inline]
    pub fn new(value: u32) -> Result<Self> {
        if (1..=i32::MAX.unsigned_abs()).contains(&value) {
            Ok(Self(value))
        } else {
            Err(invalid("value"))
        }
    }

    /// The limit.
    #[inline]
    #[must_use]
    pub const fn get(self) -> u32 {
        self.0
    }
}

/// The lockout's state, as `show ip conntrack lockout` reports it.
#[derive(Clone, Debug, Default, PartialEq, Deserialize, Serialize)]
#[serde(default)]
#[non_exhaustive]
pub struct Lockout {
    /// Whether a lockout is running now.
    pub active: Option<bool>,
    /// Whether the lockout is enabled.
    pub enabled: Option<bool>,
    /// The table size the lockout guards.
    #[serde(rename = "max-size")]
    pub max_size: Option<u64>,
    /// Seconds left of the running lockout.
    #[serde(rename = "time-left")]
    pub time_left: Option<u64>,
    /// The connections tracked now; none when not reported or of another kind.
    #[serde(deserialize_with = "usage::lenient")]
    pub usage: Option<Usage>,
}

/// The configured limits, as `show rc ip conntrack` reports them (a limit left at the
/// router's default is not reported).
#[derive(Clone, Debug, Default, PartialEq, Deserialize, Serialize)]
#[serde(default)]
#[non_exhaustive]
pub struct Limits {
    /// The most connections tracked at once.
    #[serde(rename = "max-entries")]
    pub max_entries: Option<u64>,
    /// The lockout limits.
    pub lockout: LockoutLimits,
    /// The sweep limits.
    pub sweep: SweepLimits,
}

/// The configured lockout limits.
#[derive(Clone, Debug, Default, PartialEq, Deserialize, Serialize)]
#[serde(default)]
#[non_exhaustive]
pub struct LockoutLimits {
    /// Whether the lockout is switched off.
    pub disable: Option<bool>,
    /// How long a locked-out client stays locked out.
    pub duration: Option<u64>,
    /// The thresholds.
    pub threshold: LockoutThreshold,
}

/// The configured lockout thresholds.
#[derive(Clone, Debug, Default, PartialEq, Deserialize, Serialize)]
#[serde(default)]
#[non_exhaustive]
pub struct LockoutThreshold {
    /// The threshold for public clients.
    pub public: Option<u64>,
}

/// The configured sweep limits.
#[derive(Clone, Debug, Default, PartialEq, Deserialize, Serialize)]
#[serde(default)]
#[non_exhaustive]
pub struct SweepLimits {
    /// The connection count that triggers the sweep.
    pub threshold: Option<u64>,
}

/// The conntrack limits and the lockout's state.
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
#[non_exhaustive]
pub struct Conntrack {
    /// The configured limits.
    pub limits: Limits,
    /// The lockout's state, when the router reports it.
    pub lockout: Option<Lockout>,
}

/// Reads the conntrack limits and the lockout's state.
///
/// # Errors
///
/// Returns an error when a router request fails or its reply does not decode
/// ([`DomainError::Rci`], [`DomainError::UnreadableAnswer`]).
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, read requests only; cancellation changes nothing on the router.
#[inline]
pub async fn read(router: &RouterCtx) -> Result<Conntrack> {
    let node = rc_nodes::read(router, &[("ip", json!({"conntrack": {}}))])
        .await?
        .pop()
        .flatten();
    let limits = match node.as_ref().and_then(|ip| ip.get("conntrack")) {
        Some(found) => decode::value(router.client.log_id(), "show rc ip conntrack", found)?,
        None => Limits::default(),
    };
    let lockout = if router.catalog.lookup("show ip conntrack lockout").is_some() {
        Some(read_show(&router.client, &["show", "ip", "conntrack", "lockout"]).await?)
    } else {
        None
    };
    Ok(Conntrack { limits, lockout })
}

/// Plans setting `kind` to `value` (a switch takes none), with the read-back of every other
/// limit.
///
/// # Errors
///
/// Returns [`DomainError::Validation`] when a number is missing or given to a switch, a
/// connection table smaller than [`MIN_MAX_ENTRIES`] is asked for, or the catalog refuses the
/// line.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, a read request; cancellation changes nothing on the router.
#[inline]
pub async fn plan(router: &RouterCtx, kind: Kind, value: Option<Limit>) -> Result<ChangeOp> {
    let mut parts = kind.words().join(" ");
    match (kind.numeric(), value) {
        (true, Some(limit)) if kind == Kind::MaxEntries && limit.get() < MIN_MAX_ENTRIES => {
            return Err(invalid("value"));
        }
        (true, Some(limit)) => parts = format!("{parts} {}", limit.get()),
        (false, None) => {}
        (true, None) | (false, Some(_)) => return Err(invalid("value")),
    }
    setting::plan_beside(router, &parts, (&["ip", "conntrack"], &words(kind.words()))).await
}

/// Plans the return of `kind` to the router's default (its `no` form), leaving the other
/// limits as they are.
///
/// # Errors
///
/// Returns [`DomainError::ItemAbsent`] when the setting is not configured (nothing is sent),
/// [`DomainError::Validation`] for the setting that has no `no` form, and the read's error.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, a read request; cancellation changes nothing on the router.
#[inline]
pub async fn plan_reset(router: &RouterCtx, kind: Kind) -> Result<ChangeOp> {
    let lines = setting::running_lines(router).await?;
    let own = words(kind.words());
    if setting::starting(&lines, kind.words()).next().is_none() {
        return Err(DomainError::ItemAbsent);
    }
    let operation = setting::plan(router, &format!("no {}", own.join(" ")), Permission::Write)?;
    let kept = setting::neighbours(&lines, &["ip", "conntrack"], &own);
    Ok(without(operation, &own, &kept))
}

/// The configured value of `kind`, when the router reports one.
#[inline]
#[must_use]
pub fn configured(limits: &Limits, kind: Kind) -> Option<Value> {
    match kind {
        Kind::MaxEntries => limits.max_entries.map(Value::from),
        Kind::LockoutDisable => limits.lockout.disable.map(Value::from),
        Kind::LockoutDuration => limits.lockout.duration.map(Value::from),
        Kind::LockoutThreshold => limits.lockout.threshold.public.map(Value::from),
        Kind::SweepThreshold => limits.sweep.threshold.map(Value::from),
    }
}
