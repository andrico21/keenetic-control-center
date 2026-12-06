//! The speed limits a router keeps, as `show rc` lists them, and the limit kcc writes.

use kcc_catalog::ValidationIssue;
use kcc_rci::ObjectName;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{DomainError, Result, decode, lenient};

/// A speed limit in kilobits per second.
///
/// The catalog types the rate of `traffic-shape` as a plain integer with no bounds, so kcc
/// refuses what no router offers before any request: zero (no limit is a removal) and a rate
/// above [`SpeedLimit::MAX`].
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(transparent)]
#[non_exhaustive]
pub struct SpeedLimit(u32);

impl SpeedLimit {
    /// The lowest limit, in kilobits per second.
    pub const MIN: u32 = 1;
    /// The highest limit, in kilobits per second: 100 gigabits, above any port a router has.
    pub const MAX: u32 = 100_000_000;

    /// `kilobits_per_second` as a limit.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::Validation`] with an invalid `rate` member when the value is
    /// outside [`SpeedLimit::MIN`] to [`SpeedLimit::MAX`].
    #[inline]
    pub fn new(kilobits_per_second: u32) -> Result<Self> {
        if (Self::MIN..=Self::MAX).contains(&kilobits_per_second) {
            Ok(Self(kilobits_per_second))
        } else {
            Err(invalid("rate"))
        }
    }

    /// The limit in kilobits per second.
    #[inline]
    #[must_use]
    pub const fn kilobits_per_second(self) -> u32 {
        self.0
    }
}

/// The refusal of the member `field` before anything is sent.
pub(super) fn invalid(field: &str) -> DomainError {
    DomainError::Validation {
        issues: vec![ValidationIssue::InvalidValue {
            field: field.to_owned(),
        }],
    }
}

/// What kcc writes for one limit: the rate, an upstream rate that makes it asymmetric, and
/// the schedule that switches it.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct Shape {
    /// The rate, which is also the download rate of an asymmetric limit.
    pub rate: SpeedLimit,
    /// The upload rate of an asymmetric limit.
    pub upstream: Option<SpeedLimit>,
    /// The schedule during which the limit holds; a limit of every unregistered client has none.
    pub schedule: Option<ObjectName>,
}

impl Shape {
    /// A limit of `rate` for both directions, always on.
    #[inline]
    #[must_use]
    pub const fn new(rate: SpeedLimit) -> Self {
        Self {
            rate,
            upstream: None,
            schedule: None,
        }
    }

    /// The same limit with the upload rate `upstream`.
    #[inline]
    #[must_use]
    pub const fn with_upstream(mut self, upstream: SpeedLimit) -> Self {
        self.upstream = Some(upstream);
        self
    }

    /// The same limit holding only during `schedule`.
    #[inline]
    #[must_use]
    pub fn with_schedule(mut self, schedule: ObjectName) -> Self {
        self.schedule = Some(schedule);
        self
    }
}

/// A segment's limit: the interface and what it is limited to.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct SegmentLimit {
    /// The segment's interface, such as `Bridge1`.
    pub interface: ObjectName,
    /// The limit.
    pub shape: Shape,
}

impl SegmentLimit {
    /// `shape` for the segment `interface`.
    #[inline]
    #[must_use]
    pub const fn new(interface: ObjectName, shape: Shape) -> Self {
        Self { interface, shape }
    }
}

/// One limit as the router lists it.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(default)]
#[non_exhaustive]
pub struct Limit {
    /// The rate in kilobits per second.
    #[serde(deserialize_with = "lenient::opt_number")]
    pub rate: Option<u64>,
    /// The upload rate of an asymmetric limit.
    #[serde(alias = "upstream-rate", deserialize_with = "lenient::opt_number")]
    pub asymmetric: Option<u64>,
    /// The schedule during which the limit holds.
    #[serde(deserialize_with = "lenient::opt_text")]
    pub schedule: Option<String>,
}

impl Limit {
    /// Whether the router holds a limit: a rate above zero. A rate of zero is the router's
    /// "not limited", and an empty object is what it answers for a limit that was never set.
    fn is_set(&self) -> bool {
        self.rate.is_some_and(|rate| rate > 0)
    }
}

/// The limit of one client, keyed by its MAC address.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(default)]
#[non_exhaustive]
pub struct HostLimit {
    /// The client's MAC address as the router lists it.
    pub mac: Option<String>,
    /// Its limit.
    #[serde(flatten)]
    pub limit: Limit,
}

/// The limit of one segment, keyed by its interface.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(default)]
#[non_exhaustive]
pub struct InterfaceLimit {
    /// The interface's id.
    pub name: String,
    /// Its limit, when the router keeps one.
    #[serde(rename = "traffic-shape")]
    pub limit: Option<Limit>,
}

/// The `ip traffic-shape` node of `show rc`.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct IpShapes {
    /// The per-client limits.
    #[serde(deserialize_with = "crate::lenient::lists::one_or_many")]
    pub host: Vec<HostLimit>,
    /// The limit of every unregistered client; an empty object while none is set.
    #[serde(rename = "unknown-host")]
    pub unknown_host: Option<Limit>,
}

/// Every speed limit the router keeps.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize)]
#[non_exhaustive]
pub struct Shapes {
    /// The per-client limits.
    pub hosts: Vec<HostLimit>,
    /// The limit of every unregistered client, when set.
    pub unregistered: Option<Limit>,
    /// The segments that have a limit.
    pub interfaces: Vec<InterfaceLimit>,
}

impl Shapes {
    /// The limits of the `ip` and `interface` nodes of `show rc`; a node the router lacks is
    /// `None`.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::UnreadableAnswer`] naming the first member that does not
    /// decode.
    pub(crate) fn decode(
        router: &str,
        ip: Option<&Value>,
        interfaces: Option<&Value>,
    ) -> Result<Self> {
        let ip_shapes: IpShapes = match ip.and_then(|node| node.get("traffic-shape")) {
            Some(node) => decode::value(router, "show rc ip traffic-shape", node)?,
            None => IpShapes::default(),
        };
        let rows = interfaces.map_or_else(
            || Value::Array(Vec::new()),
            |node| lenient::keyed_rows(node, "name"),
        );
        let named: Vec<InterfaceLimit> = decode::value(router, "show rc interface", &rows)?;
        Ok(Self {
            hosts: ip_shapes.host,
            unregistered: ip_shapes.unknown_host.filter(Limit::is_set),
            interfaces: named
                .into_iter()
                .filter(|row| row.limit.as_ref().is_some_and(Limit::is_set))
                .collect(),
        })
    }
}
