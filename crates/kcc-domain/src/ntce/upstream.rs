//! The upstream rate limits of Smart Queue Management: `ntce upstream rate-limit <interface>
//! input|output <rate>|auto`.
//!
//! The limit shapes what crosses an interface kcc may reach the router through, so setting
//! one is a management change: confirmed and run under the router's recovery timer. Removing
//! a limit lets more through, so it is an ordinary write. The interface must be listed, and
//! the line, the verdict and the neighbours use the id of the row it names.

use core::result::Result as CoreResult;

use kcc_catalog::Risk;
use kcc_rci::ObjectName;
use serde::{
    Deserialize as _, Deserializer, Serialize, Serializer,
    de::{Error as _, Unexpected},
};
use serde_json::Value;

use super::{configured, line};
use crate::{
    ChangeOp, DomainError, Result, RouterCtx,
    beside::{Scope, beside},
    interfaces::listed,
    planning,
};

/// What an upstream limit is set to.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum Rate {
    /// The router sizes the limit itself.
    Auto,
    /// A rate in the router's own unit; its page shows megabits per second.
    Limit(u32),
}

impl Rate {
    /// A fixed rate.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::Validation`] with an invalid `rate` member for zero: the catalog
    /// types the rate as a plain integer, and no limit is the removal, not a rate of zero.
    #[inline]
    pub fn limit(rate: u32) -> Result<Self> {
        if rate == 0 {
            Err(line::invalid("rate"))
        } else {
            Ok(Self::Limit(rate))
        }
    }

    /// The word the router's line carries.
    fn word(self) -> String {
        match self {
            Self::Auto => "auto".to_owned(),
            Self::Limit(rate) => rate.to_string(),
        }
    }
}

impl Serialize for Rate {
    #[inline]
    fn serialize<S>(&self, serializer: S) -> CoreResult<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match self {
            Self::Auto => serializer.serialize_str("auto"),
            Self::Limit(rate) => serializer.serialize_u32(*rate),
        }
    }
}

/// The router's limit as a [`Rate`]: a number, the text `auto` or a number as text.
///
/// # Errors
///
/// Returns a value-free `invalid_type` for any other value.
pub(super) fn opt_rate<'de, D>(deserializer: D) -> CoreResult<Option<Rate>, D::Error>
where
    D: Deserializer<'de>,
{
    let refused =
        || D::Error::invalid_type(Unexpected::Other("a value that is no rate"), &"a rate");
    match Value::deserialize(deserializer)? {
        Value::Null => Ok(None),
        Value::Number(number) => number
            .as_u64()
            .and_then(|rate| u32::try_from(rate).ok())
            .map(|rate| Some(Rate::Limit(rate)))
            .ok_or_else(refused),
        Value::String(text) if text.eq_ignore_ascii_case("auto") => Ok(Some(Rate::Auto)),
        Value::String(text) => text
            .parse::<u32>()
            .map(|rate| Some(Rate::Limit(rate)))
            .map_err(|_error| refused()),
        Value::Bool(_) | Value::Array(_) | Value::Object(_) => Err(refused()),
    }
}

/// The direction of an upstream limit.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum Direction {
    /// What comes in through the interface.
    Input,
    /// What goes out through the interface.
    Output,
}

impl Direction {
    /// The router's word for the direction.
    #[inline]
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Input => "input",
            Self::Output => "output",
        }
    }
}

/// The lines of the upstream limits: `ntce upstream rate-limit <interface> <direction> ...`.
const FAMILY: &[Option<&str>] = &[Some("ntce"), Some("upstream"), Some("rate-limit")];

/// An upstream limit is named by its interface and direction.
const SCOPE: Scope<'static> = Scope {
    family: FAMILY,
    identity: 5,
    complete: true,
};

/// The id of the listed interface `typed` names.
///
/// # Errors
///
/// Returns [`DomainError::ItemAbsent`] when the router does not list it.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, a single read request.
async fn listed_id(router: &RouterCtx, typed: &ObjectName) -> Result<ObjectName> {
    Ok(listed::read(router).await?.row(typed.as_str())?.id)
}

/// Plans the limit of `direction` on `interface` as a management change.
///
/// # Errors
///
/// Returns [`DomainError::ItemAbsent`] when the router does not list the interface,
/// [`DomainError::Validation`] when the catalog refuses the line, and the read's errors.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, reads only.
pub(super) async fn set(
    router: &RouterCtx,
    interface: &ObjectName,
    direction: Direction,
    rate: Rate,
) -> Result<ChangeOp> {
    let id = listed_id(router, interface).await?;
    let mut operation = line::one(
        router,
        &format!(
            "ntce upstream rate-limit {id} {} {}",
            direction.word(),
            rate.word()
        ),
    )?;
    operation.risk = Risk::Management;
    beside(router, operation, SCOPE).await
}

/// Plans removing the limit of `direction` on `interface`.
///
/// # Errors
///
/// Returns [`DomainError::ItemAbsent`] when the router lists no such limit,
/// [`DomainError::Validation`] when the catalog refuses the line, and the read's errors.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, reads only.
pub(super) async fn remove(
    router: &RouterCtx,
    interface: &ObjectName,
    direction: Direction,
) -> Result<ChangeOp> {
    let held = configured::read(router).await?;
    let limit = planning::only(
        held.upstream
            .iter()
            .filter(|row| row.interface == interface.as_str()),
    )?;
    let set = match direction {
        Direction::Input => limit.input,
        Direction::Output => limit.output,
    };
    let _held: Rate = set.ok_or(DomainError::ItemAbsent)?;
    let operation = line::one(
        router,
        &format!(
            "no ntce upstream rate-limit {} {}",
            limit.interface,
            direction.word()
        ),
    )?;
    beside(router, operation, SCOPE).await
}
