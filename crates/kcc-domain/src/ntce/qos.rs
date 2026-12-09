//! `IntelliQoS`: application classification and prioritisation, the priority of each category
//! and the analyser's own switches.
//!
//! A category is named as the router lists it, so the line, its read-back and the rows beside
//! it all use the router's spelling whatever case the caller typed. The category set is the
//! router's: it lists more categories than the catalog accepts as a keyword, and kcc changes
//! only the ones both know.

use super::{configured, line};
use crate::{
    ChangeOp, DomainError, Result, RouterCtx,
    beside::{Scope, beside},
    planning,
};

/// The lines of `IntelliQoS`: `ntce qos ...`.
const FAMILY: &[Option<&str>] = &[Some("ntce"), Some("qos")];

/// The switch of `IntelliQoS` is named by `ntce qos enable`.
const SWITCH: Scope<'static> = Scope {
    family: FAMILY,
    identity: 3,
    complete: true,
};

/// A category's priority is named by `ntce qos category <category> priority`.
const PRIORITY: Scope<'static> = Scope {
    family: FAMILY,
    identity: 5,
    complete: true,
};

/// A switch of the analyser.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum Flag {
    /// The analyser watches its own memory use.
    MemoryWatcher,
    /// The analyser logs for debugging.
    Debug,
}

impl Flag {
    /// Every switch.
    pub const ALL: [Self; 2] = [Self::MemoryWatcher, Self::Debug];

    /// The word of `ntce <word>` that switches it.
    #[inline]
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::MemoryWatcher => "memory-watcher",
            Self::Debug => "debug",
        }
    }
}

/// The `no ` prefix of a line that switches something off.
const fn prefix(on: bool) -> &'static str {
    if on { "" } else { "no " }
}

/// Plans switching application classification and prioritisation on or off.
///
/// # Errors
///
/// Returns [`DomainError::Validation`] when the catalog refuses the line, and the read's errors.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, a single download.
pub(super) async fn enabled(router: &RouterCtx, on: bool) -> Result<ChangeOp> {
    let operation = line::one(router, &format!("{}ntce qos enable", prefix(on)))?;
    beside(router, operation, SWITCH).await
}

/// Plans switching an analyser switch on or off.
///
/// # Errors
///
/// Returns [`DomainError::Validation`] when the catalog refuses the line.
pub(super) fn flag(router: &RouterCtx, flag: Flag, on: bool) -> Result<ChangeOp> {
    line::one(router, &format!("{}ntce {}", prefix(on), flag.word()))
}

/// The category the router lists as `typed`, in the router's spelling, with its priority.
///
/// # Errors
///
/// Returns [`DomainError::ItemAbsent`] when the router lists no such category and
/// [`DomainError::ItemAmbiguous`] when it lists it twice, and the read's errors.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, a single read request.
async fn listed(router: &RouterCtx, typed: &str) -> Result<configured::Category> {
    let held = configured::read(router).await?;
    planning::only(
        held.qos
            .categories
            .into_iter()
            .filter(|row| row.category == typed),
    )
}

/// Plans the priority of the category `category`.
///
/// # Errors
///
/// Returns [`DomainError::Validation`] for a priority of zero and when the catalog refuses
/// the line (a category it has no keyword for), [`DomainError::ItemAbsent`] when the router
/// does not list the category, and the read's errors.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, reads only.
pub(super) async fn priority(
    router: &RouterCtx,
    category: &str,
    priority: u32,
) -> Result<ChangeOp> {
    if priority == 0 {
        return Err(line::invalid("priority"));
    }
    let row = listed(router, category).await?;
    let operation = line::one(
        router,
        &format!("ntce qos category {} priority {priority}", row.category),
    )?;
    beside(router, operation, PRIORITY).await
}

/// Plans returning the priority of the category `category` to the router's default.
///
/// # Errors
///
/// Returns [`DomainError::ItemAbsent`] when the router does not list the category or lists
/// no priority for it, [`DomainError::Validation`] when the catalog refuses the line, and the
/// read's errors.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, reads only.
pub(super) async fn reset_priority(router: &RouterCtx, category: &str) -> Result<ChangeOp> {
    let row = listed(router, category).await?;
    let _held: u64 = row.priority.ok_or(DomainError::ItemAbsent)?;
    let operation = line::one(
        router,
        &format!("no ntce qos category {} priority", row.category),
    )?;
    beside(router, operation, PRIORITY).await
}
