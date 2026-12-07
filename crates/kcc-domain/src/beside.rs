//! What the read-back of a plan checks beside its own lines.
//!
//! The running-configuration check of a line is satisfied by any longer configured line that
//! begins with the same words (`rate 5000` by `rate 5000 asymmetric 800`), so a set that is
//! shorter than the row it replaces proves nothing by itself, and a router that took another
//! row of the family away with the change would verify it. The planner reads the configured
//! lines once and adds the two expectations: every longer line of the item is gone (where the
//! family's lines are not members of a context line), and every other line of the family is
//! still configured.

use alloc::collections::BTreeSet;

use kcc_app::workflow::{PresencePredicate, VerificationSpec};
use serde_json::{Value, json};

use crate::{ChangeOp, DomainError, Result, RouterCtx, interfaces::membership};

/// The lines of one family, and how many leading words name the item a plan changes.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Scope<'words> {
    /// The word each line of the family has at its position; `None` stands for any word.
    pub family: &'words [Option<&'words str>],
    /// How many leading words of a planned line name the item it changes.
    pub identity: usize,
    /// Whether a configured line that extends a planned line is a stale version of it (a
    /// limit with another member), not a line of the item the planned line is the context of.
    pub complete: bool,
}

impl Scope<'_> {
    /// Whether the configured `line` belongs to the family.
    fn holds(&self, line: &[String]) -> bool {
        line.len() >= self.family.len()
            && self
                .family
                .iter()
                .zip(line)
                .all(|(wanted, word)| wanted.is_none_or(|expected| expected == word.as_str()))
    }
}

/// The expectation that the running configuration has (`wanted`) or lacks a line that begins
/// with `words`.
fn present(words: &[String], wanted: bool) -> VerificationSpec {
    let mut spec = VerificationSpec::presence(
        Vec::new(),
        words.join(" "),
        if wanted {
            PresencePredicate::ConfigCommand
        } else {
            PresencePredicate::ConfigCommandAbsent
        },
    );
    spec.expected = Value::Array(words.iter().map(|word| json!(word)).collect());
    spec
}

/// `operation` with the rows beside its lines read back too.
///
/// Every configured line of the same item that is longer than a line it sets must be gone, and
/// every configured line of the family that is not the item's own must still be there.
///
/// # Errors
///
/// Returns [`DomainError::InvalidResponse`] when a planned line has fewer words than the
/// scope's identity or cannot be read, and the read's errors ([`DomainError::Rci`]).
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, a single download; cancellation changes nothing on the router.
pub(crate) async fn beside(
    router: &RouterCtx,
    mut operation: ChangeOp,
    scope: Scope<'_>,
) -> Result<ChangeOp> {
    let mut planned = Vec::new();
    for command in &operation.commands {
        let line = command
            .expose_for_send()
            .map_err(|_error| DomainError::InvalidResponse)?;
        let (positive, set) = line
            .as_str()
            .strip_prefix("no ")
            .map_or((line.as_str(), true), |positive| (positive, false));
        planned.push((
            positive
                .split_whitespace()
                .map(str::to_owned)
                .collect::<Vec<_>>(),
            set,
        ));
    }
    let configured = membership::configuration_lines(router).await?;
    let mut expected = BTreeSet::new();
    for (words, set) in &planned {
        let identity = words
            .get(..scope.identity)
            .ok_or(DomainError::InvalidResponse)?;
        for line in configured.iter().filter(|line| scope.holds(line)) {
            let own = line.starts_with(identity);
            if !own {
                let _: bool = expected.insert((true, line.clone()));
            }
            if own && scope.complete && *set && line.len() > words.len() && line.starts_with(words)
            {
                let _: bool = expected.insert((false, line.clone()));
            }
        }
    }
    operation.verify.extend(
        expected
            .iter()
            .map(|(wanted, words)| present(words, *wanted)),
    );
    Ok(operation)
}
