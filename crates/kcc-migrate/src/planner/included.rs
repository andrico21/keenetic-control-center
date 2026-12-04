//! Checking the numbers of the lines an operator includes, and why a number is refused.

use alloc::collections::BTreeSet;

use thiserror::Error;

use super::{Choices, MigrationMaps, Planner};
use crate::{
    inventory::TargetInventory,
    rules::{Disposition, RuleError},
    source::SourceConfig,
};

/// Why an include list was refused.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum IncludeError {
    /// The source has no line with this number.
    #[error("the source has no line {index}")]
    UnknownLine {
        /// The number in the include list.
        index: usize,
    },
    /// The line is not one the target left out with an answer about its hardware.
    #[error("line {index} is not a hardware-bound line the target left out")]
    NotIncludable {
        /// The number in the include list.
        index: usize,
    },
    /// Embedded classification policy is invalid.
    #[error(transparent)]
    Rules(#[from] RuleError),
}

/// Checks that every number of `numbers` names a line `source` has and the target left out
/// with an answer about its hardware, or reports the first refusal.
///
/// # Errors
///
/// As [`Planner::check_include`](super::Planner::check_include).
pub(super) fn check(
    source: &SourceConfig,
    target: &TargetInventory,
    choices: &Choices,
    numbers: &BTreeSet<usize>,
) -> Result<(), IncludeError> {
    if numbers.is_empty() {
        return Ok(());
    }
    let includable = Planner::classify(source, target, &MigrationMaps::default(), choices)?
        .into_iter()
        .filter(|item| item.disposition == Disposition::SkipHardware && item.evidence.is_some())
        .map(|item| item.source_index)
        .collect::<BTreeSet<_>>();
    let lines = source.whole_len();
    for &index in numbers {
        if index >= lines {
            return Err(IncludeError::UnknownLine { index });
        }
        if !includable.contains(&index) {
            return Err(IncludeError::NotIncludable { index });
        }
    }
    Ok(())
}
