//! The include keys of the lines an operator includes by number, and why a number is refused.

use alloc::collections::BTreeSet;

use kcc_config::config_text::flatten;
use thiserror::Error;

use super::{Choices, MigrationMaps, Planner};
use crate::{
    inventory::TargetInventory,
    rules::{Disposition, RuleError, include},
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

/// The include keys of the source lines numbered in `numbers`, or the first refusal.
///
/// `trimmed` is the source the plan is made of (the whole source without the lines the
/// operator left out) and the number each of its lines has in `whole`; it is classified
/// under `choices` and no maps. A line is includable when the target left it out with an
/// answer about its hardware. A key comes from the line of `whole`, never from the
/// redacted text of a plan item, so a PIN never enters it.
///
/// # Errors
///
/// As [`Planner::include_keys`](super::Planner::include_keys).
pub(super) fn keys(
    whole: &SourceConfig,
    (trimmed, kept): (&SourceConfig, &[usize]),
    target: &TargetInventory,
    choices: &Choices,
    numbers: &BTreeSet<usize>,
) -> Result<BTreeSet<String>, IncludeError> {
    if numbers.is_empty() {
        return Ok(BTreeSet::new());
    }
    let classified = Planner::classify(trimmed, target, &MigrationMaps::default(), choices)?;
    let lines = flatten(&whole.ast);
    numbers
        .iter()
        .map(|&index| {
            let line = lines
                .get(index)
                .ok_or(IncludeError::UnknownLine { index })?;
            let includable =
                kept.iter()
                    .position(|&number| number == index)
                    .is_some_and(|position| {
                        classified.iter().any(|item| {
                            item.source_index == position
                                && item.disposition == Disposition::SkipHardware
                                && item.evidence.is_some()
                        })
                    });
            include::key(line)
                .filter(|_key| includable)
                .ok_or(IncludeError::NotIncludable { index })
        })
        .collect()
}
