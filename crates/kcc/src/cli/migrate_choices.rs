//! The operator's `--include` and `--exclude` lists of a migration: checked against each
//! other, the source and what the target answered, then turned into the planner's choices.

extern crate alloc;

use alloc::collections::BTreeSet;

use kcc_i18n::{bundle::MessageKey, keys};
use kcc_migrate::{
    inventory::TargetInventory,
    planner::{Choices, IncludeError, Planner},
    source::SourceConfig,
};

use super::{
    args_migrate::PlanInput,
    exit::{Exit, Failure, Outcome},
};

/// The source lines the operator includes and leaves out, by their number in the source.
pub(super) struct Selection {
    /// Hardware-bound lines to include although the target did not confirm them.
    include: BTreeSet<usize>,
    /// Lines the plan leaves out.
    exclude: BTreeSet<usize>,
}

impl Selection {
    /// The lists of `input`.
    ///
    /// # Errors
    ///
    /// Returns a validation failure naming a line that is in both lists.
    pub(super) fn new(input: &PlanInput) -> Outcome<Self> {
        let include = input.include.iter().copied().collect::<BTreeSet<_>>();
        let exclude = input.exclude.iter().copied().collect::<BTreeSet<_>>();
        let both = include.intersection(&exclude).next().copied();
        both.map_or_else(
            || Ok(Self { include, exclude }),
            |index| Err(refusal(keys::CLI_PLAN_INDEX_BOTH, index)),
        )
    }

    /// `source` without the excluded lines; it keeps the numbers its lines have in the whole
    /// source.
    ///
    /// # Errors
    ///
    /// Returns a validation failure naming a listed line the source does not have.
    pub(super) fn trim(&self, source: &SourceConfig) -> Outcome<SourceConfig> {
        let count = source.whole_len();
        if let Some(&index) = self
            .include
            .union(&self.exclude)
            .find(|&&index| index >= count)
        {
            return Err(refusal(keys::CLI_PLAN_INDEX_UNKNOWN, index));
        }
        Ok(source.without(&self.exclude))
    }

    /// The included lines, by their number in the whole source.
    pub(super) const fn include(&self) -> &BTreeSet<usize> {
        &self.include
    }

    /// Checks the included lines against what the target answered.
    ///
    /// `choices` carry every other answer. A line is includable when the target left it out
    /// with an answer about its hardware.
    ///
    /// # Errors
    ///
    /// Returns a validation failure naming a line that cannot be included, or a rules failure.
    pub(super) fn check(
        &self,
        trimmed: &SourceConfig,
        target: &TargetInventory,
        choices: &Choices,
    ) -> Outcome<()> {
        Planner::check_include(trimmed, target, choices, &self.include).map_err(|error| match error
        {
            IncludeError::UnknownLine { index } => refusal(keys::CLI_PLAN_INDEX_UNKNOWN, index),
            IncludeError::NotIncludable { index } => refusal(keys::CLI_PLAN_INCLUDE_REFUSED, index),
            IncludeError::Rules(_) | _ => Failure::text(Exit::Generic, &error),
        })
    }
}

/// A validation failure naming the source line `index` and nothing of its text.
fn refusal(key: MessageKey, index: usize) -> Failure {
    Failure::message(Exit::Validation, key, &[("index", &index.to_string())])
}
