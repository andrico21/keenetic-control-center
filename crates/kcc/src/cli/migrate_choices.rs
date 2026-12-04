//! The operator's `--include` and `--exclude` lists of a migration: checked against each
//! other, the source and what the target answered, then turned into the planner's choices.

extern crate alloc;

use alloc::collections::BTreeSet;

use kcc_config::config_text::flatten;
use kcc_i18n::{bundle::MessageKey, keys};
use kcc_migrate::{
    inventory::TargetInventory,
    planner::{Choices, IncludeError, MigrationPlan, Planner},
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

    /// `source` without the excluded lines, and the whole-source number of each line kept.
    ///
    /// # Errors
    ///
    /// Returns a validation failure naming a listed line the source does not have.
    pub(super) fn trim(&self, source: &SourceConfig) -> Outcome<(SourceConfig, Vec<usize>)> {
        let count = flatten(&source.ast).len();
        if let Some(&index) = self
            .include
            .union(&self.exclude)
            .find(|&&index| index >= count)
        {
            return Err(refusal(keys::CLI_PLAN_INDEX_UNKNOWN, index));
        }
        Ok(source.without(&self.exclude))
    }

    /// The planner's include keys of the included lines.
    ///
    /// `choices` carry every other answer. A line is includable when the target left it out
    /// with an answer about its hardware. The keys come from the lines of `whole`, never from
    /// the redacted text of a plan item.
    ///
    /// # Errors
    ///
    /// Returns a validation failure naming a line that cannot be included, or a rules failure.
    pub(super) fn keys(
        &self,
        whole: &SourceConfig,
        trimmed: (&SourceConfig, &[usize]),
        target: &TargetInventory,
        choices: &Choices,
    ) -> Outcome<BTreeSet<String>> {
        Planner::include_keys(whole, trimmed, target, choices, &self.include).map_err(|error| {
            match error {
                IncludeError::UnknownLine { index } => refusal(keys::CLI_PLAN_INDEX_UNKNOWN, index),
                IncludeError::NotIncludable { index } => {
                    refusal(keys::CLI_PLAN_INCLUDE_REFUSED, index)
                }
                IncludeError::Rules(_) | _ => Failure::text(Exit::Generic, &error),
            }
        })
    }
}

/// The number in the whole source of the line `index` of the trimmed source.
pub(super) fn whole_number(kept: &[usize], index: usize) -> usize {
    kept.get(index).copied().unwrap_or(index)
}

/// Gives the items of `plan` the numbers their lines have in the whole source.
pub(super) fn renumber(plan: &mut MigrationPlan, kept: &[usize]) {
    for item in &mut plan.items {
        item.source_index = whole_number(kept, item.source_index);
    }
}

/// A validation failure naming the source line `index` and nothing of its text.
fn refusal(key: MessageKey, index: usize) -> Failure {
    Failure::message(Exit::Validation, key, &[("index", &index.to_string())])
}
