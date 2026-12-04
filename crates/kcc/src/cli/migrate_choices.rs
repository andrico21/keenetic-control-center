//! The operator's `--include` and `--exclude` lists of a migration: checked against each
//! other, the source and what the target answered, then turned into the planner's choices.

extern crate alloc;

use alloc::collections::BTreeSet;

use kcc_config::config_text::{Node, flatten};
use kcc_i18n::{bundle::MessageKey, keys};
use kcc_migrate::{
    inventory::TargetInventory,
    planner::{Choices, MigrationMaps, MigrationPlan, Planner},
    rules::{Disposition, include},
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
        let mut kept = Vec::new();
        let mut trimmed = source.clone();
        retain_leaves(
            &mut trimmed.ast.nodes,
            &self.exclude,
            &mut 0_usize,
            &mut kept,
        );
        Ok((trimmed, kept))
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
        (trimmed, kept): (&SourceConfig, &[usize]),
        target: &TargetInventory,
        choices: &Choices,
    ) -> Outcome<BTreeSet<String>> {
        if self.include.is_empty() {
            return Ok(BTreeSet::new());
        }
        let classified = Planner::classify(trimmed, target, &MigrationMaps::default(), choices)
            .map_err(|error| Failure::text(Exit::Generic, &error))?;
        let lines = flatten(&whole.ast);
        self.include
            .iter()
            .map(|&index| {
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
                lines
                    .get(index)
                    .and_then(include::key)
                    .filter(|_key| includable)
                    .ok_or_else(|| refusal(keys::CLI_PLAN_INCLUDE_REFUSED, index))
            })
            .collect()
    }
}

/// Gives the items of `plan` the numbers their lines have in the whole source.
pub(super) fn renumber(plan: &mut MigrationPlan, kept: &[usize]) {
    for item in &mut plan.items {
        if let Some(&number) = kept.get(item.source_index) {
            item.source_index = number;
        }
    }
}

/// A validation failure naming the source line `index` and nothing of its text.
fn refusal(key: MessageKey, index: usize) -> Failure {
    Failure::message(Exit::Validation, key, &[("index", &index.to_string())])
}

/// Removes the leaves numbered in `left_out` below `nodes`, counting leaves in order from
/// `next` and recording the kept ones.
fn retain_leaves(
    nodes: &mut Vec<Node>,
    left_out: &BTreeSet<usize>,
    next: &mut usize,
    kept: &mut Vec<usize>,
) {
    nodes.retain_mut(|node| {
        if node.children.is_empty() {
            let index = *next;
            *next = next.saturating_add(1);
            let keep = !left_out.contains(&index);
            if keep {
                kept.push(index);
            }
            keep
        } else {
            retain_leaves(&mut node.children, left_out, next, kept);
            !node.children.is_empty()
        }
    });
}
