//! What a migration's choices make of its source: the classification the review shows,
//! and the engine's plan of the source without the settings left out.
//!
//! A setting is left out when the review excluded it, when its conflict keeps the
//! router's value, or (for the first apply) when it needs a component the user agreed to
//! install first: the apply installs the components, and the plan is reviewed again.

use alloc::collections::{BTreeMap, BTreeSet};

use kcc_migrate::{
    planner::{Choices, MigrationMaps, MigrationPlan, PlanError, Planner},
    rules::{ClassifiedItem, Disposition, RuleError},
};
use secrecy::SecretString;

use super::{analysis::Analysis, kinds::Maps, record::Record, warnings::component};

/// The classification of every source setting under the current choices.
pub(super) struct Classified {
    /// Every item, in source order.
    items: Vec<ClassifiedItem>,
    /// The items whose value conflicts with the router's when no choice is made.
    conflicts: BTreeSet<usize>,
}

impl Classified {
    /// Classifies the source of `analysis` with the choices of `record` and `passwords`.
    /// The settings the plan keeps are classified as the plan classifies them, on the
    /// source without the left-out ones; the left-out ones as in the whole source.
    ///
    /// # Errors
    ///
    /// Returns a malformed embedded rule set.
    pub(super) fn new(
        analysis: &Analysis,
        record: &Record,
        passwords: &BTreeMap<String, SecretString>,
    ) -> Result<Self, RuleError> {
        let maps = record.maps().cloned().unwrap_or_default();
        let whole = analysis.source();
        let included = record.included();
        let open = analysis.classify(whole, &maps, passwords, (&BTreeSet::new(), included))?;
        let conflicts = open
            .iter()
            .filter(|item| item.disposition == Disposition::Conflict)
            .map(|item| item.source_index)
            .collect::<BTreeSet<_>>();
        let keys = whole.overwrite_keys(record.overwrite());
        let items = analysis.classify(whole, &maps, passwords, (&keys, included))?;
        let mut classified = Self { items, conflicts };
        let planned = whole.without(&classified.left_out(record));
        for item in analysis.classify(&planned, &maps, passwords, (&keys, included))? {
            if let Some(slot) = classified.items.get_mut(item.source_index) {
                *slot = item;
            }
        }
        Ok(classified)
    }

    /// The settings the plan leaves out: the excluded ones, and those that need a
    /// component the user agreed to install first.
    fn left_out(&self, record: &Record) -> BTreeSet<usize> {
        let mut left_out = record.excluded().clone();
        for (name, items) in self.components(record) {
            if record.components().contains(&name) {
                left_out.extend(items);
            }
        }
        left_out
    }

    /// Every item, in source order.
    pub(super) fn items(&self) -> &[ClassifiedItem] {
        &self.items
    }

    /// Whether item `index` conflicts with the router's value.
    pub(super) fn conflicts(&self, index: usize) -> bool {
        self.conflicts.contains(&index)
    }

    /// Whether item `index` is left out for its hardware and can be migrated anyway, or
    /// was: it carries the target's answer about its hardware and is skipped, or `record`
    /// includes it. The source's diagnostic capture carries no answer and never is.
    pub(super) fn includable(&self, index: usize, record: &Record) -> bool {
        self.items.get(index).is_some_and(|item| {
            item.evidence.is_some()
                && (item.disposition == Disposition::SkipHardware
                    || record.included().contains(&index))
        })
    }

    /// The conflicts still waiting for a choice.
    pub(super) fn unresolved(&self, record: &Record) -> usize {
        self.conflicts
            .iter()
            .filter(|index| {
                !record.overwrite().contains(index) && !record.excluded().contains(index)
            })
            .count()
    }

    /// The items that need a component, by the component, when not left out.
    pub(super) fn components(&self, record: &Record) -> BTreeMap<String, Vec<usize>> {
        let mut needed: BTreeMap<String, Vec<usize>> = BTreeMap::new();
        for item in &self.items {
            if record.excluded().contains(&item.source_index) {
                continue;
            }
            if let Some(name) = component(item) {
                needed
                    .entry(name.to_owned())
                    .or_default()
                    .push(item.source_index);
            }
        }
        needed
    }
}

/// The engine's plan of the source with the left-out settings removed; its numbers are
/// those of the whole source.
pub(super) struct Built {
    /// The plan.
    plan: MigrationPlan,
}

impl Built {
    /// Plans the source of `analysis` with the choices of `record`, `passwords` and
    /// the URL to reach the router at after management changes.
    ///
    /// # Errors
    ///
    /// Returns the items still blocking the plan, or a malformed rule set.
    pub(super) fn new(
        analysis: &Analysis,
        record: &Record,
        passwords: &BTreeMap<String, SecretString>,
    ) -> Result<Self, PlanError> {
        let classified = Classified::new(analysis, record, passwords)?;
        let source = analysis.source().without(&classified.left_out(record));
        let maps = record.maps().cloned().unwrap_or_default();
        let mut choices = Choices::default();
        choices.new_passwords = passwords.clone();
        choices.overwrite_scalars = analysis.source().overwrite_keys(record.overwrite());
        choices.include.clone_from(record.included());
        choices.reconnect_url = record.reconnect_url().map(str::to_owned);
        let plan = Planner::plan(&source, analysis.target(), &engine_maps(&maps), &choices)?;
        Ok(Self { plan })
    }

    /// The plan.
    pub(super) const fn plan(&self) -> &MigrationPlan {
        &self.plan
    }

    /// The plan, owned.
    pub(super) fn into_plan(self) -> MigrationPlan {
        self.plan
    }
}

/// The maps as the planner takes them.
pub(super) fn engine_maps(maps: &Maps) -> MigrationMaps {
    let mut engine = MigrationMaps::default();
    engine.ports = maps.ports().clone();
    engine.radios = maps.radios().clone();
    engine.interfaces = maps.interfaces().clone();
    engine
}
