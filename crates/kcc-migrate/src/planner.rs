//! Ordered, idempotent migration planning.

#![expect(
    clippy::pub_use,
    reason = "preserve the public planner facade after type extraction"
)]

mod buildability;
#[cfg(test)]
mod buildability_tests;
mod diff;
mod included;
mod types;

use alloc::collections::BTreeSet;

pub(crate) use diff::{
    LoginPassword, digest_lines, digest_text, is_management_line, plain_password, plan_id,
};
use kcc_config::config_text::{Ast, flatten};
use secrecy::SecretString;

pub use self::{
    included::IncludeError,
    types::{
        Choices, ConfigFingerprint, MigrationMaps, MigrationPlan, PlanError, PlanItem, PlanPhases,
        PlannedLine,
    },
};
use crate::{
    apply::command,
    inventory::{self, TargetInventory},
    rules::{
        ClassificationChoices, ClassificationTarget, ClassifiedItem, Disposition, RuleError,
        classify_settled,
        reason::{NeededInput, Reason},
    },
    source::SourceConfig,
};

/// Stateless migration planner.
#[derive(Clone, Copy, Debug, Default)]
#[non_exhaustive]
pub struct Planner;

impl Planner {
    /// Classifies every source line exactly as [`Planner::plan`] does: the rules under
    /// `maps` and `choices`, then lines the target's catalog cannot build marked
    /// [`Disposition::Unsupported`]. Bridge memberships are decided last, from those final
    /// dispositions: a member no remaining line creates is not included. Every surface
    /// that shows what a plan does uses this, on the source without the lines the
    /// operator left out.
    ///
    /// # Errors
    ///
    /// Returns [`RuleError`] when the embedded policy cannot be loaded or applied.
    #[inline]
    pub fn classify(
        source: &SourceConfig,
        target: &TargetInventory,
        maps: &MigrationMaps,
        choices: &Choices,
    ) -> Result<Vec<ClassifiedItem>, RuleError> {
        let include = source.positions_of(&choices.include);
        let classification_choices = ClassificationChoices::new(
            &maps.ports,
            &maps.radios,
            &maps.interfaces,
            &choices.new_passwords,
            &choices.overwrite_scalars,
        )
        .with_include(&include);
        let source_radios = source
            .info
            .as_ref()
            .map_or_default(inventory::collect_radios);
        let classification_target =
            ClassificationTarget::from_inventory(target).with_source_radios(&source_radios);
        let mut classified = classify_settled(
            &source.ast,
            classification_target,
            &classification_choices,
            |item| buildability::retain_supported_item(item, &target.catalog),
            source.left_out_lists(),
        )?;
        buildability::retain_supported(&mut classified, &target.catalog);
        for item in &mut classified {
            item.source_index = source.number_of(item.source_index);
        }
        Ok(classified)
    }

    /// Checks the include list `numbers`: each number must name a line of the source that
    /// the target left out with an answer about its hardware.
    ///
    /// `source` is the source the plan is made of (the whole source, or one with the lines
    /// the operator left out) and `numbers` are whole-source numbers, the ones the plan
    /// reports. It is classified under `choices`, whose include list must be empty, and no
    /// maps, as [`Planner::classify`] does. A secret never enters the answer: it names
    /// numbers only.
    ///
    /// # Errors
    ///
    /// Returns [`IncludeError::UnknownLine`] for a number the whole source has no line for,
    /// [`IncludeError::NotIncludable`] for a line that is not includable (the numbers are
    /// checked in ascending order and the first refusal is reported), and
    /// [`IncludeError::Rules`] when the embedded policy cannot be loaded or applied.
    #[inline]
    pub fn check_include(
        source: &SourceConfig,
        target: &TargetInventory,
        choices: &Choices,
        numbers: &BTreeSet<usize>,
    ) -> Result<(), IncludeError> {
        included::check(source, target, choices, numbers)
    }

    /// Produces an ordered, idempotent plan without contacting either router.
    ///
    /// # Errors
    ///
    /// Returns [`PlanError::PlanBlocked`] while classification or management reconnect input is
    /// unresolved, and [`PlanError::Rules`] when embedded policy cannot be loaded.
    #[inline]
    pub fn plan(
        source: &SourceConfig,
        target: &TargetInventory,
        maps: &MigrationMaps,
        choices: &Choices,
    ) -> Result<MigrationPlan, PlanError> {
        let classified = Self::classify(source, target, maps, choices)?;
        let blocked = classified
            .iter()
            .filter(|item| {
                matches!(
                    item.disposition,
                    Disposition::NeedsInput | Disposition::Conflict
                )
            })
            .cloned()
            .collect::<Vec<_>>();
        if !blocked.is_empty() {
            return Err(PlanError::PlanBlocked { items: blocked });
        }
        let target_normalized = normalized_lines(&target.running_config);
        let source_normalized = normalized_lines(&source.ast);
        let mut phases = execution_phases(&classified, &target_normalized, target);
        let after_source = source.whole_len();
        for (offset, line) in choices.prune_lines.iter().enumerate() {
            if target_normalized.contains(line)
                && !source_normalized.contains(line)
                && command::build(&target.catalog, &format!("no {line}")).is_ok()
            {
                let planned = PlannedLine {
                    source_index: after_source.saturating_add(offset),
                    command: SecretString::from(format!("no {line}")),
                    display: "<redacted>".to_owned(),
                    disposition: Disposition::Remap,
                    reason_key: "migration-reason-operator-prune".to_owned(),
                };
                if is_management_line(
                    planned.expose_command(),
                    target.management_interface.as_deref(),
                    &target.login,
                ) {
                    phases.management.push(planned);
                } else {
                    phases.prune.push(planned);
                }
            }
        }
        let reconnect_url = (!phases.management.is_empty())
            .then(|| choices.reconnect_url.clone())
            .flatten();
        if let Some(management) = phases.management.first()
            && reconnect_url.is_none()
        {
            return Err(PlanError::PlanBlocked {
                items: vec![blocked_management(management)],
            });
        }
        let source_fingerprint = ConfigFingerprint {
            startup_md5: source
                .header
                .md5
                .clone()
                .unwrap_or_else(|| digest_lines(&source_normalized)),
            last_change_checksum: digest_text(
                source.header.last_change.as_deref().unwrap_or_default(),
            ),
        };
        let target_fingerprint = ConfigFingerprint {
            startup_md5: target
                .startup_config_md5
                .clone()
                .unwrap_or_else(|| digest_lines(&target_normalized)),
            last_change_checksum: target.last_change_checksum.clone(),
        };
        let residual = target_normalized
            .difference(&source_normalized)
            .filter(|line| !choices.prune_lines.contains(*line))
            .map(|_line| "<redacted>".to_owned())
            .collect::<Vec<_>>();
        Ok(MigrationPlan {
            expected_lines: classified
                .iter()
                .filter_map(|item| item.output.clone())
                .collect(),
            target_running_digest: digest_lines(&target_normalized),
            plan_id: plan_id(&source_fingerprint, &target_fingerprint, &phases),
            source_fingerprint,
            target_fingerprint,
            phases,
            reconnect_url,
            target_not_clean: !residual.is_empty(),
            residual,
            items: classified.iter().map(PlanItem::from).collect(),
        })
    }
}

/// Collects canonical command lines for idempotence and drift fingerprints.
fn normalized_lines(ast: &Ast) -> BTreeSet<String> {
    flatten(ast).iter().map(ToString::to_string).collect()
}

/// Partitions executable outputs without copying secret text into ordinary strings.
fn execution_phases(
    classified: &[ClassifiedItem],
    target_normalized: &BTreeSet<String>,
    target: &TargetInventory,
) -> PlanPhases {
    let mut phases = PlanPhases::default();
    for item in classified {
        if !matches!(item.disposition, Disposition::Copy | Disposition::Remap) {
            continue;
        }
        let Some(output) = item.output.as_ref() else {
            continue;
        };
        let planned = PlannedLine {
            source_index: item.source_index,
            command: output.clone(),
            display: "<redacted>".to_owned(),
            disposition: item.disposition,
            reason_key: item.reason.key().to_owned(),
        };
        if target_normalized.contains(planned.expose_command()) {
            continue;
        }
        if is_management_line(
            planned.expose_command(),
            target.management_interface.as_deref(),
            &target.login,
        ) {
            phases.management.push(planned);
        } else {
            phases.additive.push(planned);
        }
    }
    phases
}

/// Creates an input requirement for an unconfirmed reconnect URL.
fn blocked_management(line: &PlannedLine) -> ClassifiedItem {
    ClassifiedItem {
        source_index: line.source_index,
        line_no: 0,
        disposition: Disposition::NeedsInput,
        rule_id: "management-reconnect".to_owned(),
        reason: Reason::ManagementReconnect,
        evidence: None,
        before: line.display.clone(),
        after: Some(line.display.clone()),
        input: Some(NeededInput::ReconnectUrl),
        needed_input: Some(NeededInput::ReconnectUrl.to_string()),
        conflict: None,
        output: None,
    }
}
