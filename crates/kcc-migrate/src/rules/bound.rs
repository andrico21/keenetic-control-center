//! Rules bound to hardware: what the target reports decides their disposition.
//!
//! A rule with a `bound` fact skips its line unless the target's own answer confirms the
//! hardware the line belongs to. The answer is the line's [`Evidence`].

use alloc::collections::BTreeMap;

use kcc_config::{config_text::CliLine, secrets::expanded_words};
use serde::Deserialize;

use super::{
    ClassificationChoices, ClassificationTarget, ClassifiedItem, Disposition, InterfaceInventory,
    Rule, conflict_rule, evidence::Evidence, explicit_item, mapped, reason::Reason,
};
use crate::interface_names;

/// The rule id of a line classified as an included bridge member.
const MEMBER_RULE: &str = "hardware-missing-bridge-member";

/// The id a copied line that carries a secret has, however it came to be copied.
const SECRET_RULE: &str = "copy-registered-secret";

/// The target fact a hardware-bound rule is decided by.
#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(super) enum Bound {
    /// The switch port, VLAN, base port or radio the line names, looked up under its mapped
    /// name in the target's interface list. A VLAN, which the configuration creates, is also
    /// confirmed by the switch it hangs on being listed.
    Interface,
    /// No target answer exists for this kind of line, so none is asked.
    Unasked,
}

impl Bound {
    /// What the target answers about `words`, or `None` when the line is not about the
    /// hardware this fact names, so the rule does not apply to it.
    pub(super) fn evidence(
        self,
        words: &[&str],
        target: &ClassificationTarget<'_>,
        mappings: &BTreeMap<&str, &str>,
    ) -> Option<Evidence> {
        match self {
            Self::Unasked => Some(Evidence::NotAsked),
            Self::Interface => {
                let ["interface", name, ..] = words else {
                    return None;
                };
                if !interface_names::is_hardware(name) {
                    return None;
                }
                let InterfaceInventory::Available(listed) = target.interfaces else {
                    return Some(Evidence::NotAsked);
                };
                let found = mapped(mappings, name);
                let on_target = listed.contains(found.as_ref())
                    || interface_names::vlan_switch(found.as_ref())
                        .is_some_and(|switch| listed.contains(mapped(mappings, switch).as_ref()));
                Some(if !on_target {
                    Evidence::TargetLacks
                } else if target.bands_differ(name, found.as_ref()) {
                    Evidence::Differs
                } else {
                    Evidence::Matches
                })
            }
        }
    }
}

/// Classifies `line`, which the bound rule `rule` matched, once the target answered
/// `evidence`.
///
/// A line the target confirms is copied, and a line it does not is left out unless the
/// operator included it; either way the line keeps its evidence. A copy goes through the
/// same conflict check and mapping as any copied line.
#[expect(
    clippy::too_many_arguments,
    reason = "the arguments are independent borrowed classification views"
)]
pub(super) fn bound_item(
    source_index: usize,
    line: &CliLine,
    redacted_line: &CliLine,
    rule: &Rule,
    rules: &[Rule],
    evidence: Evidence,
    target: &ClassificationTarget<'_>,
    choices: &ClassificationChoices<'_>,
    target_lines: &[CliLine],
    mappings: &BTreeMap<&str, &str>,
) -> ClassifiedItem {
    let included = evidence != Evidence::Matches && choices.includes(source_index);
    let (disposition, reason) = match (evidence, included) {
        (Evidence::Matches, _) if found_by_name(line, target, mappings) => {
            (Disposition::Copy, Reason::HardwareOnTargetByName)
        }
        (Evidence::Matches, _) => (Disposition::Copy, Reason::HardwareOnTarget),
        (_, true) => (Disposition::Copy, Reason::OperatorIncluded),
        (Evidence::NotAsked, false) => (Disposition::SkipHardware, rule.reason),
        (Evidence::Differs | Evidence::TargetLacks, false) => {
            (Disposition::SkipHardware, Reason::HardwareMissingOnTarget)
        }
    };
    let decided = Rule {
        disposition,
        reason,
        ..rule.clone()
    };
    let mut classified = explicit_item(
        source_index,
        line,
        redacted_line,
        conflict_rule(&decided, rules, line, target_lines, choices, mappings),
        target,
        choices,
        mappings,
    );
    classified.evidence = Some(evidence);
    if included && redacted_line.tokens != line.tokens {
        SECRET_RULE.clone_into(&mut classified.rule_id);
    }
    classified
}

/// Whether `line` names a radio the target has by that name only: the frequency bands of
/// the source's radio or of the target's were not known, so they were not compared.
fn found_by_name(
    line: &CliLine,
    target: &ClassificationTarget<'_>,
    mappings: &BTreeMap<&str, &str>,
) -> bool {
    let words = expanded_words(&line.tokens);
    let ["interface", name, ..] = words.as_slice() else {
        return false;
    };
    interface_names::is_radio(name) && !target.bands_known(name, mapped(mappings, name).as_ref())
}

/// Classifies a bridge membership the target lacks: left out, or copied when the operator
/// included it.
pub(super) fn missing_member(
    source_index: usize,
    line: &CliLine,
    redacted_line: &CliLine,
    target: &ClassificationTarget<'_>,
    choices: &ClassificationChoices<'_>,
    mappings: &BTreeMap<&str, &str>,
) -> ClassifiedItem {
    let evidence = match target.interfaces {
        InterfaceInventory::Available(_) => Evidence::TargetLacks,
        InterfaceInventory::Unavailable => Evidence::NotAsked,
    };
    let mut classified = if choices.includes(source_index) {
        let included = Rule {
            id: MEMBER_RULE.to_owned(),
            pattern: "interface * include *".to_owned(),
            disposition: Disposition::Copy,
            reason: Reason::OperatorIncluded,
            requires_component: None,
            condition: None,
            bound: None,
        };
        explicit_item(
            source_index,
            line,
            redacted_line,
            &included,
            target,
            choices,
            mappings,
        )
    } else {
        super::item(
            source_index,
            line,
            redacted_line.to_string(),
            Disposition::SkipHardware,
            MEMBER_RULE,
            Reason::HardwareInterface,
            None,
            None,
        )
    };
    classified.evidence = Some(evidence);
    classified
}
