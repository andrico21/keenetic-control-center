//! The migration classes of one classified line.
//!
//! The facts are the planner's own label's check: whether the line carries a secret and
//! whether it is bound to the source model's hardware.

use alloc::collections::BTreeMap;
use core::error::Error;

use kcc_config::{
    config_text::{Node, Token, flatten, parse},
    mask::is_secret_name,
    secrets::{expanded_words, redact},
};
use kcc_migrate::rules::{ClassifiedItem, Disposition};
use kcc_testkit::capture::families::family;

/// Test result.
pub(crate) type TestResult<T = ()> = Result<T, Box<dyn Error>>;

/// The class of a line a rule decided, by transforming or choosing it.
pub(crate) const RULE: &str = "migrated by a rule";

/// The class of a line sent unchanged because no rule names it, with nothing special about it.
pub(crate) const PLAIN_COPY: &str = "default copy";

/// The class of a line sent unchanged that carries a secret or is bound to the hardware of
/// the source model, so that same-model copy tells nothing about another model.
pub(crate) const BOUND_COPY: &str = "default copy, secret-bearing or model-bound";

/// Needs an operator choice.
pub(crate) const MANUAL: &str = "needs manual input";

/// Left out by a rule.
pub(crate) const SKIPPED: &str = "skipped by a rule";

/// The target's catalog cannot build it.
pub(crate) const UNSUPPORTED: &str = "unsupported by the target";

/// The count of a line the dry run cannot account for: no class, two classes, or a
/// disposition this table does not know.
pub(crate) const UNACCOUNTED: &str = "UNACCOUNTED";

/// The migration classes of the report, in column order.
pub(crate) const CLASSES: [&str; 6] = [RULE, PLAIN_COPY, BOUND_COPY, MANUAL, SKIPPED, UNSUPPORTED];

/// The rules that send a line unchanged: the engine's fallback and the three that copy a
/// secret as it is.
const VERBATIM: [&str; 4] = [
    "default-copy",
    "copy-ns3-secret",
    "copy-wireguard-private-key",
    "copy-registered-secret",
];

/// The marker an anonymized capture holds in place of every secret value.
const MARKER: &str = "<redacted>";

/// The word that stands for a secret value while the registry decides whether a line carries
/// one: a value that is already the marker would hide the decision.
const PROBE: &str = "kcc-probe";

/// What one line is, whatever the planner called it.
#[derive(Clone, Debug, Default)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "four independent facts about one configuration line, each its own question"
)]
pub(crate) struct Facts {
    /// The family of the top-level command the line is in.
    pub family: String,
    /// The redaction registry of `kcc-config` redacts a value of the line (decided on the
    /// line with a probe word for every value, so a value that is already the marker counts).
    pub secret_bearing: bool,
    /// A value of the line is already the marker: the planner cannot see a secret in it.
    pub marker_valued: bool,
    /// The line configures a switch port, a VLAN, a radio or a radio's `rf` settings.
    pub model_bound: bool,
    /// A word of the line followed by a value reads as a secret, and the line is not redacted.
    pub unredacted_secret_word: bool,
}

/// Whether the line `words` of the family `family` is bound to the source model's hardware.
///
/// That is the switch ports and VLANs (`interface GigabitEthernet...`), the radios
/// (`interface WifiMaster<n>`, not its access points) and every `interface * rf` setting.
fn model_bound(family: &str, words: &[&str]) -> bool {
    family.starts_with("interface GigabitEthernet")
        || family == "interface WifiMaster"
        || matches!(words, ["interface", _, "rf", ..])
}

/// Every line of `node` and below with its family: `(line number, is a leaf)`.
fn walk(node: &Node, name: &str, out: &mut BTreeMap<usize, (String, bool)>) {
    drop(out.insert(node.line_no, (name.to_owned(), node.children.is_empty())));
    for child in &node.children {
        walk(child, name, out);
    }
}

/// Every line of the configuration `text`: its family and whether it is a leaf (a setting).
///
/// # Errors
///
/// A configuration `kcc-config` cannot parse.
pub(crate) fn lines(text: &str) -> TestResult<BTreeMap<usize, (String, bool)>> {
    let mut found = BTreeMap::new();
    for node in &parse(text)?.nodes {
        walk(node, &family(&node.tokens), &mut found);
    }
    Ok(found)
}

/// The facts of every setting line of `text`, by line number.
///
/// # Errors
///
/// A configuration `kcc-config` cannot parse.
pub(crate) fn facts(text: &str) -> TestResult<BTreeMap<usize, Facts>> {
    let named = lines(text)?;
    let probed = parse(&text.replace(MARKER, PROBE))?;
    let redacted = flatten(&redact(&probed));
    let marked: BTreeMap<usize, bool> = flatten(&parse(text)?)
        .iter()
        .map(|line| {
            let has_marker = line.tokens.iter().any(|token| match token {
                Token::Word(word) | Token::Ns3(word) => word == MARKER,
                _ => false,
            });
            (line.line_no, has_marker)
        })
        .collect();
    Ok(flatten(&probed)
        .iter()
        .zip(&redacted)
        .map(|(line, shown)| {
            let words = expanded_words(&line.tokens);
            let family_name = named
                .get(&line.line_no)
                .map_or_default(|(name, _)| name.clone());
            let secret_bearing = line.tokens != shown.tokens;
            let secret_word =
                words.iter().enumerate().skip(1).any(|(index, word)| {
                    is_secret_name(word) && index.saturating_add(1) < words.len()
                });
            (
                line.line_no,
                Facts {
                    model_bound: model_bound(&family_name, &words),
                    family: family_name,
                    secret_bearing,
                    marker_valued: marked.get(&line.line_no).copied().unwrap_or_default(),
                    unredacted_secret_word: secret_word && !secret_bearing,
                },
            )
        })
        .collect())
}

/// The class of one classified line.
pub(crate) fn class(item: &ClassifiedItem, facts: &Facts) -> &'static str {
    match item.disposition {
        Disposition::Copy if VERBATIM.contains(&item.rule_id.as_str()) => {
            if facts.secret_bearing || facts.model_bound {
                BOUND_COPY
            } else if item.rule_id == "default-copy" {
                PLAIN_COPY
            } else {
                RULE
            }
        }
        Disposition::Copy | Disposition::Remap => RULE,
        Disposition::NeedsInput | Disposition::Conflict => MANUAL,
        Disposition::SkipHardware | Disposition::SkipIdentity => SKIPPED,
        Disposition::Unsupported => UNSUPPORTED,
        _ => UNACCOUNTED,
    }
}

/// The problem of the planner's own label for one setting line, if any.
///
/// A line the redaction registry redacts must not be counted as a plain default copy,
/// whatever class it lands in here. A line whose value is already the marker (an anonymized
/// capture) is left out: the planner sees no secret in it.
pub(crate) fn label_problem(item: &ClassifiedItem, facts: &Facts) -> Option<String> {
    (facts.secret_bearing
        && !facts.marker_valued
        && matches!(item.disposition, Disposition::Copy | Disposition::Remap)
        && item.rule_id == "default-copy")
        .then(|| {
            format!(
                "{}: a line whose redacted form differs from its text is counted as plain default copy",
                facts.family
            )
        })
}
