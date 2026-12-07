//! Hostile names through the real anonymizer and the self-check's rules.
//!
//! A run that learned names the rules cannot replace in every spelling (percent-encoded, spelled
//! like an alias, a substring of the marker or of an alias, the prefix of what an alias makes,
//! next to a character that case folding turns into two) never delivers one. Each generated
//! line is withheld by the anonymizer (it does not settle), refused by the rules the self-check
//! applies (a learned value in any spelling, a secret shape), or holds no learned name of six
//! or more characters, even percent-decoded. A failure names the case and its recipe, never a
//! value.
#![expect(
    clippy::missing_errors_doc,
    clippy::panic_in_result_fn,
    reason = "test code fails by panicking and is not rendered API documentation"
)]

use super::{TestResult, generate, pieces::Hostile};
use crate::{
    anonymize::{
        AnonymizeError, Anonymizer,
        fold::{fold, percent_decoded},
        shapes::{Tokens, redact},
    },
    capture::detector::Detector,
};

/// Generated lines.
const CASES: u32 = 4_000;

/// A hostile name is withheld, refused or replaced, whatever it is glued to.
///
/// # Panics
///
/// Panics when a learned name is delivered or a class of outcome is never reached.
#[test]
fn a_hostile_name_is_withheld_refused_or_replaced() -> TestResult {
    let hostile = Hostile::new();
    let mut anonymizer = Anonymizer::new();
    drop(anonymizer.json(&hostile.answer())?);
    let identifiers = anonymizer.identifiers();
    let detector = Detector::new(&identifiers);
    let names = hostile.listed();
    let (mut withheld, mut refused, mut delivered) = (0_usize, 0_usize, 0_usize);
    for case in generate(&hostile.pieces(), CASES)? {
        match anonymizer.text(&format!("log: {} end", case.input)) {
            Err(AnonymizeError::NotSettled) => withheld = withheld.saturating_add(1),
            Err(error) => return Err(error.into()),
            Ok(written)
                if detector.finding(&written).is_some()
                    || redact(&written, Tokens::Redact) != written =>
            {
                refused = refused.saturating_add(1);
            }
            Ok(written) => {
                delivered = delivered.saturating_add(1);
                let decoded = fold(&percent_decoded(&written));
                assert!(
                    !names.iter().any(|name| decoded.contains(name.as_str())),
                    "case {}, pieces {:?}: a learned name was delivered",
                    case.number,
                    case.recipe
                );
            }
        }
    }
    assert!(
        withheld > 0 && refused > 0 && delivered > 0,
        "the generated lines reach every outcome: {withheld} withheld, {refused} refused, {delivered} delivered"
    );
    Ok(())
}
