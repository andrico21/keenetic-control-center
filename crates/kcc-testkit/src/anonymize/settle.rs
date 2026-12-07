//! The fixed point of the anonymizer's rules.
//!
//! The rules run in a fixed order: the shape rules (a PEM block, a token, a URL's userinfo and
//! credential parameters), then MAC and IP addresses, then the learned names. A later rule
//! can make text that an earlier one would have read differently: a learned secret replaced
//! inside a template placeholder is no placeholder any more, and an address rewritten to a
//! longer one can make a run a token. The capture self-check asks whether the shape rules
//! would still change what was written, so what the anonymizer writes must be a fixed point
//! of them, and no learned name may be left in it.
//!
//! Every string goes through all the rules once. Then the shape rules and the learned names
//! run again, round after round, until a round changes nothing: that last round is the
//! check, so a clean string costs one pass more. The address rules run in the first round
//! only: they write documentation addresses, which a second run would map to others. A
//! configuration is settled word by word (each word is a [`text`]), then, printed, line by
//! line, the way the self-check reads a file: that replaces the learned names that span
//! several words and what a word reveals only next to the one before it. A text that is still
//! changing after [`MAX_ROUNDS`] more rounds is [`AnonymizeError::NotSettled`], and nothing of
//! it is ever written.
//!
//! In the later rounds a learned name never alters a word that has the shape of a
//! replacement (an alias, a zeroed serial): the self-check never looks for such a name, so
//! two names that are each other's alias swap once and do not swap back forever.

use core::cmp::Reverse;

use super::{AnonymizeError, Anonymizer, Tokens, fold, is_synthetic, shapes};

/// Most rounds after the first that a text may take to settle.
const MAX_ROUNDS: usize = 8;

/// The learned values of `anonymizer`, longest first, ready to be replaced in a text.
fn learned(anonymizer: &Anonymizer) -> Vec<fold::Learned<'_>> {
    let mut found: Vec<fold::Learned<'_>> = anonymizer
        .learned
        .iter()
        .filter_map(|(original, (replacement, _))| fold::Learned::new(original, replacement))
        .collect();
    found.sort_by_key(|value| Reverse(value.folded_len()));
    found
}

/// `start` after rounds of `shape` and then `learn` until a round changes nothing.
///
/// # Errors
///
/// [`AnonymizeError::NotSettled`] when it is still changing after [`MAX_ROUNDS`] rounds.
fn settle(
    start: String,
    shape: impl Fn(&str) -> String,
    learn: impl Fn(&str) -> String,
) -> Result<String, AnonymizeError> {
    let mut current = start;
    for _ in 0..MAX_ROUNDS {
        let shaped = shape(&current);
        let next = learn(&shaped);
        if shaped == current && next == current {
            return Ok(current);
        }
        current = next;
    }
    Err(AnonymizeError::NotSettled)
}

/// `text` anonymized: all the rules once, then the shape rules (with `tokens`) and the
/// learned names until nothing changes.
///
/// # Errors
///
/// [`AnonymizeError::AddressSpaceExhausted`] when the documentation ranges run out;
/// [`AnonymizeError::NotSettled`] as for [`settle`].
pub(super) fn text(
    anonymizer: &mut Anonymizer,
    text: &str,
    tokens: Tokens,
) -> Result<String, AnonymizeError> {
    let shaped = anonymizer.shapes(text, tokens)?;
    let values = learned(anonymizer);
    let first = fold::replace_all_except(&shaped, &values, |_| false);
    settle(
        first,
        |current| shapes::redact(current, tokens),
        |current| fold::replace_all_except(current, &values, is_synthetic),
    )
}

/// The object key `key` outside a name-keyed map: all the shape and address rules once, then
/// the shape rules until nothing changes. A learned name is not replaced in a key.
///
/// # Errors
///
/// As [`text`].
pub(super) fn key(anonymizer: &mut Anonymizer, key: &str) -> Result<String, AnonymizeError> {
    let first = anonymizer.shapes(key, Tokens::Redact)?;
    settle(
        first,
        |current| shapes::redact(current, Tokens::Redact),
        str::to_owned,
    )
}

/// `text` with the shape rules applied to each line, the way the self-check reads a file.
fn redact_lines(text: &str) -> String {
    let mut output = String::with_capacity(text.len());
    for line in text.split_inclusive('\n') {
        let (body, end) = line
            .strip_suffix('\n')
            .map_or((line, ""), |body| (body, "\n"));
        output.push_str(&shapes::redact(body, Tokens::Redact));
        output.push_str(end);
    }
    output
}

/// The printed configuration `printed` with every learned value replaced, then settled line
/// by line.
///
/// A word of the firmware's vocabulary is never altered. The values that span several words
/// are replaced here, and so is what a word reveals only next to the one before it (the
/// word after one that ends in `ns3` is a payload).
///
/// # Errors
///
/// [`AnonymizeError::NotSettled`] as for [`settle`].
pub(super) fn config(anonymizer: &Anonymizer, printed: &str) -> Result<String, AnonymizeError> {
    let values = learned(anonymizer);
    let held = |candidate: &str| anonymizer.vocabulary.is_key(candidate);
    let first = fold::replace_all_except(printed, &values, held);
    settle(first, redact_lines, |current| {
        fold::replace_all_except(current, &values, |kept| held(kept) || is_synthetic(kept))
    })
}

#[cfg(test)]
mod tests {
    //! The loop: a text that never settles, and the rules whose output a second pass used to
    //! change. Planted values are built at run time.

    use serde_json::json;

    use super::{AnonymizeError, settle};
    use crate::anonymize::{
        Anonymizer, PLACEHOLDER,
        shapes::{Tokens, redact},
    };

    /// A text that keeps changing is an error and nothing of it is returned; one that stops
    /// changing is returned as it is.
    ///
    /// # Panics
    ///
    /// Panics when a text that never settles is returned or one that settles is refused.
    #[test]
    fn a_text_that_never_settles_is_an_error_and_one_that_stops_is_kept() {
        assert_eq!(
            settle("a".to_owned(), |text| format!("{text}x"), str::to_owned),
            Err(AnonymizeError::NotSettled),
            "a growing text"
        );
        assert_eq!(
            settle(
                "ab".to_owned(),
                |text| text.strip_suffix('b').unwrap_or(text).to_owned(),
                str::to_owned
            )
            .as_deref(),
            Ok("a"),
            "a text that stops after one change"
        );
    }

    /// Two learned names that have the shape of each other's alias swap once and settle, as
    /// the self-check never looks for a name of that shape.
    ///
    /// # Panics
    ///
    /// Panics when the swap does not settle or is written twice.
    #[test]
    fn two_names_that_are_each_others_alias_settle() {
        let (first, second) = (format!("host-{}", 2_u8), format!("host-{}", 1_u8));
        let mut anonymizer = Anonymizer::new();
        for name in [&first, &second] {
            assert!(
                anonymizer.json(&json!({"hostname": name})).is_ok(),
                "learning"
            );
        }
        assert_eq!(
            anonymizer.text(&format!("{second} {first}")).as_deref(),
            Ok(format!("{first} {second}").as_str()),
            "each name is replaced once"
        );
    }

    /// A configuration line is settled as the self-check reads it, whole.
    ///
    /// A word that ends in `ns3` makes the word after it a payload only when the two are read
    /// as one line, so the word-by-word anonymizing leaves it.
    ///
    /// # Panics
    ///
    /// Panics when a written line is still changed by the shape rules.
    #[test]
    fn a_configuration_line_is_settled_as_the_self_check_reads_it() {
        let mut anonymizer = Anonymizer::new();
        let text = "! $$$ Model: KN-1811\ninterface Bridge0\n ip route dns3 next-hop\n";
        let written = anonymizer.config(text).unwrap_or_default();
        assert!(
            written.contains(PLACEHOLDER),
            "the word after it is replaced"
        );
        for line in written.lines() {
            assert_eq!(
                redact(line, Tokens::Redact),
                line,
                "a line is a fixed point"
            );
        }
    }

    /// What a later rule makes of the text is settled.
    ///
    /// A learned secret inside a template placeholder is no placeholder once replaced, so the
    /// parameter is replaced as a whole; a run glued to an address becomes a token once the
    /// address is rewritten, and is replaced.
    ///
    /// # Panics
    ///
    /// Panics when a later rule leaves what an earlier rule would still change.
    #[test]
    fn what_a_later_rule_makes_is_settled() {
        let secret = format!("planted-secret-{}", 1_u8);
        let mut anonymizer = Anonymizer::new();
        assert!(
            anonymizer.json(&json!({"password": secret})).is_ok(),
            "learning"
        );
        assert_eq!(
            anonymizer
                .text(&format!(
                    "https://dyn.example/nic?password={{{secret}}}&x=1"
                ))
                .as_deref(),
            Ok("https://dyn.example/nic?password=<redacted>&x=1"),
            "a learned secret in a placeholder"
        );
        let glued = format!("Zq7{}{}.1.2.3", "k".repeat(26), 10_u8);
        let written = anonymizer.text(&glued).unwrap_or_default();
        assert!(
            written.contains(PLACEHOLDER) && redact(&written, Tokens::Redact) == written,
            "a run that an address made a token"
        );
    }
}

#[cfg(test)]
mod rounds_tests;
