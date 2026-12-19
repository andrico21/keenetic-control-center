//! An item the anonymizer withheld.
//!
//! The anonymizer withholds an item, writing nothing of it, in two cases. Its text keeps
//! changing under the rules, which apply until a text no longer changes
//! ([`AnonymizeError::NotSettled`]). Or a name the router taught has the shape of an alias this
//! tool writes and is also a key of the firmware ([`AnonymizeError::AliasShapedName`]): the
//! self-check lists no name of that shape, so it could not see the key left in the file. The
//! manifest then lists the item as skipped with [`NOT_SETTLED`] or [`ALIAS_SHAPED`], and the self-check
//! refuses the whole capture: an item the anonymizer cannot vouch for is a silent gap in a
//! capture without it.

use serde_json::Value;

use super::{
    CaptureError, Rendered,
    self_check::{hits::LeakHit, place::Place},
};
use crate::anonymize::{AnonymizeError, IdentifierKind};

/// Why the manifest lists an item whose text the anonymizer could not settle.
pub(super) const NOT_SETTLED: &str = "not-settled";

/// Why the manifest lists an item that has a name of the alias shape as a key of the firmware.
pub(super) const ALIAS_SHAPED: &str = "alias-shaped-name";

/// The manifest's reason for an item whose anonymizing failed with `error`.
pub(super) fn reason(error: AnonymizeError) -> String {
    match error {
        AnonymizeError::NotSettled => NOT_SETTLED.to_owned(),
        AnonymizeError::AliasShapedName => ALIAS_SHAPED.to_owned(),
        AnonymizeError::AddressSpaceExhausted | AnonymizeError::ConfigParse => {
            format!("anonymize: {error}")
        }
    }
}

/// The kind of identifier a refusal names and the class it gives as the source, for an item
/// skipped with `reason`; `None` when that reason withholds nothing the self-check refuses.
fn class(reason: &str) -> Option<(IdentifierKind, &'static str)> {
    match reason {
        NOT_SETTLED => Some((IdentifierKind::Secret, "unlearned (text does not settle)")),
        ALIAS_SHAPED => Some((
            IdentifierKind::Host,
            "unlearned (a name of the router has the shape of an alias this tool writes)",
        )),
        _ => None,
    }
}

/// Fails when `rendered` lists an item the anonymizer withheld.
///
/// # Errors
///
/// [`CaptureError::IdentifierLeaked`] naming the first such item and holding one value-free
/// hit that names the class; it ends the run with exit code 3 like any other refusal of the
/// self-check.
pub(super) fn refuse(rendered: &Rendered) -> Result<(), CaptureError> {
    let withheld = rendered
        .manifest
        .get("items")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .find_map(|entry| {
            let kind_and_source = class(entry.get("skipped").and_then(Value::as_str)?)?;
            Some((entry.get("name").and_then(Value::as_str)?, kind_and_source))
        });
    withheld.map_or(Ok(()), |(item, (kind, source))| {
        Err(CaptureError::IdentifierLeaked {
            item: item.to_owned(),
            kind,
            hits: vec![LeakHit {
                file: item.to_owned(),
                location: "whole item".to_owned(),
                kind,
                source: source.to_owned(),
                class: "-".to_owned(),
                length: None,
                shown: None,
                place: Place::none(),
            }],
        })
    })
}

#[cfg(test)]
mod tests {
    //! An item the anonymizer withheld refuses the whole capture, whatever else it holds.

    use core::error::Error;

    use serde_json::json;
    use tempfile::TempDir;

    use super::{ALIAS_SHAPED, NOT_SETTLED, reason, refuse};
    use crate::{
        anonymize::{AnonymizeError, vocabulary::Vocabulary},
        capture::{CaptureError, Rendered, self_check::self_check},
    };

    /// A capture of one written item and the item `show-b`, which was skipped with `skipped`.
    fn rendered(skipped: &str) -> Rendered {
        Rendered {
            directory: "capture".to_owned(),
            files: [("show-a.json".to_owned(), "{}\n".to_owned())].into(),
            manifest: json!({"items": [
                {"name": "show-a", "file": "show-a.json"},
                {"name": "show-b", "skipped": skipped},
            ]}),
            identifiers: Vec::new(),
            sources: Vec::new(),
            vocabulary: Vocabulary::default(),
        }
    }

    /// The reason for an item the anonymizer withheld is the one the self-check refuses, and
    /// the run ends with exit code 3 and no capture; an item skipped for another reason is no
    /// refusal.
    ///
    /// # Errors
    ///
    /// Setup I/O errors.
    ///
    /// # Panics
    ///
    /// Panics when the capture is delivered, kept or refused with another code.
    #[test]
    #[expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
    fn an_item_the_anonymizer_withheld_refuses_the_capture_and_deletes_it()
    -> Result<(), Box<dyn Error>> {
        for (error, expected) in [
            (AnonymizeError::NotSettled, NOT_SETTLED),
            (AnonymizeError::AliasShapedName, ALIAS_SHAPED),
        ] {
            let capture = rendered(&reason(error));
            assert_eq!(reason(error), expected, "the reason");
            let scratch = TempDir::new()?;
            let directory = capture.write(scratch.path())?;
            let Err(refusal) = self_check(&directory, &capture) else {
                return Err("a capture with a withheld item was delivered".into());
            };
            assert_eq!(refusal.exit_code(), 3, "exit code");
            assert!(
                matches!(&refusal, CaptureError::IdentifierLeaked { item, kind: _, hits: _ } if item == "show-b"),
                "the refusal names the item"
            );
            assert!(!directory.exists(), "the capture was kept");
        }
        let exhausted = rendered(&reason(AnonymizeError::AddressSpaceExhausted));
        assert!(refuse(&exhausted).is_ok(), "another reason is no refusal");
        Ok(())
    }
}
