//! An item whose text never settled under the anonymizer's rules.
//!
//! The anonymizer applies its rules until a text no longer changes and gives up on one that
//! keeps changing, writing nothing of it ([`AnonymizeError::NotSettled`]). The manifest then
//! lists the item as skipped with [`NOT_SETTLED`], and the self-check refuses the whole
//! capture: a text that does not settle is a text the anonymizer cannot vouch for, and a
//! capture without it would be a silent gap.

use serde_json::Value;

use super::{CaptureError, Rendered, self_check::hits::LeakHit};
use crate::anonymize::{AnonymizeError, IdentifierKind};

/// Why the manifest lists an item the anonymizer could not settle.
pub(super) const NOT_SETTLED: &str = "not-settled";

/// The manifest's reason for an item whose anonymizing failed with `error`.
pub(super) fn reason(error: AnonymizeError) -> String {
    match error {
        AnonymizeError::NotSettled => NOT_SETTLED.to_owned(),
        AnonymizeError::AddressSpaceExhausted | AnonymizeError::ConfigParse => {
            format!("anonymize: {error}")
        }
    }
}

/// Fails when `rendered` lists an item that did not settle.
///
/// # Errors
///
/// [`CaptureError::IdentifierLeaked`] naming the first such item and holding one value-free
/// hit; it ends the run with exit code 3 like any other refusal of the self-check.
pub(super) fn refuse(rendered: &Rendered) -> Result<(), CaptureError> {
    let unsettled = rendered
        .manifest
        .get("items")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter(|entry| entry.get("skipped").and_then(Value::as_str) == Some(NOT_SETTLED))
        .find_map(|entry| entry.get("name").and_then(Value::as_str));
    unsettled.map_or(Ok(()), |item| {
        Err(CaptureError::IdentifierLeaked {
            item: item.to_owned(),
            kind: IdentifierKind::Secret,
            hits: vec![LeakHit {
                file: item.to_owned(),
                location: "whole item".to_owned(),
                kind: IdentifierKind::Secret,
                source: "unlearned (text does not settle)".to_owned(),
                class: "-".to_owned(),
                length: None,
                shown: None,
            }],
        })
    })
}

#[cfg(test)]
mod tests {
    //! An item that did not settle refuses the whole capture, whatever else it holds.

    use core::error::Error;

    use serde_json::json;
    use tempfile::TempDir;

    use super::{NOT_SETTLED, reason, refuse};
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

    /// The reason for a text that did not settle is the one the self-check refuses, and the
    /// run ends with exit code 3 and no capture; an item skipped for another reason is no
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
    fn an_item_that_did_not_settle_refuses_the_capture_and_deletes_it() -> Result<(), Box<dyn Error>>
    {
        let capture = rendered(&reason(AnonymizeError::NotSettled));
        assert_eq!(
            reason(AnonymizeError::NotSettled),
            NOT_SETTLED,
            "the reason"
        );
        let scratch = TempDir::new()?;
        let directory = capture.write(scratch.path())?;
        let Err(error) = self_check(&directory, &capture) else {
            return Err("a capture with an item that did not settle was delivered".into());
        };
        assert_eq!(error.exit_code(), 3, "exit code");
        assert!(
            matches!(&error, CaptureError::IdentifierLeaked { item, kind: _, hits: _ } if item == "show-b"),
            "the refusal names the item"
        );
        assert!(!directory.exists(), "the capture was kept");
        let exhausted = rendered(&reason(AnonymizeError::AddressSpaceExhausted));
        assert!(refuse(&exhausted).is_ok(), "another reason is no refusal");
        Ok(())
    }
}
