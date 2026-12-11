//! What a plan reads back from the running configuration.

use kcc_app::workflow::{PresencePredicate, VerificationSpec};

/// The words of the running-configuration lines `specs` read back as present (`wanted`) or
/// absent, each line as its words joined.
pub(crate) fn expected(specs: &[VerificationSpec], wanted: bool) -> Vec<String> {
    let predicate = if wanted {
        PresencePredicate::ConfigCommand
    } else {
        PresencePredicate::ConfigCommandAbsent
    };
    specs
        .iter()
        .filter(|spec| spec.predicate == Some(predicate))
        .filter_map(|spec| {
            spec.expected.as_array().map(|words| {
                words
                    .iter()
                    .filter_map(|word| word.as_str())
                    .collect::<Vec<_>>()
                    .join(" ")
            })
        })
        .collect()
}
