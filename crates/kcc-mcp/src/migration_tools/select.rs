//! Operator choices applied to a source before planning: settings left out and conflicting
//! scalars that take the source's value.

use alloc::collections::BTreeSet;

use kcc_config::config_text::{CliLine, Token, flatten};
use kcc_migrate::{planner::IncludeError, source::SourceConfig};

use crate::McpFailure;

/// Most indices in one choice list.
pub(crate) const MAX_CHOICES: usize = 4096;

/// The scalar keys of the source settings at `overwrite` (the words before the value).
pub(crate) fn overwrite_keys(
    source: &SourceConfig,
    overwrite: &BTreeSet<usize>,
) -> BTreeSet<String> {
    flatten(&source.ast)
        .iter()
        .enumerate()
        .filter(|(index, _line)| overwrite.contains(index))
        .filter_map(|(_index, line)| scalar_key(line))
        .collect()
}

/// What an include list the planner refused is to the client: `ValidationFailed` for an
/// index that names no planned setting or a setting that cannot be included, `Internal`
/// when the rules cannot run.
pub(crate) fn include_failure(error: &IncludeError) -> McpFailure {
    match error {
        IncludeError::UnknownLine { index: _ } | IncludeError::NotIncludable { index: _ } => {
            McpFailure::ValidationFailed
        }
        IncludeError::Rules(_) | _ => {
            tracing::error!(error = ?error, "MCP migration classification failed");
            McpFailure::Internal
        }
    }
}

/// A setting's words without its last one.
fn scalar_key(line: &CliLine) -> Option<String> {
    let words = line
        .tokens
        .iter()
        .flat_map(|token| match token {
            Token::Word(word) => vec![word.as_str()],
            Token::Ns3(payload) => vec!["ns3", payload.as_str()],
            _ => Vec::new(),
        })
        .collect::<Vec<_>>();
    words.split_last().map(|(_value, key)| key.join(" "))
}
