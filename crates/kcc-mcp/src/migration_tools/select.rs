//! The limit on an operator choice list and what a refused include list is to the client.

use kcc_migrate::planner::IncludeError;

use crate::McpFailure;

/// Most indices in one choice list.
pub(crate) const MAX_CHOICES: usize = 4096;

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
