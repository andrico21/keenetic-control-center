//! The log filter of `kcc serve` and `kcc mcp stdio`.
//!
//! The server kit builds its filter from `RUST_LOG`, else from `[observability] log_level`,
//! and the process environment is not kcc's to change. So `log_level` is rewritten here to
//! hold `rmcp` at INFO (see [`kcc_mcp::log_filter`]), and a `RUST_LOG` that would raise it
//! is refused, because `rmcp` writes the arguments of every MCP call at DEBUG and TRACE.

use std::env;

use kcc_mcp::log_filter;
use rmcp_server_kit::config::ObservabilityConfig;

use crate::server_error::ServerError;

/// Holds `rmcp` at INFO in the filter the kit is about to build from `observability`;
/// returns whether the configured `log_level` had to change.
///
/// # Errors
///
/// Returns [`ServerError::LogFilterRaisesRmcp`] when `RUST_LOG` is set to a filter that
/// asks for more than INFO from an `rmcp` target or that cannot be read.
pub(crate) fn hold_rmcp(observability: &mut ObservabilityConfig) -> Result<bool, ServerError> {
    let environment = env::var("RUST_LOG").ok().filter(|spec| !spec.is_empty());
    if environment.is_some_and(|spec| log_filter::pin(&spec).lowered) {
        return Err(ServerError::LogFilterRaisesRmcp);
    }
    let pinned = log_filter::pin(&observability.log_level);
    observability.log_level = pinned.directives;
    Ok(pinned.lowered)
}
