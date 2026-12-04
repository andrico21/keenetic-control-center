//! The log subscriber of every kcc command, and the one writer every line passes through.
//!
//! The server kit builds a subscriber of its own that writes to stderr and offers no place to
//! put a writer in front of it, and `rmcp` logs the arguments of every MCP call at DEBUG and
//! TRACE. So kcc installs its own subscriber, whose writer is [`LogWriter`]: it hides the
//! secrets of each line unless `[observability] reveal_secrets_in_logs` is set.

use std::{env, io};

use kcc_app::settings::logging::Observability;
use kcc_config::log_mask::LogWriter;
use rmcp_server_kit::diagnostics::{DiagnosticExposure, set_diagnostic_exposure};
use tracing::{Dispatch, Level, level_filters::LevelFilter};
use tracing_subscriber::{
    EnvFilter,
    filter::Targets,
    util::{SubscriberInitExt as _, TryInitError},
};

/// The variable the log filter is read from; it wins over `[observability] log_level`.
const FILTER_VARIABLE: &str = "RUST_LOG";

/// The targets of the MCP library, which logs the arguments of every call above INFO.
const MCP_TARGETS: [&str; 2] = ["rmcp", "rmcp_server_kit"];

/// A subscriber that formats the events `filter` lets through and writes them to `sink`.
///
/// The lines are JSON when `json`, and go through the masking writer: they are masked unless
/// `reveal`.
pub(crate) fn dispatch<W, S>(filter: EnvFilter, json: bool, reveal: bool, sink: S) -> Dispatch
where
    S: Fn() -> W + Send + Sync + 'static,
    W: io::Write,
{
    let builder = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_env_filter(filter)
        .with_writer(move || LogWriter::new(sink(), reveal));
    if json {
        Dispatch::new(builder.json().finish())
    } else {
        Dispatch::new(builder.finish())
    }
}

/// Installs the subscriber of a short-lived command on stderr when `RUST_LOG` is set.
///
/// The lines are always masked, because the switch that reveals them belongs to the servers.
/// An existing subscriber is left alone.
pub(crate) fn install_stderr() {
    let Some(spec) = env::var(FILTER_VARIABLE)
        .ok()
        .filter(|spec| !spec.is_empty())
    else {
        return;
    };
    drop(dispatch(EnvFilter::new(spec), false, false, io::stderr).try_init());
}

/// Installs the subscriber of `kcc serve` and `kcc mcp stdio` on stderr.
///
/// The filter is `RUST_LOG` when that is a filter, else `[observability] log_level`; the lines
/// are JSON for `log_format = "json"`. The kit's `log_*` diagnostic switches, which its own
/// initializer would have applied, are applied here, and the WARN of [`announce`] is logged.
///
/// # Errors
///
/// Returns [`TryInitError`] when a subscriber is installed already.
pub(crate) fn install_for_server(settings: &Observability) -> Result<(), TryInitError> {
    let level = settings.kit.log_level.as_str();
    let (filter, spec) = EnvFilter::try_from_default_env().map_or_else(
        |_unset| (EnvFilter::new(level), level.to_owned()),
        |filter| (filter, env::var(FILTER_VARIABLE).unwrap_or_default()),
    );
    let reveal = settings.reveal_secrets_in_logs;
    dispatch(
        filter,
        settings.kit.log_format == "json",
        reveal,
        io::stderr,
    )
    .try_init()?;
    let mut exposure = DiagnosticExposure::default();
    exposure.plaintext_oauth_tokens = settings.kit.log_plaintext_oauth_tokens;
    exposure.oauth_claim_values = settings.kit.log_oauth_claim_values;
    exposure.tool_call_arguments = settings.kit.log_tool_call_arguments;
    exposure.upstream_error_bodies = settings.kit.log_upstream_error_bodies;
    set_diagnostic_exposure(&exposure);
    announce(reveal, raises_mcp_logging(&spec));
    Ok(())
}

/// Logs the one WARN of a server's start: the lines are revealed, else the filter asks the
/// MCP library for more than INFO (`raises`) and the lines are masked.
fn announce(reveal: bool, raises: bool) {
    if reveal {
        tracing::warn!(
            "[observability] reveal_secrets_in_logs is on: values typed into MCP calls, passwords included, are written to the log as they are"
        );
        return;
    }
    if raises {
        tracing::warn!(
            "the log filter asks for rmcp logging above INFO: rmcp writes the arguments of every MCP call, so kcc masks typed values in every log line; [observability] reveal_secrets_in_logs shows them"
        );
    }
}

/// Whether the filter `spec` lets an MCP library event above INFO through.
///
/// That is a directive naming an `rmcp` target above INFO, or a level that reaches those
/// targets. A filter that is not a list of `target=level` directives counts as one that does.
fn raises_mcp_logging(spec: &str) -> bool {
    let Ok(targets) = spec.parse::<Targets>() else {
        return true;
    };
    targets
        .iter()
        .any(|(target, level)| target.starts_with("rmcp") && level > LevelFilter::INFO)
        || MCP_TARGETS
            .iter()
            .any(|target| targets.would_enable(target, &Level::DEBUG))
}

#[cfg(test)]
#[expect(
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
mod tests {
    use kcc_testkit::log_capture::Captured;
    use tracing::dispatcher::with_default;
    use tracing_subscriber::EnvFilter;

    use super::{dispatch, raises_mcp_logging};

    /// What the subscriber `dispatch` builds writes for one event that carries a password
    /// field and a router name.
    fn written(json: bool, reveal: bool, secret: &str) -> String {
        let captured = Captured::default();
        let sink = captured.clone();
        let subscriber = dispatch(EnvFilter::new("trace"), json, reveal, move || sink.clone());
        with_default(&subscriber, || {
            tracing::info!(password = %secret, router = "lab-1", "signed in");
        });
        captured.text()
    }

    /// Every line of the text and of the JSON format passes through the masking writer; the
    /// opt-in writes the same line as it is.
    #[test]
    fn both_formats_write_through_the_masking_writer() {
        let secret = format!("w{}", 9_u16.pow(3));
        for json in [false, true] {
            let masked = written(json, false, &secret);
            assert!(!masked.contains(&secret), "json={json}: {masked}");
            assert!(masked.contains("<redacted>"), "json={json}: {masked}");
            assert!(masked.contains("lab-1"), "json={json}: {masked}");
            let revealed = written(json, true, &secret);
            assert!(revealed.contains(&secret), "json={json}: {revealed}");
        }
    }

    /// A filter that lets `rmcp` log above INFO is told from one that does not; a filter this
    /// reading cannot parse counts as one that does.
    #[test]
    fn the_filters_that_raise_rmcp_are_told_from_the_ones_that_do_not() {
        for (spec, raises) in [
            ("info,rmcp=warn,rmcp_server_kit=info", false),
            ("info", false),
            ("warn,kcc_rci=debug", false),
            ("info,rmcp=info,rmcp_server_kit=info,kcc_rci=trace", false),
            ("debug", true),
            ("trace", true),
            ("info,rmcp=debug", true),
            ("rmcp_server_kit::auth=trace", true),
            ("info,[span{field=x}]=debug", true),
        ] {
            assert_eq!(raises_mcp_logging(spec), raises, "{spec}");
        }
    }
}
