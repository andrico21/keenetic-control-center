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
use tracing::{Dispatch, Level, dispatcher::with_default, level_filters::LevelFilter};
use tracing_subscriber::{
    EnvFilter,
    filter::Targets,
    util::{SubscriberInitExt as _, TryInitError},
};

/// The variable the log filter is read from; it wins over `[observability] log_level`.
const FILTER_VARIABLE: &str = "RUST_LOG";

/// The targets of the MCP library, which logs the arguments of every call above INFO.
const MCP_TARGETS: [&str; 2] = ["rmcp", "rmcp_server_kit"];

/// The filter of the subscriber that logs the start WARN: everything from WARN up.
const ANNOUNCEMENT_FILTER: &str = "warn";

/// A subscriber that formats the events `filter` lets through and writes them to `sink`.
///
/// The lines are JSON when `json`, and go through the masking writer: they are masked unless
/// `reveal`. A line that cannot be written (a stderr whose reader has gone away) is dropped:
/// the builder's default would report it with `eprintln!`, which panics on that same stderr.
pub(crate) fn dispatch<W, S>(filter: EnvFilter, json: bool, reveal: bool, sink: S) -> Dispatch
where
    S: Fn() -> W + Send + Sync + 'static,
    W: io::Write,
{
    let builder = tracing_subscriber::fmt()
        .with_ansi(false)
        .log_internal_errors(false)
        .with_env_filter(filter)
        .with_writer(move || LogWriter::new(sink(), reveal));
    if json {
        Dispatch::new(builder.json().finish())
    } else {
        Dispatch::new(builder.finish())
    }
}

/// The subscriber of a short-lived command: the lines `spec` lets through, always masked,
/// because the switch that reveals them belongs to the servers.
fn short_lived<W, S>(spec: String, sink: S) -> Dispatch
where
    S: Fn() -> W + Send + Sync + 'static,
    W: io::Write,
{
    dispatch(EnvFilter::new(spec), false, false, sink)
}

/// Installs the subscriber of a short-lived command on stderr when `RUST_LOG` is set.
///
/// An existing subscriber is left alone.
pub(crate) fn install_stderr() {
    let Some(spec) = env::var(FILTER_VARIABLE)
        .ok()
        .filter(|spec| !spec.is_empty())
    else {
        return;
    };
    drop(short_lived(spec, io::stderr).try_init());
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
    let json = settings.kit.log_format == "json";
    dispatch(filter, json, reveal, io::stderr).try_init()?;
    let mut exposure = DiagnosticExposure::default();
    exposure.plaintext_oauth_tokens = settings.kit.log_plaintext_oauth_tokens;
    exposure.oauth_claim_values = settings.kit.log_oauth_claim_values;
    exposure.tool_call_arguments = settings.kit.log_tool_call_arguments;
    exposure.upstream_error_bodies = settings.kit.log_upstream_error_bodies;
    set_diagnostic_exposure(&exposure);
    announce(reveal, raises_mcp_logging(&spec), json, io::stderr);
    Ok(())
}

/// Logs the one WARN of a server's start: the lines are revealed, else the filter asks the
/// MCP library for more than INFO (`raises`) and the lines are masked.
///
/// The WARN is written to `sink` by a subscriber of its own that no filter touches, as a record
/// of the same format as every other line, so the filter that makes it necessary cannot drop it.
fn announce<W, S>(reveal: bool, raises: bool, json: bool, sink: S)
where
    S: Fn() -> W + Send + Sync + 'static,
    W: io::Write,
{
    let announcer = dispatch(EnvFilter::new(ANNOUNCEMENT_FILTER), json, reveal, sink);
    with_default(&announcer, || match (reveal, raises) {
        (true, _) => tracing::warn!(
            "[observability] reveal_secrets_in_logs is on: values typed into MCP calls, passwords included, are written to the log as they are"
        ),
        (false, true) => tracing::warn!(
            "the log filter asks for rmcp logging above INFO: rmcp writes the arguments of every MCP call, so kcc masks typed values in every log line; [observability] reveal_secrets_in_logs shows them"
        ),
        (false, false) => {}
    });
}

/// Whether the filter `spec` lets an MCP library event above INFO through.
///
/// That is a directive naming an `rmcp` target above INFO, or a level that reaches those
/// targets. A span or field directive (`[span]=trace`, `[{field}]=debug`) counts as one that
/// does: it enables events inside a span or with a field whose names are the library's own,
/// which the text cannot say. So does a filter that is not a list of `target=level`
/// directives. The WARN is cheap; a missing one is the defect.
fn raises_mcp_logging(spec: &str) -> bool {
    if spec.contains('[') {
        return true;
    }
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
    use core::panic::AssertUnwindSafe;
    use std::{io, panic::catch_unwind};

    use kcc_testkit::log_capture::Captured;
    use tracing::{Level, dispatcher::with_default};
    use tracing_subscriber::EnvFilter;

    use super::{announce, dispatch, raises_mcp_logging, short_lived};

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
            ("rmcp=debug", true),
            ("rmcp=trace", true),
            ("rmcp::service=trace", true),
            ("r=debug", true),
            ("rmc=trace", true),
            ("info,rm=trace", true),
            ("[serve_inner]", true),
            ("info,[serve_inner]=trace", true),
            (
                "info,rmcp=info,rmcp_server_kit=info,[serve_inner]=trace",
                true,
            ),
            ("info,[{request}]=trace", true),
            ("[{id}]=debug", true),
            ("info,rmcp=info,rmcp_server_kit=info", false),
            ("debug,rmcp=info,rmcp_server_kit=info", false),
            (
                "info,rmcp=warn,rmcp_server_kit=info,kcc_rci=debug,kcc_domain=debug",
                false,
            ),
            ("off", false),
        ] {
            assert_eq!(raises_mcp_logging(spec), raises, "{spec}");
        }
    }

    /// For a filter that names plain targets, the reading of its text agrees with what the
    /// filter itself lets an MCP library event through.
    #[test]
    fn the_text_reading_agrees_with_what_the_filter_enables() {
        for spec in [
            "debug",
            "trace",
            "info",
            "warn,kcc_rci=debug",
            "info,rmcp=debug",
            "rmcp=trace",
            "r=debug",
            "rmc=trace",
            "info,rm=trace",
            "rmcp_server_kit=debug",
            "debug,rmcp=info,rmcp_server_kit=info",
            "info,rmcp=warn,rmcp_server_kit=info,kcc_rci=debug",
            "off",
        ] {
            let subscriber = dispatch(EnvFilter::new(spec), false, false, io::sink);
            let enabled = with_default(&subscriber, || {
                tracing::enabled!(target: "rmcp::service", Level::DEBUG)
                    || tracing::enabled!(target: "rmcp_server_kit::auth", Level::DEBUG)
            });
            assert_eq!(raises_mcp_logging(spec), enabled, "{spec}");
        }
    }

    /// A sink that refuses every write, as the stderr of a supervisor that went away does.
    struct Gone;

    impl io::Write for Gone {
        fn write(&mut self, _record: &[u8]) -> io::Result<usize> {
            Err(io::ErrorKind::BrokenPipe.into())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    /// A log line that cannot be written is dropped and the caller goes on: the formatter
    /// neither panics nor reports the failure anywhere else.
    #[test]
    fn a_sink_that_refuses_the_write_drops_the_event_and_the_caller_goes_on() {
        for json in [false, true] {
            let subscriber = dispatch(EnvFilter::new("trace"), json, false, || Gone);
            let outcome = catch_unwind(AssertUnwindSafe(|| {
                with_default(&subscriber, || {
                    tracing::info!("one");
                    tracing::warn!("two");
                    7_u8
                })
            }));
            assert_eq!(outcome.ok(), Some(7_u8), "json={json}");
        }
    }

    /// What `announce` writes for a start, in the text or the JSON format.
    fn announced(reveal: bool, raises: bool, json: bool) -> String {
        let captured = Captured::default();
        let sink = captured.clone();
        announce(reveal, raises, json, move || sink.clone());
        captured.text()
    }

    /// The start WARN is one record of the log's own format that no filter can drop.
    ///
    /// It is written with a filter installed that has no directive for kcc at all, and not at
    /// all when the filter does not raise `rmcp` and the opt-in is off.
    #[test]
    fn the_start_warn_is_one_record_that_no_installed_filter_drops() {
        let ambient = dispatch(EnvFilter::new("rmcp=debug"), false, false, io::sink);
        with_default(&ambient, || {
            let raised = announced(false, true, false);
            assert_eq!(raised.lines().count(), 1_usize, "{raised}");
            assert!(raised.contains(" WARN kcc::log_init: "), "{raised}");
            assert!(raised.contains("rmcp logging above INFO"), "{raised}");

            let revealed = announced(true, true, false);
            assert_eq!(revealed.lines().count(), 1_usize, "{revealed}");
            assert!(
                revealed.contains("reveal_secrets_in_logs is on"),
                "{revealed}"
            );
            assert!(!revealed.contains("above INFO"), "{revealed}");

            assert_eq!(announced(false, false, false), "");

            let json = announced(false, true, true);
            let record: serde_json::Value =
                serde_json::from_str(json.trim_end()).unwrap_or_default();
            assert_eq!(
                record.pointer("/level"),
                Some(&serde_json::json!("WARN")),
                "{json}"
            );
            assert_eq!(
                record.pointer("/target"),
                Some(&serde_json::json!("kcc::log_init")),
                "{json}"
            );
        });
    }

    /// The subscriber of a short-lived command always masks: it has no way to reveal.
    #[test]
    fn the_short_lived_commands_always_mask() {
        let secret = format!("w{}", 7_u16.pow(3));
        let captured = Captured::default();
        let sink = captured.clone();
        let subscriber = short_lived("trace".to_owned(), move || sink.clone());
        with_default(&subscriber, || {
            tracing::info!(password = %secret, router = "lab-1", "signed in");
        });
        let text = captured.text();
        assert!(!text.contains(&secret), "{text}");
        assert!(
            text.contains("<redacted>") && text.contains("lab-1"),
            "{text}"
        );
    }
}
