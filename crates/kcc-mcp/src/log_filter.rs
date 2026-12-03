//! The log filter kcc builds: whatever an operator asks for, `rmcp` logs at INFO at most.
//!
//! `rmcp` writes the arguments of every call at DEBUG and every message at TRACE, so a
//! value typed into a tool (a password inside a command line, a key) would reach a log
//! line under a filter such as `debug` or `trace`. [`pin`] rewrites a filter so that no
//! `rmcp` target logs above INFO and leaves every other directive as it was.

use tracing_subscriber::filter::{LevelFilter, Targets};

/// The roots of the targets that can carry a call's arguments.
const HELD: [&str; 2] = ["rmcp", "rmcp_server_kit"];

/// The filter kcc uses when an operator's filter cannot be read, and its default.
pub const DEFAULT: &str = "info,rmcp=warn,rmcp_server_kit=info";

/// A log filter with `rmcp` held at INFO.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct Pinned {
    /// The directives, as `tracing` filter text.
    pub directives: String,
    /// Whether the filter asked for more than INFO from an `rmcp` target, or could not be
    /// read, and was changed.
    pub lowered: bool,
}

/// Whether `target` belongs to `rmcp` or its server kit.
fn held(target: &str) -> bool {
    target.starts_with("rmcp")
}

/// `spec` with every `rmcp` target held at INFO.
///
/// A directive that asks for more is dropped, and when the default level is above INFO
/// `rmcp` and `rmcp_server_kit` are capped unless the filter already caps them. A filter
/// that cannot be read becomes [`DEFAULT`].
#[inline]
#[must_use]
pub fn pin(spec: &str) -> Pinned {
    let directives = spec
        .split(',')
        .map(str::trim)
        .filter(|directive| !directive.is_empty())
        .collect::<Vec<_>>()
        .join(",");
    if directives.is_empty() {
        return Pinned {
            directives,
            lowered: false,
        };
    }
    let Ok(parsed) = directives.parse::<Targets>() else {
        return Pinned {
            directives: DEFAULT.to_owned(),
            lowered: true,
        };
    };
    let default = parsed.default_level();
    let verbose_default = default.is_some_and(|level| level > LevelFilter::INFO);
    let mut lowered = false;
    let mut kept = Vec::new();
    for (target, level) in &parsed {
        if held(target) && level > LevelFilter::INFO {
            lowered = true;
        } else {
            kept.push((target.to_owned(), level));
        }
    }
    for root in HELD {
        if verbose_default && !kept.iter().any(|(target, _level)| target == root) {
            lowered = true;
            kept.push((root.to_owned(), LevelFilter::INFO));
        }
    }
    let mut rebuilt = Targets::new().with_targets(kept);
    if let Some(level) = default {
        rebuilt = rebuilt.with_default(level);
    }
    Pinned {
        directives: rebuilt.to_string(),
        lowered,
    }
}

#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    reason = "test code is not rendered API documentation"
)]
mod tests {
    use core::error::Error;

    use tracing::Level;

    use super::{DEFAULT, Targets, pin};

    type TestResult = Result<(), Box<dyn Error>>;

    /// The targets of `rmcp` that carry arguments, at the levels that write them.
    const PROBES: [(&str, Level); 6] = [
        ("rmcp", Level::DEBUG),
        ("rmcp::service", Level::DEBUG),
        ("rmcp::service", Level::TRACE),
        ("rmcp::transport::streamable_http", Level::TRACE),
        ("rmcp_server_kit", Level::DEBUG),
        ("rmcp_server_kit::transport", Level::TRACE),
    ];

    /// The pinned filter of `spec` as a target filter.
    fn held(spec: &str) -> Result<(Targets, bool), Box<dyn Error>> {
        let pinned = pin(spec);
        Ok((pinned.directives.parse()?, pinned.lowered))
    }

    /// No filter an operator can write lets an `rmcp` target log above INFO, and the
    /// answer says when it had to change one.
    #[test]
    fn no_filter_raises_rmcp_above_info() -> TestResult {
        for spec in [
            "debug",
            "trace",
            "5",
            "rmcp=debug",
            "rmcp",
            "rmcp=trace,rmcp::service=trace",
            "rmcp::service=trace",
            "rmcp_server_kit=trace",
            "info,rmcp::transport=debug",
            "warn,rmcp_server_kit::auth=debug",
            " debug ,, rmcp=trace ",
            "info,,rmcp=debug",
        ] {
            let (filter, lowered) = held(spec)?;
            for (target, level) in PROBES {
                assert!(
                    !filter.would_enable(target, &level),
                    "{spec}: {target} at {level}"
                );
            }
            assert!(lowered, "{spec}");
        }
        Ok(())
    }

    /// A filter that already holds `rmcp` down, and every other directive, is kept.
    #[test]
    fn the_other_directives_are_kept() -> TestResult {
        for spec in [
            "info,rmcp=warn,rmcp_server_kit=info,kcc_rci=debug,kcc_domain=debug",
            "kcc_rci=trace",
            "warn,kcc_web=debug",
        ] {
            let (filter, lowered) = held(spec)?;
            let asked: Targets = spec.parse()?;
            for (target, level) in [
                ("kcc_rci", Level::DEBUG),
                ("kcc_domain", Level::DEBUG),
                ("kcc_web", Level::DEBUG),
                ("kcc_app", Level::INFO),
                ("kcc_app", Level::TRACE),
                ("rmcp", Level::WARN),
                ("rmcp_server_kit", Level::INFO),
                ("rmcp", Level::INFO),
            ] {
                let target_asked = asked.would_enable(target, &level);
                let held_down = target.starts_with("rmcp") && level > Level::INFO;
                assert_eq!(
                    filter.would_enable(target, &level),
                    target_asked && !held_down,
                    "{spec}: {target} at {level}"
                );
            }
            assert!(!lowered, "{spec}: nothing had to change");
        }
        Ok(())
    }

    /// A filter with no directive stays empty, and one kcc cannot read becomes its default
    /// and says so.
    #[test]
    fn an_empty_filter_stays_and_an_unreadable_one_becomes_the_default() {
        assert_eq!(
            pin(" , "),
            super::Pinned {
                directives: String::new(),
                lowered: false
            }
        );
        for spec in ["a=b=c", "kcc=loud", "info,rmcp=loud"] {
            let pinned = pin(spec);
            assert_eq!(pinned.directives, DEFAULT, "{spec}");
            assert!(pinned.lowered, "{spec}");
        }
    }
}
