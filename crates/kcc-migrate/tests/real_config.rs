//! Todo 31 (D): migration dry runs of a real router's whole running configuration onto fake
//! targets, every line accounted for.
//!
//! The source is the saved configuration of the capture named by `KCC_LIVE_CAPTURE_DIR`
//! (absolute) when it is set, and otherwise the committed real-shape configuration of
//! KN-1811 on 5.1.10, in the file shape a router sends (CRLF endings, six header lines, a
//! checksum over the raw body), so every dry run goes through the checksum rule. A capture
//! without its saved configuration (one made before that item existed) is sealed from its
//! running configuration. Only the planner runs: nothing is applied, and a line counted as
//! default copy is not verified on a router. Failures and the report (appended to the file
//! `KCC_COVERAGE_REPORT` names, when set) carry families, classes and counts only, never a
//! configuration value.

extern crate alloc;

#[path = "real_config/accounting.rs"]
mod accounting;
#[path = "real_config/classes.rs"]
mod classes;
#[path = "real_config/report.rs"]
mod report;

#[cfg(test)]
mod tests {
    #![expect(
        clippy::missing_errors_doc,
        clippy::missing_panics_doc,
        reason = "integration-test helpers propagate fixture failures"
    )]

    use std::{env, path::PathBuf};

    use kcc_migrate::{presets::groups::SettingsGroupEngine, source::SourceConfig};
    use kcc_testkit::{capture::replay::Replay, model::Model, saved_config};

    use crate::{
        accounting::{self, Accounting},
        classes::TestResult,
        report,
    };

    /// The saved configuration to migrate, in the shape a router sends it, and the name of
    /// its source.
    fn source_text() -> TestResult<(String, &'static str)> {
        let (replay, name) = match env::var_os("KCC_LIVE_CAPTURE_DIR") {
            Some(directory) => (Replay::load(&PathBuf::from(directory))?, "capture"),
            None => (Replay::committed()?, "committed real-shape configuration"),
        };
        if let Some(saved) = replay.startup_config() {
            return Ok((saved.to_owned(), name));
        }
        let running = replay
            .running_config()
            .ok_or("the source has no running configuration")?;
        Ok((saved_config::reseal(running)?, name))
    }

    /// `Ok` when the dry run `found` has no problem.
    fn none(found: &Accounting, target: &str) -> TestResult {
        if found.problems.is_empty() {
            Ok(())
        } else {
            Err(format!(
                "lines the dry run onto {target} cannot account for:\n{}",
                found.problems.join("\n")
            )
            .into())
        }
    }

    /// Todo 42: the saved configuration of the source reads through the checksum rule.
    ///
    /// Its header states the digest of its exact bytes, the file has CRLF endings, and it
    /// parses to commands.
    #[test]
    fn the_saved_configuration_passes_the_checksum_rule() -> TestResult {
        let (text, _name) = source_text()?;
        if !text.contains("\r\n") || saved_config::stated(&text).is_none() {
            return Err("the file lacks its CRLF endings or its checksum header".into());
        }
        let source = SourceConfig::from_bytes(text.as_bytes())?;
        if source.ast.nodes.is_empty() {
            return Err("the checked file holds no command".into());
        }
        Ok(())
    }

    /// Todo 42: a preset copy reads the saved configuration through the checksum rule.
    ///
    /// Every settings group is selected from the parsed file the way a preset capture does,
    /// and at least one group finds settings in it.
    #[test]
    fn a_preset_is_selected_from_the_saved_configuration() -> TestResult {
        let (text, _name) = source_text()?;
        let source = SourceConfig::from_bytes(text.as_bytes())?;
        let engine = SettingsGroupEngine::embedded()?;
        let mut found = 0_usize;
        for group in engine.groups()? {
            found = found.saturating_add(
                engine
                    .select(&source.ast, &[group.id.as_str()])?
                    .lines
                    .len(),
            );
        }
        if found == 0 {
            return Err("no settings group found a setting in the saved configuration".into());
        }
        Ok(())
    }

    /// Todo 31: every line of the real running configuration has exactly one migration class
    /// on a fake target of the same model.
    ///
    /// A setting is counted by its one classified item and a context line by the settings
    /// below it, so no family is lost without a trace. A line the redaction registry
    /// changes is never counted as a plain default copy.
    #[tokio::test]
    async fn every_real_configuration_line_has_one_migration_class() -> TestResult {
        let (text, name) = source_text()?;
        let found = accounting::account(&text, &accounting::target(Model::Kn1811).await?)?;
        report::append(&report::section(name, "KN-1811", &found))?;
        none(&found, "KN-1811")
    }

    /// Todo 31: the same accounting holds on a fake of a different model, and the report
    /// shows which classes the lines move between.
    ///
    /// A target of another model has other ports, radios and catalog lines; every setting
    /// line still has exactly one class, and a line the planner cannot build there moves
    /// from the copy classes to the unsupported one instead of vanishing.
    #[tokio::test]
    async fn every_line_has_one_class_on_a_different_model_too() -> TestResult {
        let (text, name) = source_text()?;
        let same = accounting::account(&text, &accounting::target(Model::Kn1811).await?)?;
        let other = accounting::account(&text, &accounting::target(Model::Kn1010).await?)?;
        report::append(&report::section(name, "KN-1010", &other))?;
        report::append(&report::movement(("KN-1811", &same), ("KN-1010", &other)))?;
        none(&other, "KN-1010")?;
        let lines = |found: &Accounting| accounting::totals(found).iter().sum::<usize>();
        if lines(&same) == lines(&other) {
            Ok(())
        } else {
            Err("the same source has a different number of lines on another target".into())
        }
    }
}
