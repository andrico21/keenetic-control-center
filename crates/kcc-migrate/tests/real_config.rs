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
#[cfg(test)]
#[path = "real_config/factory_default.rs"]
mod factory_default;
#[cfg(test)]
#[path = "real_config/own_hardware.rs"]
mod own_hardware;
#[path = "real_config/report.rs"]
mod report;
#[path = "real_config/twin.rs"]
mod twin;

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
        classes::{self, TestResult},
        report,
    };

    /// The saved configuration to migrate, in the shape a router sends it, and the name of
    /// its source.
    pub(crate) fn source_text() -> TestResult<(String, &'static str)> {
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

    /// Todo 47: a target that lacks a switch port is asked about it instead of being sent its
    /// lines.
    ///
    /// The same source is classified onto the fake KN-1811 and onto the same fake without
    /// `GigabitEthernet0/1` in its interface list. Both runs account for every line; the
    /// lines of that port have evidence on both, copied on the first and left out on the
    /// second, so the hardware-bound copies shrink and the skipped lines grow by as much.
    #[tokio::test]
    async fn a_target_without_a_port_leaves_its_lines_out_and_every_line_stays_accounted()
    -> TestResult {
        let (text, name) = source_text()?;
        let with = accounting::target(Model::Kn1811).await?;
        let mut without = accounting::target(Model::Kn1811).await?;
        let listed = without
            .interface_inventory
            .as_mut()
            .ok_or("the fake lists no interfaces")?;
        if !listed.remove("GigabitEthernet0/1") {
            return Err("the fake does not list GigabitEthernet0/1".into());
        }
        let kept = accounting::account(&text, &with)?;
        let lost = accounting::account(&text, &without)?;
        report::append(&report::section(name, "KN-1811 without a port", &lost))?;
        none(&kept, "KN-1811")?;
        none(&lost, "KN-1811 without a port")?;
        let column = |found: &Accounting, class: &str| {
            accounting::columns()
                .iter()
                .position(|candidate| *candidate == class)
                .and_then(|index| accounting::totals(found).get(index).copied())
                .unwrap_or_default()
        };
        let lacks = |found: &Accounting| {
            found
                .evidence
                .get("migration-evidence-target-lacks")
                .copied()
                .unwrap_or_default()
        };
        let moved =
            column(&kept, classes::BOUND_COPY).saturating_sub(column(&lost, classes::BOUND_COPY));
        let grew = column(&lost, classes::SKIPPED).saturating_sub(column(&kept, classes::SKIPPED));
        let total = |found: &Accounting| accounting::totals(found).iter().sum::<usize>();
        if moved == 0 {
            Err("no line of the port was hardware-bound".into())
        } else if grew != moved {
            Err("the lines that stopped being copied are not the lines that are skipped now".into())
        } else if lacks(&lost) != lacks(&kept).saturating_add(moved) {
            Err("the evidence does not say the target lacks the port".into())
        } else if total(&kept) != total(&lost) {
            Err("a line is not accounted for exactly once on both targets".into())
        } else {
            Ok(())
        }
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
