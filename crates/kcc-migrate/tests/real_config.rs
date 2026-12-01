//! Todo 31 (D): a migration dry run of a real router's whole running configuration onto a
//! fake target of the same model, every line accounted for.
//!
//! The source is the running configuration of the capture named by `KCC_LIVE_CAPTURE_DIR`
//! (absolute) when it is set, and otherwise the committed real-shape configuration of
//! KN-1811 on 5.1.10. Only the planner runs: nothing is applied. Failures and the report
//! (appended to the file `KCC_COVERAGE_REPORT` names, when set) carry families, classes and
//! counts only, never a configuration value.

extern crate alloc;

#[cfg(test)]
mod tests {
    #![expect(
        clippy::missing_errors_doc,
        clippy::missing_panics_doc,
        reason = "integration-test helpers propagate fixture failures"
    )]

    use alloc::collections::BTreeMap;
    use core::{error::Error, fmt::Write as _, str::FromStr as _};
    use std::{env, fs::OpenOptions, io::Write as _, path::PathBuf};

    use kcc_config::config_text::{Node, parse};
    use kcc_migrate::{
        inventory::{InventoryClient, TargetInventory},
        planner::{Choices, MigrationMaps, Planner},
        rules::{ClassifiedItem, Disposition},
        source::SourceConfig,
    };
    use kcc_rci::{RouterUrl, auth::Credentials, version::FirmwareVersion};
    use kcc_testkit::{
        DEFAULT_LOGIN, DEFAULT_PASSWORD, FakeRouter,
        capture::{families::family, replay::Replay},
        model::{Model, Profile},
        outbound::loopback_client,
    };
    use secrecy::SecretString;

    /// Test result.
    type TestResult<T = ()> = Result<T, Box<dyn Error>>;

    /// The migration classes of the report.
    const CLASSES: [&str; 5] = [
        "migrated by a rule",
        "migrated by default copy (no rule)",
        "needs manual input",
        "skipped by a rule",
        "unsupported by the target",
    ];

    /// The firmware the target inventory is collected for: the fake's own, which is older
    /// than the real source's build; the ordering of the two is not what the dry run checks.
    const FAKE_TARGET_FIRMWARE: &str = "5.1.0";

    /// The running configuration to migrate and the name of its source.
    fn source_text() -> TestResult<(String, &'static str)> {
        let (replay, name) = match env::var_os("KCC_LIVE_CAPTURE_DIR") {
            Some(directory) => (Replay::load(&PathBuf::from(directory))?, "capture"),
            None => (Replay::committed()?, "committed real-shape configuration"),
        };
        let text = replay
            .running_config()
            .ok_or("the source has no running configuration")?;
        Ok((text.to_owned(), name))
    }

    /// The read-only inventory of a fake target of the source's model, collected for a source
    /// of firmware `source_firmware`.
    async fn target(source_firmware: Option<FirmwareVersion>) -> TestResult<TargetInventory> {
        let router = FakeRouter::builder(Profile::latest(Model::Kn1811)).build()?;
        let (address, handle) = router.serve(([127, 0, 0, 1], 0).into()).await?;
        let url = RouterUrl::from_str(&format!("http://{address}"))?;
        let credentials = Credentials::new(
            DEFAULT_LOGIN.to_owned(),
            SecretString::from(DEFAULT_PASSWORD.to_owned()),
        );
        let client = InventoryClient::from_client(&loopback_client(url, credentials).await?);
        let inventory = TargetInventory::collect(&client, source_firmware).await?;
        handle.shutdown().await?;
        Ok(inventory)
    }

    /// The class of one classified line.
    fn class(item: &ClassifiedItem) -> &'static str {
        match item.disposition {
            Disposition::Copy | Disposition::Remap if item.rule_id == "default-copy" => {
                "migrated by default copy (no rule)"
            }
            Disposition::Copy | Disposition::Remap => "migrated by a rule",
            Disposition::NeedsInput | Disposition::Conflict => "needs manual input",
            Disposition::SkipHardware | Disposition::SkipIdentity => "skipped by a rule",
            Disposition::Unsupported | _ => "unsupported by the target",
        }
    }

    /// Every line of `node` and below: `(line, family, is a leaf)`.
    fn lines(node: &Node, name: &str, out: &mut Vec<(usize, String, bool)>) {
        out.push((node.line_no, name.to_owned(), node.children.is_empty()));
        for child in &node.children {
            lines(child, name, out);
        }
    }

    /// Appends `section` to the report file, when one is named.
    fn report(section: &str) -> TestResult {
        let Some(raw) = env::var_os("KCC_COVERAGE_REPORT") else {
            return Ok(());
        };
        let mut file = OpenOptions::new().create(true).append(true).open(raw)?;
        file.write_all(section.as_bytes())?;
        Ok(file.write_all(b"\n")?)
    }

    /// Todo 31: every line of the real running configuration has exactly one migration class.
    ///
    /// A setting is counted by its one classified item and a context line by the settings
    /// below it, so no family is lost without a trace.
    #[tokio::test]
    async fn every_real_configuration_line_has_one_migration_class() -> TestResult {
        let (text, name) = source_text()?;
        let source = SourceConfig::from_bytes(text.as_bytes())?;
        let inventory = target(Some(FirmwareVersion::from_str(FAKE_TARGET_FIRMWARE)?)).await?;
        let classified = Planner::classify(
            &source,
            &inventory,
            &MigrationMaps::default(),
            &Choices::default(),
        )?;
        let mut by_line: BTreeMap<usize, Vec<&'static str>> = BTreeMap::new();
        for item in &classified {
            by_line.entry(item.line_no).or_default().push(class(item));
        }
        let mut all = Vec::new();
        for node in &parse(&text)?.nodes {
            lines(node, &family(&node.tokens), &mut all);
        }
        let mut table: BTreeMap<String, BTreeMap<&str, usize>> = BTreeMap::new();
        let mut problems = Vec::new();
        for (line, family_name, leaf) in &all {
            let classes = by_line.get(line).map_or(&[][..], Vec::as_slice);
            let counted = match (leaf, classes) {
                (true, [one]) => *one,
                (false, []) => "context of its settings",
                (true | false, _) => {
                    problems.push(format!(
                        "{family_name}: a {} line with {} classes",
                        if *leaf { "setting" } else { "context" },
                        classes.len()
                    ));
                    "UNACCOUNTED"
                }
            };
            let count = table
                .entry(family_name.clone())
                .or_default()
                .entry(counted)
                .or_default();
            *count = count.saturating_add(1);
        }
        let mut section = format!(
            "## Migration dry run ({name}) onto a fake KN-1811\n\n| family | {} | context | unaccounted |\n|---|---|---|---|---|---|---|---|\n",
            CLASSES.join(" | ")
        );
        let mut totals = [0_usize; 7];
        let mut lost: Vec<String> = Vec::new();
        for (family_name, counts) in &table {
            let row: Vec<usize> = CLASSES
                .iter()
                .chain(&["context of its settings", "UNACCOUNTED"])
                .map(|class_name| counts.get(class_name).copied().unwrap_or_default())
                .collect();
            for (total, value) in totals.iter_mut().zip(&row) {
                *total = total.saturating_add(*value);
            }
            let shown: Vec<String> = row.iter().map(ToString::to_string).collect();
            let _written = writeln!(section, "| {family_name} | {} |", shown.join(" | "));
            let migrated = row
                .iter()
                .take(2)
                .fold(0_usize, |sum, value| sum.saturating_add(*value));
            if migrated == 0 && row.iter().take(5).any(|value| *value > 0) {
                let _noted = writeln!(
                    section,
                    "|  ^ nothing of {family_name} migrates | | | | | | | |"
                );
            }
            if row
                .iter()
                .skip(3)
                .take(2)
                .fold(0_usize, |sum, value| sum.saturating_add(*value))
                > 0
            {
                lost.push(family_name.clone());
            }
        }
        let shown: Vec<String> = totals.iter().map(ToString::to_string).collect();
        let _written = writeln!(section, "| **total** | {} |", shown.join(" | "));
        let _lost = writeln!(
            section,
            "\nFamilies with lines that do not migrate (skipped by a rule or unsupported by the target): {}.",
            lost.join(", ")
        );
        report(&section)?;
        if !problems.is_empty() {
            return Err(format!(
                "lines without exactly one migration class:\n{}",
                problems.join("\n")
            )
            .into());
        }
        Ok(())
    }
}
