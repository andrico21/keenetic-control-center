//! One dry run: the planner classifies every line of a configuration against a fake target,
//! and every setting line lands in exactly one class.

use alloc::collections::BTreeMap;
use core::str::FromStr as _;

use kcc_catalog::Catalog;
use kcc_migrate::{
    inventory::{InventoryClient, TargetInventory},
    planner::{Choices, MigrationMaps, Planner},
    rules::{ClassifiedItem, Disposition},
    source::SourceConfig,
};
use kcc_rci::{RouterUrl, auth::Credentials, version::FirmwareVersion};
use kcc_testkit::{
    DEFAULT_LOGIN, DEFAULT_PASSWORD, FakeRouter,
    model::{Model, Profile},
    outbound::loopback_client,
};
use secrecy::SecretString;

use crate::classes::{self, CLASSES, TestResult, UNACCOUNTED};

/// The firmware the target inventory is collected for: the fake's own, which is older than
/// the real source's build; the ordering of the two is not what the dry run checks.
const FAKE_TARGET_FIRMWARE: &str = "5.1.0";

/// The class column for a context line (a block header) in the report.
pub(crate) const CONTEXT: &str = "context of its settings";

/// Why the target's catalog cannot build a line.
pub(crate) const NO_COMMAND: &str = "no command of this path in the catalog";

/// The catalog knows the command and the replay does not accept this line.
pub(crate) const NOT_ACCEPTED: &str = "command in the catalog, line not accepted for replay";

/// The result of one dry run.
#[derive(Debug, Default)]
pub(crate) struct Accounting {
    /// Lines by family and class (`CONTEXT` and `UNACCOUNTED` included).
    pub table: BTreeMap<String, BTreeMap<&'static str, usize>>,
    /// Lines the dry run cannot account for, or counts that are not honest.
    pub problems: Vec<String>,
    /// The unsupported lines by family and catalog reason.
    pub unsupported: BTreeMap<(String, &'static str), usize>,
    /// The hardware-bound lines by the planner's evidence key, whatever became of them.
    pub evidence: BTreeMap<&'static str, usize>,
}

/// The read-only inventory of a fake target of `model`, collected for the fake's own firmware.
///
/// # Errors
///
/// The fake or its inventory cannot be served or read.
pub(crate) async fn target(model: Model) -> TestResult<TargetInventory> {
    let router = FakeRouter::builder(Profile::latest(model)).build()?;
    let (address, handle) = router.serve(([127, 0, 0, 1], 0).into()).await?;
    let url = RouterUrl::from_str(&format!("http://{address}"))?;
    let credentials = Credentials::new(
        DEFAULT_LOGIN.to_owned(),
        SecretString::from(DEFAULT_PASSWORD.to_owned()),
    );
    let client = InventoryClient::from_client(&loopback_client(url, credentials).await?);
    let firmware = FirmwareVersion::from_str(FAKE_TARGET_FIRMWARE)?;
    let inventory = TargetInventory::collect(&client, Some(firmware)).await?;
    handle.shutdown().await?;
    Ok(inventory)
}

/// Why `catalog` cannot build the line `before`: no command of its path, or a command it
/// knows and a line the replay does not accept. Only the keywords of the line are read.
fn reason(catalog: &Catalog, before: &str) -> &'static str {
    let words: Vec<&str> = before.split_whitespace().collect();
    let known = catalog.commands().any(|command| {
        let mut rest = words.iter();
        command
            .path
            .split_whitespace()
            .all(|expected| rest.by_ref().any(|word| *word == expected))
    });
    if known { NOT_ACCEPTED } else { NO_COMMAND }
}

/// Classifies every line of the configuration `text` onto `inventory` with the planner the
/// wizard uses and counts each setting line once.
///
/// # Errors
///
/// A configuration or inventory the planner cannot use.
pub(crate) fn account(text: &str, inventory: &TargetInventory) -> TestResult<Accounting> {
    let source = SourceConfig::from_bytes(text.as_bytes())?;
    let classified = Planner::classify(
        &source,
        inventory,
        &MigrationMaps::default(),
        &Choices::default(),
    )?;
    let facts = classes::facts(text)?;
    let mut by_line: BTreeMap<usize, Vec<&ClassifiedItem>> = BTreeMap::new();
    for item in &classified {
        by_line.entry(item.line_no).or_default().push(item);
    }
    let mut found = Accounting::default();
    for (line, (family_name, leaf)) in &classes::lines(text)? {
        let items = by_line.get(line).map_or(&[][..], Vec::as_slice);
        let counted = match (leaf, items) {
            (true, [item]) => {
                let line_facts = facts.get(line).cloned().unwrap_or_default();
                found
                    .problems
                    .extend(classes::label_problem(item, &line_facts));
                if line_facts.unredacted_secret_word {
                    found.problems.push(format!(
                        "{family_name}: a word that reads as a secret is followed by a value and the line is not redacted"
                    ));
                }
                if let Some(answer) = item.evidence {
                    let count = found.evidence.entry(answer.key()).or_default();
                    *count = count.saturating_add(1);
                }
                let class = classes::class(item, &line_facts);
                if class == UNACCOUNTED {
                    found.problems.push(format!(
                        "{family_name}: a disposition the dry run does not know"
                    ));
                }
                if item.disposition == Disposition::Unsupported {
                    let why = reason(&inventory.catalog, &item.before);
                    let count = found
                        .unsupported
                        .entry((family_name.clone(), why))
                        .or_default();
                    *count = count.saturating_add(1);
                }
                class
            }
            (false, []) => CONTEXT,
            (true | false, _) => {
                found.problems.push(format!(
                    "{family_name}: a {} line with {} classes",
                    if *leaf { "setting" } else { "context" },
                    items.len()
                ));
                UNACCOUNTED
            }
        };
        let count = found
            .table
            .entry(family_name.clone())
            .or_default()
            .entry(counted)
            .or_default();
        *count = count.saturating_add(1);
    }
    Ok(found)
}

/// The columns of the report: the classes, then context and unaccounted lines.
pub(crate) fn columns() -> Vec<&'static str> {
    CLASSES
        .iter()
        .copied()
        .chain([CONTEXT, UNACCOUNTED])
        .collect()
}

/// The total of each column of `found`, in the order of [`columns`].
pub(crate) fn totals(found: &Accounting) -> Vec<usize> {
    columns()
        .iter()
        .map(|column| {
            found
                .table
                .values()
                .map(|counts| counts.get(column).copied().unwrap_or_default())
                .fold(0, usize::saturating_add)
        })
        .collect()
}
