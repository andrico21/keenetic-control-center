//! (A) Inventory: every family of the replayed configuration is modelled or listed.

use alloc::collections::{BTreeMap, BTreeSet};

use kcc_testkit::capture::{
    families::{Family, configuration_lines, families},
    replay::Replay,
};

use crate::{
    capture::TestResult,
    inventory::{Row, problems, rc_roots, summary, table},
    report, source, text_source,
};

/// Todo 31: every family of the replayed configuration is modelled or listed.
///
/// Every family of the running configuration and every root of its `show rc` tree is either
/// modelled (a registry domain with existing write operations) or listed as unmodelled with
/// a reason, and kcc-config places every configuration line in a family.
#[test]
fn every_configuration_family_is_modelled_or_listed() -> TestResult {
    let Some((replay, name)) = text_source()? else {
        return Ok(());
    };
    let rows = table()?;
    let text = replay
        .running_config()
        .ok_or("the replay source has no running configuration")?;
    let found = families(text)?;
    let placed = found
        .values()
        .map(|family| family.lines)
        .fold(0, usize::saturating_add);
    let total = configuration_lines(text);
    let mut found_problems = problems(&found, &rc_roots(&replay), &rows);
    if placed != total {
        found_problems.push(format!(
            "kcc-config placed {placed} of {total} configuration lines in a family"
        ));
    }
    report::append(&summary(name, &found, &rows))?;
    if found_problems.is_empty() {
        Ok(())
    } else {
        Err(format!("inventory problems:\n{}", found_problems.join("\n")).into())
    }
}

/// Todo 31: the committed real-shape running configuration has every family of the
/// capture, so the committed run checks what the capture holds; without a capture it
/// passes.
#[test]
fn committed_configuration_has_every_captured_family() -> TestResult {
    let (replay, name) = source()?;
    let Some(captured_text) = replay.running_config().filter(|_| name == "capture") else {
        return Ok(());
    };
    let committed = Replay::committed()?;
    let text = committed
        .running_config()
        .ok_or("no committed running configuration")?;
    let have = families(text)?;
    let captured = families(captured_text)?;
    let missing: Vec<&String> = captured
        .keys()
        .filter(|family| !have.contains_key(*family))
        .collect();
    if missing.is_empty() {
        Ok(())
    } else {
        Err(format!("committed running configuration lacks the families {missing:?}").into())
    }
}

/// Todo 31: a family neither modelled nor listed, a listed domain or operation the
/// registry lacks, and an unlisted `show rc` root are each one problem.
#[test]
fn inventory_problems_name_families_roots_and_registry_gaps() {
    let rows = vec![
        Row {
            family: "user",
            domain: "RouterUsers",
            shown: "",
            ops: vec!["create", "planted-op"],
        },
        Row {
            family: "ntce",
            domain: "UNMODELLED",
            shown: "reason",
            ops: Vec::new(),
        },
    ];
    let found: BTreeMap<String, Family> = ["user", "ntce", "planted-family"]
        .into_iter()
        .map(|name| (name.to_owned(), Family::default()))
        .collect();
    let roots: BTreeSet<String> = ["user", "planted-root"].map(str::to_owned).into();

    let listed = problems(&found, &roots, &rows);

    assert_eq!(
        listed,
        [
            "user: RouterUsers has no write operation planted-op",
            "family planted-family: 0 lines in 0 commands, neither modelled nor listed",
            "show rc root planted-root: neither modelled nor listed"
        ]
    );
}
