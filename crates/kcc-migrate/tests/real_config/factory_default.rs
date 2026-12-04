//! Todo 47: a source migrated onto a target that lists none of the VLANs it creates.
//!
//! A VLAN is created by the configuration, so a factory-default target of the same model
//! lists only the VLANs its own configuration has. The source's own saved configuration is
//! classified onto the twin of its router (the capture, or the committed fixtures) whose
//! interface list is reduced to that: every VLAN line must still be copied, and the bridge
//! memberships that name them kept. Without the switch the VLAN hangs on, the VLAN lines are
//! left out and can be included.

#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "integration-test helpers and tests propagate fixture failures"
)]

use alloc::collections::{BTreeMap, BTreeSet};

use kcc_migrate::{
    planner::Choices,
    rules::{Disposition, evidence::Evidence, include, reason::Reason},
};
use kcc_testkit::capture::replay::Replay;
use serde_json::Value;

use crate::{
    accounting,
    classes::TestResult,
    own_hardware::changed,
    report,
    tests::source_text,
    twin::{self, Kind, Run},
};

/// The replay with the entries of its interface list that `drop` names left out, and how many
/// that were.
///
/// An entry is named by its `id`, or by its key when it has none.
fn without_entries(replay: &Replay, drop: impl Fn(&str) -> bool) -> TestResult<(Replay, usize)> {
    let Some(Value::Object(listed)) = replay.json("show-interface") else {
        return Err("the replay has no interface list".into());
    };
    let kept: serde_json::Map<String, Value> = listed
        .iter()
        .filter(|(key, entry)| !drop(entry.get("id").and_then(Value::as_str).unwrap_or(key)))
        .map(|(key, entry)| (key.clone(), entry.clone()))
        .collect();
    let dropped = listed.len().saturating_sub(kept.len());
    Ok((
        replay
            .clone()
            .with_json("show-interface", Value::Object(kept)),
        dropped,
    ))
}

/// The VLANs of `replay`'s interface list that are the lowest of their switch.
fn lowest_vlans(replay: &Replay) -> TestResult<BTreeSet<String>> {
    let Some(Value::Object(listed)) = replay.json("show-interface") else {
        return Err("the replay has no interface list".into());
    };
    let mut lowest: BTreeMap<&str, (u32, &str)> = BTreeMap::new();
    for (key, entry) in listed {
        let name = entry.get("id").and_then(Value::as_str).unwrap_or(key);
        if let Some((switch, number)) = twin::vlan_of(name) {
            let slot = lowest.entry(switch).or_insert((number, name));
            if number < slot.0 {
                *slot = (number, name);
            }
        }
    }
    Ok(lowest
        .into_values()
        .map(|(_number, name)| name.to_owned())
        .collect())
}

/// The source indexes of the lines of `run` bound to a VLAN: its own lines, and the bridge
/// memberships that list it.
fn vlan_lines(run: &Run) -> (BTreeSet<usize>, BTreeSet<usize>) {
    let mut own = BTreeSet::new();
    let mut members = BTreeSet::new();
    for (index, line) in run.lines.iter().enumerate() {
        match twin::hardware(line) {
            Some((_name, Kind::Vlan)) => {
                let _new = own.insert(index);
            }
            Some((name, Kind::BridgeMember)) if twin::vlan_of(&name).is_some() => {
                let _new = members.insert(index);
            }
            Some(_) | None => {}
        }
    }
    (own, members)
}

/// Todo 47: onto a factory-default twin every VLAN line is copied, confirmed by its switch.
///
/// The twin's interface list keeps every port, base port and radio and drops the VLANs: all
/// but the lowest of each switch, and then every one. No line may change its decision from
/// the twin that lists them all, the lines of the VLANs the list lost read `matches`, the
/// bridge memberships that name them stay copied, and every line stays accounted for.
#[tokio::test]
async fn a_factory_default_twin_copies_every_vlan_line_and_keeps_its_memberships() -> TestResult {
    let (text, name) = source_text()?;
    let replay = twin::replay()?;
    let full = twin::classify(&text, &twin::twin(&replay).await?, &Choices::default())?;
    let (own, members) = vlan_lines(&full);
    if own.is_empty() || members.is_empty() {
        return Err("the source configures no VLAN or lists none in a bridge".into());
    }
    let lowest = lowest_vlans(&replay)?;
    for (case, keep) in [
        ("the lowest VLAN of each switch", lowest),
        ("no VLAN", BTreeSet::new()),
    ] {
        let (reduced, _dropped) = without_entries(&replay, |entry| {
            twin::vlan_of(entry).is_some() && !keep.contains(entry)
        })?;
        let target = twin::twin(&reduced).await?;
        let listed = target
            .interface_inventory
            .as_ref()
            .ok_or("the twin reads no interface list")?;
        let created = own
            .iter()
            .filter_map(|index| full.lines.get(*index).and_then(twin::hardware))
            .filter(|(vlan, _kind)| !listed.contains(vlan))
            .count();
        let found = accounting::account(&text, &target)?;
        let run = twin::classify(&text, &target, &Choices::default())?;
        report::append(&report::section(
            name,
            &format!("factory-default twin ({case})"),
            &found,
        ))?;
        report::append(&twin::describe(
            &format!("{name} onto its factory-default twin ({case})"),
            &twin::tally(&run),
        ))?;
        let mut problems = found.problems;
        if created == 0 && keep.is_empty() {
            problems.push(format!("{case}: no VLAN line names a VLAN the list lacks"));
        }
        for index in &own {
            let item = run.items.get(*index).ok_or("a VLAN line has no item")?;
            if (item.disposition, item.evidence) != (Disposition::Copy, Some(Evidence::Matches)) {
                problems.push(format!("{case}: a VLAN line reads {:?}", item.evidence));
            }
        }
        for index in &members {
            let item = run.items.get(*index).ok_or("a membership has no item")?;
            if (item.disposition, item.evidence) != (Disposition::Copy, None) {
                problems.push(format!("{case}: a membership of a VLAN is not kept"));
            }
        }
        let (moved, _wrong) = changed(&full, &run)?;
        if !moved.is_empty() {
            problems.push(format!(
                "{case}: {} lines changed their decision",
                moved.len()
            ));
        }
        if !problems.is_empty() {
            return Err(problems.join("\n").into());
        }
    }
    Ok(())
}

/// Todo 47: a target without the switch a VLAN hangs on leaves its VLAN lines out.
///
/// The twin's interface list loses one switch, its base port and its VLANs. The lines that
/// change are the lines of the base port and of the VLANs on it and the bridge memberships
/// that list them, each skipped as lacking; no other line changes. The skipped VLAN lines
/// can be included, and then they are sent.
#[tokio::test]
async fn a_twin_without_the_switch_leaves_its_vlan_lines_out_and_they_can_be_included() -> TestResult
{
    let (text, _name) = source_text()?;
    let replay = twin::replay()?;
    let kept = twin::classify(&text, &twin::twin(&replay).await?, &Choices::default())?;
    let (own, _members) = vlan_lines(&kept);
    let switch = own
        .iter()
        .filter_map(|index| kept.lines.get(*index).and_then(twin::hardware))
        .find_map(|(vlan, _kind)| twin::vlan_of(&vlan).map(|(found, _number)| found.to_owned()))
        .ok_or("the source configures no VLAN")?;
    let on_switch = |entry: &str| twin::vlan_of(entry).is_some_and(|(found, _n)| found == switch);
    let (reduced, _dropped) =
        without_entries(&replay, |entry| entry == switch || on_switch(entry))?;
    let lost = twin::classify(&text, &twin::twin(&reduced).await?, &Choices::default())?;

    let mut named: BTreeSet<usize> = twin::naming(&kept, &switch);
    let vlans: BTreeSet<usize> = own
        .iter()
        .copied()
        .filter(|index| {
            kept.lines
                .get(*index)
                .and_then(twin::hardware)
                .is_some_and(|(vlan, _kind)| on_switch(&vlan))
        })
        .collect();
    for index in &vlans {
        if let Some((vlan, _kind)) = kept.lines.get(*index).and_then(twin::hardware) {
            named.extend(twin::naming(&kept, &vlan));
        }
    }
    let (moved, wrong) = changed(&kept, &lost)?;
    if vlans.is_empty() || moved != named || wrong > 0 {
        return Err(format!(
            "{} VLAN lines on the switch, {} lines name it or its VLANs, {} lines changed, {wrong} of them not to 'target lacks, skipped'",
            vlans.len(),
            named.len(),
            moved.len()
        )
        .into());
    }

    let mut choices = Choices::default();
    for index in &vlans {
        choices
            .include
            .extend(lost.lines.get(*index).and_then(include::key));
    }
    let included = twin::classify(&text, &twin::twin(&reduced).await?, &choices)?;
    let mut copied = 0_usize;
    for index in &vlans {
        let item = included
            .items
            .get(*index)
            .ok_or("a VLAN line has no item")?;
        if item.evidence != Some(Evidence::TargetLacks)
            || item.disposition == Disposition::SkipHardware
        {
            return Err("an included VLAN line stayed skipped".into());
        }
        if item.disposition == Disposition::Copy && item.reason == Reason::OperatorIncluded {
            copied = copied.saturating_add(1);
        }
    }
    if copied == 0 {
        return Err("including the VLAN lines copied none of them".into());
    }
    Ok(())
}
