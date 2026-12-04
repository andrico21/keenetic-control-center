//! Todo 47: a source migrated onto a target that reports the same hardware.
//!
//! Every switch port, VLAN, base port and radio line of the source's own saved configuration
//! must read as confirmed by a target whose reads are the source router's own: the answer
//! the planner gets from a real router's interface list, not from a fake's small one.

#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "integration-test helpers and tests propagate fixture failures"
)]

use alloc::collections::BTreeSet;

use kcc_migrate::{
    inventory::TargetInventory,
    planner::Choices,
    rules::{ClassifiedItem, Disposition, evidence::Evidence, include, reason::Reason},
};

use crate::{
    accounting,
    classes::TestResult,
    report,
    tests::source_text,
    twin::{self, Kind, Run},
};

/// The kinds of hardware line a configuration can hold, without the bridge memberships.
const KINDS: [Kind; 4] = [Kind::Port, Kind::Vlan, Kind::BasePort, Kind::Radio];

/// Todo 47: onto a target that reports the source's own hardware, no hardware-bound line
/// reads as lacking, and every kind of line the source holds reads as matching.
///
/// The target's reads are the source router's own (the capture, or the committed fixtures
/// with a router-spelled interface list), collected by the production inventory. A line
/// the target lacks or finds different would be left out of a migration between two
/// routers of the same hardware; the counts per kind name which kind it is.
#[tokio::test]
async fn a_target_that_reports_the_same_hardware_confirms_every_hardware_line() -> TestResult {
    let (text, name) = source_text()?;
    let twin = twin::twin(&twin::replay()?).await?;
    let found = accounting::account(&text, &twin)?;
    let run = twin::classify(&text, &twin, &Choices::default())?;
    let counts = twin::tally(&run);
    report::append(&twin::describe(&format!("{name} onto its twin"), &counts))?;
    report::append(&report::section(name, "the twin of its router", &found))?;
    let mut problems = found.problems;
    for kind in KINDS.into_iter().chain([Kind::BridgeMember]) {
        for answer in [Evidence::Differs, Evidence::TargetLacks] {
            let lines = twin::count(&counts, kind, answer);
            if lines > 0 {
                problems.push(format!("{}: {lines} lines read {answer}", kind.label()));
            }
        }
    }
    for kind in KINDS {
        let held = run
            .lines
            .iter()
            .filter_map(twin::hardware)
            .any(|(_name, held_kind)| held_kind == kind);
        if held && twin::count(&counts, kind, Evidence::Matches) == 0 {
            problems.push(format!(
                "{}: the source holds lines and none matches",
                kind.label()
            ));
        }
    }
    if problems.is_empty() {
        Ok(())
    } else {
        Err(problems.join("\n").into())
    }
}

/// What a line was decided as: everything the hardware evidence can change.
fn decided(item: &ClassifiedItem) -> (Disposition, Option<Evidence>, String, Reason) {
    (
        item.disposition,
        item.evidence,
        item.rule_id.clone(),
        item.reason,
    )
}

/// The lines whose decision differs between two classifications of one source: their
/// indexes, with the index of every line that changed to something other than `lacking`.
fn changed(before: &Run, after: &Run) -> TestResult<(BTreeSet<usize>, usize)> {
    if before.items.len() != after.items.len() {
        return Err("the two classifications hold different numbers of lines".into());
    }
    let mut moved = BTreeSet::new();
    let mut wrong = 0_usize;
    for (one, two) in before.items.iter().zip(&after.items) {
        if decided(one) != decided(two) {
            let _new = moved.insert(one.source_index);
            let lacking = two.evidence == Some(Evidence::TargetLacks)
                && two.disposition == Disposition::SkipHardware;
            wrong = wrong.saturating_add(usize::from(!lacking));
        }
    }
    Ok((moved, wrong))
}

/// The twin of the source with the interfaces `drop` names left out of its list.
fn without(twin: &TargetInventory, drop: impl Fn(&str) -> bool) -> TestResult<TargetInventory> {
    let mut trimmed = twin.clone();
    let listed = trimmed
        .interface_inventory
        .as_mut()
        .ok_or("the twin reads no interface list")?;
    listed.retain(|name| !drop(name));
    if listed.len() == twin.interface_inventory.as_ref().map_or(0, BTreeSet::len) {
        return Err("no interface was left out of the list".into());
    }
    Ok(trimmed)
}

/// Todo 47: a target without one port leaves out exactly that port's lines.
///
/// The twin's interface list loses one switch port the source configures. The lines that
/// change are the port's own lines and the bridge memberships that list it, and each is
/// now skipped with the answer that the target lacks it; no other line changes.
#[tokio::test]
async fn a_twin_without_one_port_loses_exactly_that_ports_lines() -> TestResult {
    let (text, _name) = source_text()?;
    let twin = twin::twin(&twin::replay()?).await?;
    let kept = twin::classify(&text, &twin, &Choices::default())?;
    let port = kept
        .lines
        .iter()
        .filter_map(twin::hardware)
        .find_map(|(name, kind)| (kind == Kind::Port).then_some(name))
        .ok_or("the source configures no switch port")?;
    let lost = twin::classify(
        &text,
        &without(&twin, |name| name == port)?,
        &Choices::default(),
    )?;
    let named = twin::naming(&kept, &port);
    let (moved, wrong) = changed(&kept, &lost)?;
    if named.is_empty() || moved != named || wrong > 0 {
        return Err(format!(
            "the port is named by {} lines, {} lines changed, {wrong} of them not to 'target lacks, skipped'",
            named.len(),
            moved.len()
        )
        .into());
    }
    Ok(())
}

/// Todo 47: a list that holds the ports but no VLAN leaves only the VLAN lines in question.
///
/// The twin's interface list loses its VLAN interfaces. The lines that change are the VLAN
/// interfaces' own lines and the bridge memberships that list them, and each is skipped as
/// lacking; ports, base ports, radios and every other line keep their answer.
#[tokio::test]
async fn a_list_without_vlans_questions_only_the_vlan_lines() -> TestResult {
    let (text, _name) = source_text()?;
    let twin = twin::twin(&twin::replay()?).await?;
    let kept = twin::classify(&text, &twin, &Choices::default())?;
    let trimmed = without(&twin, |name| twin::kind_of(name) == Some(Kind::Vlan))?;
    let lost = twin::classify(&text, &trimmed, &Choices::default())?;
    let vlans: BTreeSet<usize> = kept
        .lines
        .iter()
        .enumerate()
        .filter(|(_index, line)| {
            twin::hardware(line)
                .is_some_and(|(name, _kind)| twin::kind_of(&name) == Some(Kind::Vlan))
        })
        .map(|(index, _line)| index)
        .collect();
    let (moved, wrong) = changed(&kept, &lost)?;
    if vlans.is_empty() || moved != vlans || wrong > 0 {
        return Err(format!(
            "{} lines name a VLAN, {} lines changed, {wrong} of them not to 'target lacks, skipped'",
            vlans.len(),
            moved.len()
        )
        .into());
    }
    Ok(())
}

/// Todo 47: an unreadable interface list asks about nothing and copies nothing.
///
/// Every line that carried an answer reads `not asked` and is skipped, so nothing bound to
/// hardware is sent blind, and the operator can include every one of them: the included
/// lines are copied, or unsupported when the target's catalog cannot build them.
#[tokio::test]
async fn an_unreadable_interface_list_skips_every_bound_line_and_can_include_them() -> TestResult {
    let (text, _name) = source_text()?;
    let twin = twin::twin(&twin::replay()?).await?;
    let mut blind = twin.clone();
    blind.interface_inventory = None;
    let known = twin::classify(&text, &twin, &Choices::default())?;
    let asked = twin::classify(&text, &blind, &Choices::default())?;
    let mut choices = Choices::default();
    for (before, now) in known.items.iter().zip(&asked.items) {
        let unasked = now.evidence == Some(Evidence::NotAsked)
            && now.disposition == Disposition::SkipHardware;
        if (before.evidence.is_some() || now.evidence.is_some()) && !unasked {
            return Err("a bound line was answered or sent without an interface list".into());
        }
        if now.evidence.is_some() {
            choices
                .include
                .extend(asked.lines.get(now.source_index).and_then(include::key));
        }
    }
    let included = twin::classify(&text, &blind, &choices)?;
    let mut copied = 0_usize;
    for (now, then) in asked.items.iter().zip(&included.items) {
        if now.evidence.is_some() && then.disposition == Disposition::SkipHardware {
            return Err("an included line stayed skipped".into());
        }
        if now.evidence.is_some()
            && then.disposition == Disposition::Copy
            && then.reason == Reason::OperatorIncluded
        {
            copied = copied.saturating_add(1);
        }
    }
    if copied == 0 {
        return Err("including the lines copied none of them".into());
    }
    Ok(())
}

/// Todo 47: a bridge lists an interface by the name the router gave it.
///
/// A router names a renamed interface by its alias in other interfaces' lines, so a bridge
/// that includes `AccessPoint` is satisfied by the interface the list names `AccessPoint`
/// in its `interface-name`. Without that name in the list the membership is left out.
#[tokio::test]
async fn a_bridge_member_named_by_its_alias_is_found_in_the_list() -> TestResult {
    let text = "interface Bridge1\n include AccessPoint\n!\n";
    let twin = twin::twin(&twin::replay()?).await?;
    let answer = |run: &Run| {
        run.items
            .first()
            .map(|item| (item.evidence, item.disposition))
    };
    let found = twin::classify(text, &twin, &Choices::default())?;
    if answer(&found) != Some((None, Disposition::Copy)) {
        return Err("a member the list names by its alias was not found".into());
    }
    let trimmed = without(&twin, |name| name == "AccessPoint")?;
    let missing = twin::classify(text, &trimmed, &Choices::default())?;
    if answer(&missing) != Some((Some(Evidence::TargetLacks), Disposition::SkipHardware)) {
        return Err("a member the list does not name was not left out".into());
    }
    Ok(())
}
