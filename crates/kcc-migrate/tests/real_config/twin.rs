//! The twin of a source router: a target whose reads are the source router's own.
//!
//! The reads are the capture named by `KCC_LIVE_CAPTURE_DIR` (absolute), or, without one, the
//! committed real-shape fixtures, whose `show interface` spells the switch ports the way a
//! router does (keyed by the label on the case, named by `id`). A fake router replays them
//! and the production inventory collects them, so the interface list the planner looks
//! hardware up in is what a router of the source's own hardware reports.

use alloc::collections::{BTreeMap, BTreeSet};
use core::{fmt::Write as _, str::FromStr as _};
use std::{env, path::PathBuf};

use kcc_config::{
    config_text::{CliLine, flatten},
    secrets::expanded_words,
};
use kcc_migrate::{
    inventory::{InventoryClient, TargetInventory},
    planner::{Choices, MigrationMaps, Planner},
    rules::{ClassifiedItem, evidence::Evidence},
    source::SourceConfig,
};
use kcc_rci::{RouterUrl, auth::Credentials, version::FirmwareVersion};
use kcc_testkit::{
    DEFAULT_LOGIN, DEFAULT_PASSWORD, capture::replay::Replay, outbound::loopback_client,
};
use secrecy::SecretString;

use crate::classes::TestResult;

/// The firmware the target inventory is collected for: older than the replayed router's.
const SOURCE_FIRMWARE: &str = "5.1.0";

/// The kind of router hardware a line is bound to.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) enum Kind {
    /// A switch port, `GigabitEthernet<group>/<port>`.
    Port,
    /// A switch VLAN, `GigabitEthernet<group>/Vlan<id>`.
    Vlan,
    /// A base port, `GigabitEthernet<group>`.
    BasePort,
    /// A Wi-Fi radio, `WifiMaster<n>`.
    Radio,
    /// A bridge membership of one of those.
    BridgeMember,
}

impl Kind {
    /// The kind's name in a report.
    pub(crate) const fn label(self) -> &'static str {
        match self {
            Self::Port => "switch port",
            Self::Vlan => "VLAN",
            Self::BasePort => "base port",
            Self::Radio => "radio",
            Self::BridgeMember => "bridge membership",
        }
    }
}

/// One classification of a source onto a target.
pub(crate) struct Run {
    /// The flattened source lines.
    pub lines: Vec<CliLine>,
    /// The classified lines, in source order.
    pub items: Vec<ClassifiedItem>,
}

/// The hardware a replayed router reports: the capture, or the committed fixtures.
///
/// # Errors
///
/// The capture or the fixtures cannot be loaded.
pub(crate) fn replay() -> TestResult<Replay> {
    match env::var_os("KCC_LIVE_CAPTURE_DIR") {
        Some(directory) => Ok(Replay::load(&PathBuf::from(directory))?),
        None => Ok(Replay::committed()?),
    }
}

/// The inventory a fake router that replays `replay` gives the planner.
///
/// # Errors
///
/// The fake cannot be served or its inventory read.
pub(crate) async fn twin(replay: &Replay) -> TestResult<TargetInventory> {
    let router = replay.builder()?.build()?;
    let (address, handle) = router.serve(([127, 0, 0, 1], 0).into()).await?;
    let url = RouterUrl::from_str(&format!("http://{address}"))?;
    let credentials = Credentials::new(
        DEFAULT_LOGIN.to_owned(),
        SecretString::from(DEFAULT_PASSWORD.to_owned()),
    );
    let client = InventoryClient::from_client(&loopback_client(url, credentials).await?);
    let firmware = FirmwareVersion::from_str(SOURCE_FIRMWARE)?;
    let inventory = TargetInventory::collect(&client, Some(firmware)).await?;
    handle.shutdown().await?;
    Ok(inventory)
}

/// Classifies the configuration `text` onto `target` with the planner the wizard uses.
///
/// # Errors
///
/// A configuration or an inventory the planner cannot use.
pub(crate) fn classify(text: &str, target: &TargetInventory, choices: &Choices) -> TestResult<Run> {
    let source = SourceConfig::from_bytes(text.as_bytes())?;
    let items = Planner::classify(&source, target, &MigrationMaps::default(), choices)?;
    Ok(Run {
        lines: flatten(&source.ast),
        items,
    })
}

/// The kind of router hardware the interface `name` is, when it is hardware.
pub(crate) fn kind_of(name: &str) -> Option<Kind> {
    let digits = |part: &str| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit());
    if let Some(rest) = name.strip_prefix("GigabitEthernet") {
        return match rest.split_once('/') {
            None if digits(rest) => Some(Kind::BasePort),
            Some((group, port)) if digits(group) && digits(port) => Some(Kind::Port),
            Some((group, vlan))
                if digits(group) && vlan.strip_prefix("Vlan").is_some_and(digits) =>
            {
                Some(Kind::Vlan)
            }
            None | Some(_) => None,
        };
    }
    name.strip_prefix("WifiMaster")
        .is_some_and(digits)
        .then_some(Kind::Radio)
}

/// The switch a VLAN interface hangs on and its number, `("GigabitEthernet0", 10)` for
/// `GigabitEthernet0/Vlan10`.
pub(crate) fn vlan_of(name: &str) -> Option<(&str, u32)> {
    let (switch, vlan) = name.split_once('/')?;
    let number = vlan.strip_prefix("Vlan")?.parse().ok()?;
    (kind_of(switch) == Some(Kind::BasePort)).then_some((switch, number))
}

/// The hardware a line is bound to: the interface it configures, or the member of a bridge
/// it lists (by any name the router knows it by), and the kind of that hardware.
pub(crate) fn hardware(line: &CliLine) -> Option<(String, Kind)> {
    let words = expanded_words(&line.tokens);
    match words.as_slice() {
        ["interface", _bridge, "include" | "inherit", member] => {
            Some(((*member).to_owned(), Kind::BridgeMember))
        }
        ["interface", name, ..] => kind_of(name).map(|kind| ((*name).to_owned(), kind)),
        [..] => None,
    }
}

/// The source indexes of the lines that name the hardware `name`.
pub(crate) fn naming(run: &Run, name: &str) -> BTreeSet<usize> {
    run.items
        .iter()
        .filter(|item| {
            run.lines
                .get(item.source_index)
                .and_then(hardware)
                .is_some_and(|(found, _kind)| found == name)
        })
        .map(|item| item.source_index)
        .collect()
}

/// The hardware-bound lines by kind and the target's answer.
pub(crate) fn tally(run: &Run) -> BTreeMap<(Kind, Evidence), usize> {
    let mut counts = BTreeMap::new();
    for item in &run.items {
        let found = run
            .lines
            .get(item.source_index)
            .and_then(hardware)
            .map(|(_name, kind)| kind);
        if let (Some(kind), Some(answer)) = (found, item.evidence) {
            let count: &mut usize = counts.entry((kind, answer)).or_default();
            *count = count.saturating_add(1);
        }
    }
    counts
}

/// How many lines of `kind` the tally holds for `answer`.
pub(crate) fn count(
    counts: &BTreeMap<(Kind, Evidence), usize>,
    kind: Kind,
    answer: Evidence,
) -> usize {
    counts.get(&(kind, answer)).copied().unwrap_or_default()
}

/// The tally as report lines: one per kind, the four answers.
pub(crate) fn describe(title: &str, counts: &BTreeMap<(Kind, Evidence), usize>) -> String {
    let mut text = format!("## Hardware evidence by kind: {title}\n\n");
    for kind in [
        Kind::Port,
        Kind::Vlan,
        Kind::BasePort,
        Kind::Radio,
        Kind::BridgeMember,
    ] {
        let answers = [
            Evidence::Matches,
            Evidence::Differs,
            Evidence::TargetLacks,
            Evidence::NotAsked,
        ]
        .map(|answer| format!("{} {}", answer.key(), count(counts, kind, answer)));
        let _written = writeln!(text, "- {}: {}", kind.label(), answers.join(", "));
    }
    text
}
