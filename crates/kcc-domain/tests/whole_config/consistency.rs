//! (C) The configuration text and the `show rc` tree of one replay source describe the same
//! router: where they list the same items, they list as many.

use core::fmt::Write as _;

use kcc_testkit::capture::replay::Replay;

use crate::{
    capture::TestResult,
    count_sources::{Expected, expected},
    report, text_source,
};

/// The items both sources list: a name, how the text counts them and how the tree does.
const OVERLAP: [(&str, Expected, Expected); 11] = [
    ("user", Expected::Config("user "), Expected::Rc("/user")),
    (
        "ip policy",
        Expected::Config("ip policy "),
        Expected::Rc("/ip/policy"),
    ),
    (
        "object-group fqdn",
        Expected::Config("object-group fqdn "),
        Expected::Rc("/object-group/fqdn"),
    ),
    (
        "ip route",
        Expected::Config("ip route "),
        Expected::Rc("/ip/route"),
    ),
    (
        "ip static",
        Expected::Config("ip static "),
        Expected::Rc("/ip/static"),
    ),
    (
        "ip dhcp host",
        Expected::Config("ip dhcp host "),
        Expected::Rc("/ip/dhcp/host"),
    ),
    (
        "schedule",
        Expected::Config("schedule "),
        Expected::Rc("/schedule"),
    ),
    (
        "ip name-server",
        Expected::Config("ip name-server "),
        Expected::Rc("/ip/name-server"),
    ),
    (
        "ip host",
        Expected::Config("ip host "),
        Expected::Rc("/ip/host"),
    ),
    (
        "ipv6 route",
        Expected::Config("ipv6 route "),
        Expected::Rc("/ipv6/route"),
    ),
    (
        "interface Wireguard",
        Expected::Config("interface Wireguard"),
        Expected::Interfaces("Wireguard"),
    ),
];

/// The flags the router prints on a line of its own after the rule they belong to, by item
/// kind: a flag line is no item.
const FLAG_LINES: [(&str, &str); 1] = [("ip static", "ip static disable")];

/// The flag lines of `kind` in the configuration text of `replay`.
fn flags(replay: &Replay, kind: &str) -> usize {
    replay.running_config().map_or(0, |text| {
        FLAG_LINES
            .iter()
            .filter(|(flagged, _)| *flagged == kind)
            .map(|(_, flag)| text.lines().filter(|line| line == flag).count())
            .sum()
    })
}

/// The problems of the overlap of `replay` and its value-free table: each item kind whose two
/// counts differ.
fn problems(replay: &Replay, name: &str) -> (Vec<String>, String) {
    let tree = replay.rc_tree();
    let mut text_table = format!(
        "## Configuration text against the `show rc` tree ({name})\n\n| items | text lines | tree items |\n|---|---|---|\n"
    );
    let mut found = Vec::new();
    for (kind, in_text, in_tree) in OVERLAP {
        let lines = expected(replay, &tree, in_text).saturating_sub(flags(replay, kind));
        let items = expected(replay, &tree, in_tree);
        let _written = writeln!(text_table, "| {kind} | {lines} | {items} |");
        if lines != items {
            found.push(format!(
                "{kind}: {lines} top-level lines in the configuration text, {items} items in the tree"
            ));
        }
    }
    (found, text_table)
}

/// Todo 31: the configuration text and the `show rc` tree agree where they overlap.
///
/// The committed fixtures stand for one router, so a section both list (users, policies,
/// domain lists, routes, forwards, static leases, schedules, name servers, records, WireGuard
/// connections) has as many items in each; a fixture edit that leaves them apart fails here
/// instead of skewing a count check. On a capture the same pairs are compared. A port
/// forward the router lists as disabled has a flag line of its own, `ip static disable`,
/// right after its rule line, so the text counts the rule lines only: the capture's 30 text
/// lines are its 24 rules and the flags of the 6 disabled ones.
#[test]
fn the_text_and_the_tree_list_the_same_items() -> TestResult {
    let Some((replay, name)) = text_source()? else {
        return Ok(());
    };
    let (found, table) = problems(&replay, name);
    report::append(&table)?;
    if found.is_empty() {
        Ok(())
    } else {
        Err(format!("text and tree disagree:\n{}", found.join("\n")).into())
    }
}
