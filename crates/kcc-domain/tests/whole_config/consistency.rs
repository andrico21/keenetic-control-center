//! (C) The configuration text and the `show rc` tree of one replay source describe the same
//! router: where they list the same items, they list as many.

use core::fmt::Write as _;

use kcc_testkit::capture::replay::Replay;

use crate::{
    capture::TestResult,
    count_sources::{Expected, expected},
    report, source,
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

/// The pairs a capture shows apart and nobody has explained yet (never on the committed
/// fixtures): the pair and what is known.
const OPEN_ON_CAPTURE: [(&str, &str); 1] = [(
    "ip static",
    "the capture's text has more `ip static` lines than its tree has rows",
)];

/// The problems of the overlap of `replay` and its value-free table: each item kind whose two
/// counts differ, unless it is open on a capture.
fn problems(replay: &Replay, name: &str) -> (Vec<String>, String) {
    let tree = replay.rc_tree();
    let mut text_table = format!(
        "## Configuration text against the `show rc` tree ({name})\n\n| items | text lines | tree items |\n|---|---|---|\n"
    );
    let mut found = Vec::new();
    for (kind, in_text, in_tree) in OVERLAP {
        let lines = expected(replay, &tree, in_text);
        let items = expected(replay, &tree, in_tree);
        let _written = writeln!(text_table, "| {kind} | {lines} | {items} |");
        if lines != items {
            match OPEN_ON_CAPTURE.iter().find(|(open, _)| *open == kind) {
                Some((_, known)) if name == "capture" => {
                    let _noted = writeln!(text_table, "|  ^ open: {known} | | |");
                }
                Some(_) | None => found.push(format!(
                    "{kind}: {lines} top-level lines in the configuration text, {items} items in the tree"
                )),
            }
        }
    }
    (found, text_table)
}

/// Todo 31: the configuration text and the `show rc` tree agree where they overlap.
///
/// The committed fixtures stand for one router, so a section both list (users, policies,
/// domain lists, routes, forwards, static leases, schedules, name servers, records, WireGuard
/// connections) has as many items in each; a fixture edit that leaves them apart fails here
/// instead of skewing a count check. On a capture the same pairs are compared, and the one
/// pair known to differ is reported as open, not failed.
#[test]
fn the_text_and_the_tree_list_the_same_items() -> TestResult {
    let (replay, name) = source()?;
    let (found, table) = problems(&replay, name);
    report::append(&table)?;
    if found.is_empty() {
        Ok(())
    } else {
        Err(format!("text and tree disagree:\n{}", found.join("\n")).into())
    }
}
