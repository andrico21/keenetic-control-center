//! Tests of the crawl's next-line choice.

use alloc::collections::BTreeMap;

use super::{Piece, next_lines, sample};
use crate::capture::complete::wire::Reply;

/// A reply with the given hint, children and choices.
fn reply(hint: &str, children: &[&str], choices: &[&str]) -> Reply {
    Reply {
        hint: hint.to_owned(),
        cr: false,
        children: children
            .iter()
            .map(|word| ((*word).to_owned(), String::new()))
            .collect::<BTreeMap<_, _>>(),
        choices: choices.iter().map(|word| (*word).to_owned()).collect(),
    }
}

/// The labels of the lines `next_lines` returns after `pending`.
fn labels(pending: &[Piece], reply: &Reply) -> Vec<String> {
    next_lines(pending, reply)
        .iter()
        .map(|line| {
            line.iter()
                .map(|piece| piece.label.as_str())
                .collect::<Vec<_>>()
                .join(" ")
        })
        .collect()
}

/// Todo 43: samples are syntactically valid placeholders, never router values.
#[test]
fn samples_are_placeholders() {
    assert_eq!(sample("mac"), "02:00:00:00:00:01");
    assert_eq!(sample("mask"), "255.255.255.0");
    assert_eq!(sample("address2"), "192.0.2.1");
    assert_eq!(sample("timeout-ms"), "1");
    assert_eq!(sample("description"), "x");
}

/// Todo 43: a node's children are asked first, an argument slot is filled with a sample
/// when the router lists no values, and one slot is filled at a time.
#[test]
fn children_and_the_next_slot_are_asked() {
    assert_eq!(
        labels(&[], &reply("", &["show", "ip"], &[])),
        ["ip", "show"]
    );
    let slot = reply("address {address} {mask}", &[], &[]);
    assert_eq!(
        labels(&[Piece::keyword("address")], &slot),
        ["address {address}"]
    );
    let filled = [
        Piece::keyword("address"),
        Piece {
            word: "192.0.2.1".to_owned(),
            label: "{address}".to_owned(),
        },
    ];
    assert_eq!(labels(&filled, &slot), ["address {address} {mask}"]);
    assert!(
        labels(&[], &reply("route [{table}]", &[], &[])).is_empty(),
        "optional slots are not filled"
    );
}

/// Todo 43: an interface slot gets one representative per interface type, the type is
/// in the key and the name is not, and a choice that is a word of the hint is a keyword.
#[test]
fn an_interface_slot_is_asked_once_per_type_and_the_name_stays_out_of_the_key() {
    let choices = [
        "Bridge0",
        "Bridge1",
        "GigabitEthernet0",
        "WifiMaster0/AccessPoint1",
    ];
    let lines = next_lines(
        &[Piece::keyword("interface")],
        &reply("interface {name}", &[], &choices),
    );
    let labels = lines
        .iter()
        .filter_map(|line| line.last().map(|piece| piece.label.clone()))
        .collect::<Vec<_>>();
    assert_eq!(
        labels,
        [
            "{name}~Bridge",
            "{name}~GigabitEthernet",
            "{name}~WifiMaster/AccessPoint"
        ]
    );
    assert!(
        lines
            .iter()
            .filter_map(|line| line.last())
            .all(|piece| piece.word.ends_with(|ch: char| ch.is_ascii_digit()))
    );
    let keyword = next_lines(&[], &reply("mode (slaac | dhcp)", &[], &["slaac", "dhcp"]));
    assert_eq!(
        keyword
            .iter()
            .filter_map(|line| line.last().map(|piece| piece.label.as_str()))
            .collect::<Vec<_>>(),
        ["slaac"],
        "the first usable choice that is a word of the hint is a keyword, not a slot"
    );
}
