//! What the catalog's grammar lets follow a run of CLI keywords (todo 41).

#![expect(
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]

use alloc::collections::BTreeSet;
use core::str::FromStr as _;

use kcc_rci::version::FirmwareVersion;

use crate::Catalog;

/// The KN-1811 view of the firmware named by `title`.
#[expect(
    clippy::expect_used,
    clippy::missing_panics_doc,
    reason = "test fixtures are valid"
)]
fn catalog(title: &str) -> Catalog {
    Catalog::for_firmware_and_model(
        FirmwareVersion::from_str(title).expect("valid firmware"),
        Some("KN-1811"),
    )
    .expect("valid embedded catalog")
}

/// Whether `set` holds every one of `words`.
fn holds(set: &BTreeSet<String>, words: &[&str]) -> bool {
    words.iter().all(|word| set.contains(*word))
}

/// The first word of a line offers every top-level command, and `no`.
#[test]
fn the_first_word_offers_the_top_level_commands() {
    for title in ["4.3.9", "5.0.12", "5.1.3"] {
        let next = catalog(title).next_words(&[]);
        assert!(
            holds(&next.keywords, &["show", "interface", "ip", "system", "no"]),
            "{title}: {:?}",
            next.keywords
        );
        assert!(next.arguments.is_empty(), "{title}: no value comes first");
    }
}

/// After a keyword the catalog lists the keywords that may follow it.
#[test]
fn a_keyword_offers_the_words_that_follow_it() {
    let catalog = catalog("5.1.3");
    let show = catalog.next_words(&["show"]);
    assert!(
        holds(&show.keywords, &["version", "interface", "ip"]),
        "{:?}",
        show.keywords
    );
    let system = catalog.next_words(&["system"]);
    assert!(
        holds(&system.keywords, &["hostname", "reboot"]),
        "{:?}",
        system.keywords
    );
}

/// A position that takes a value offers no keyword and names the value's argument.
#[test]
fn a_value_position_names_its_argument() {
    let next = catalog("5.1.3").next_words(&["interface"]);
    assert!(
        next.keywords.is_empty(),
        "an interface name comes next: {:?}",
        next.keywords
    );
    assert!(next.arguments.contains("name"), "{:?}", next.arguments);
}

/// The `no` prefix continues with the commands that have a negative form.
#[test]
fn no_continues_with_the_commands_that_can_be_negated() {
    let catalog = catalog("5.1.3");
    let after_no = catalog.next_words(&["no"]);
    assert!(
        holds(&after_no.keywords, &["system", "ip"]),
        "{:?}",
        after_no.keywords
    );
    assert!(
        !after_no.keywords.contains("show"),
        "a show command has no negative form"
    );
    let system = catalog.next_words(&["no", "system"]);
    assert!(
        system.keywords.contains("hostname"),
        "{:?}",
        system.keywords
    );
}

/// A word that is not a command keyword leads nowhere.
#[test]
fn an_unknown_word_offers_nothing() {
    let after_show = catalog("5.1.3").next_words(&["show", "no-such-word-here"]);
    assert!(
        after_show.keywords.is_empty() && after_show.arguments.is_empty(),
        "{after_show:?}"
    );
    let first = catalog("5.1.3").next_words(&["no-such-word-here"]);
    assert!(
        first.keywords.is_empty() && first.arguments.is_empty(),
        "{first:?}"
    );
}

/// A value is never read as a keyword: a typed value does not continue the line.
#[test]
fn a_typed_value_does_not_continue_the_line() {
    let next = catalog("5.1.3").next_words(&["interface", "Bridge0"]);
    assert!(
        next.keywords.is_empty() && next.arguments.is_empty(),
        "{next:?}"
    );
}

/// A command the router answers but does not list, and one its model was probed to lack, are
/// not offered, as the router's own completion would not offer them.
#[test]
fn only_the_commands_the_router_lists_are_offered() {
    let catalog = catalog("5.1.3");
    let unlisted = |path: &str| {
        catalog
            .commands()
            .find(|command| command.path == path)
            .is_some_and(|command| command.hidden || catalog.lacks(path))
    };
    assert!(unlisted("show ip hotspot"), "hidden on the router");
    assert!(unlisted("show ip ftp"), "absent on the model");
    let next = catalog.next_words(&["show", "ip"]);
    assert!(
        holds(&next.keywords, &["arp", "route"]),
        "listed commands are offered: {:?}",
        next.keywords
    );
    assert!(
        !next.keywords.contains("hotspot") && !next.keywords.contains("ftp"),
        "{:?}",
        next.keywords
    );
}
