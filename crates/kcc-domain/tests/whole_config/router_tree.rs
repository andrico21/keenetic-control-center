//! (H) Tree coverage: every top-level word of the router's command tree has a row saying how
//! kcc covers it.

use alloc::collections::BTreeSet;

use crate::{capture::TestResult, table};

/// The top two levels of the command trees a KN-1811 lists through `help`, one fixture per
/// observed firmware line (5.1.10, 5.2.2).
const FIXTURES: [&str; 2] = [
    include_str!("router_tree_fixture.txt"),
    include_str!("router_tree_fixture_5_2.txt"),
];

/// The coverage table: `<word> | <feature ids> | <status> | <domain or reason>`.
const COVERAGE: &str = include_str!("router_tree.txt");

/// The statuses a row may carry.
const STATUSES: [&str; 3] = ["modelled", "catalog-only", "unmodelled"];

/// The top-level words of a fixture of keyword paths (comment lines skipped).
fn words(fixture: &str) -> BTreeSet<&str> {
    fixture
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .filter_map(|line| line.split_whitespace().next())
        .collect()
}

/// Whether `id` is a UI feature id of the gap report (`F01` to `F47`) or `-`.
fn is_feature(id: &str) -> bool {
    id == "-"
        || id
            .strip_prefix('F')
            .and_then(|number| number.parse::<u8>().ok().filter(|_| number.len() == 2))
            .is_some_and(|number| (1..=47).contains(&number))
}

/// The problems of `coverage` against the top-level words of `fixture`.
fn problems(fixture: &str, coverage: &'static str) -> TestResult<Vec<String>> {
    let rows = table::rows(coverage, 4)?;
    let mut listed = BTreeSet::new();
    let mut found = Vec::new();
    for fields in &rows {
        let [word, features, status, reason] = fields.as_slice() else {
            return Err("a coverage row has four fields".into());
        };
        let _inserted = listed.insert(*word);
        if !STATUSES.contains(status) {
            found.push(format!("{word}: unknown status {status}"));
        }
        if features.split_whitespace().next().is_none()
            || !features.split_whitespace().all(is_feature)
        {
            found.push(format!(
                "{word}: feature ids are F01-F47 or -, got {features}"
            ));
        }
        if reason.is_empty() {
            found.push(format!("{word}: no domain or reason"));
        }
    }
    let tree = words(fixture);
    for word in tree.difference(&listed) {
        found.push(format!(
            "top-level word {word} of the router tree has no row"
        ));
    }
    for word in listed.difference(&tree) {
        found.push(format!(
            "row {word} names no top-level word of the router tree"
        ));
    }
    Ok(found)
}

/// Todo 43: every top-level word of the committed router tree fixture has a row, and every
/// row names a word of it.
///
/// A new firmware or model that lists another top-level word fails here until the word is
/// classified.
#[test]
fn every_top_level_word_of_the_router_tree_has_a_row() -> TestResult {
    let found = problems(&FIXTURES.concat(), COVERAGE)?;
    if found.is_empty() {
        Ok(())
    } else {
        Err(format!("router tree coverage problems:\n{}", found.join("\n")).into())
    }
}

/// Todo 43: each fixture lists every top-level word of its observed tree: 49 on 5.1.10, and
/// on 5.2.2 the same without `no` plus `oc-server`, `opkg` and `track`.
#[test]
fn the_fixtures_list_the_observed_top_level_words() {
    assert_eq!(
        FIXTURES.map(|fixture| words(fixture).len()),
        [49, 51],
        "top-level words of each fixture"
    );
}

/// Todo 43: a word without a row, a row without a word, an unknown status, a bad feature id
/// and a missing reason are each one problem.
#[test]
fn coverage_problems_name_words_rows_statuses_and_ids() {
    let fixture = "alpha\nalpha sub\nbeta\n# comment\ngamma\n";
    let coverage = "alpha | F01 | modelled | Domain\nbeta | F99 | maybe | \ndelta | - | catalog-only | reason\n";
    assert_eq!(
        problems(fixture, coverage).unwrap_or_default(),
        [
            "beta: unknown status maybe",
            "beta: feature ids are F01-F47 or -, got F99",
            "beta: no domain or reason",
            "top-level word gamma of the router tree has no row",
            "row delta names no top-level word of the router tree",
        ]
    );
}
