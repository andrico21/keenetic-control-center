//! Todo 43a follow-up: the body of an ordinary request is bounded like a configuration read.
//!
//! One hostile body costs no more than the bound, and an issue does not echo a pasted key in
//! full.
#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    reason = "test assertions report a broken validation bound"
)]

extern crate alloc;

use alloc::collections::BTreeSet;
use core::error::Error;

use kcc_rci::version::{FirmwareVersion, Stage};
use serde_json::{Value, json};

use crate::{
    Catalog, HttpMethod, ValidationIssue,
    config_read_bounds_tests::{catalog, nested, refused_whole, unknown_keys},
    validate::{
        child_names,
        config_read::{
            MAX_ISSUES,
            bounds::{MAX_DEPTH, MAX_NODES},
        },
        suggest::lookups,
    },
};

/// The issues of a POST of `body` to `ip hotspot host`, an ordinary setting, and how many
/// suggestions were looked for to report them.
fn on_the_path(body: &Value) -> Result<(Vec<ValidationIssue>, usize), Box<dyn Error>> {
    let before = lookups();
    let issues = catalog()?
        .validate("ip hotspot host", HttpMethod::Post, body)
        .err()
        .unwrap_or_default();
    Ok((issues, lookups().saturating_sub(before)))
}

/// The same for the root form, with `body` as the members of `ip hotspot host`.
fn at_the_root(body: &Value) -> Result<(Vec<ValidationIssue>, usize), Box<dyn Error>> {
    let before = lookups();
    let issues = catalog()?
        .validate(
            "",
            HttpMethod::Post,
            &json!({"ip": {"hotspot": {"host": body}}}),
        )
        .err()
        .unwrap_or_default();
    Ok((issues, lookups().saturating_sub(before)))
}

/// A body reports a bounded number of issues and does the work of that many, whatever kind of
/// issue its members are.
#[test]
fn an_ordinary_body_reports_a_bounded_number_of_issues_and_does_that_much_work()
-> Result<(), Box<dyn Error>> {
    let (issues, looked) = on_the_path(&unknown_keys(MAX_NODES))?;
    assert_eq!((issues.len(), looked), (MAX_ISSUES, MAX_ISSUES));
    let (from_root, looked_from_root) = at_the_root(&unknown_keys(MAX_NODES - 3))?;
    assert_eq!(
        (from_root.len(), looked_from_root),
        (MAX_ISSUES, MAX_ISSUES)
    );

    let catalog = catalog()?;
    let roots = child_names(&catalog, "");
    assert!(roots.len() > MAX_ISSUES, "{}", roots.len());
    let single_values = roots.into_iter().map(|root| (root, json!(1_u8))).collect();
    let capped = catalog
        .validate("", HttpMethod::Post, &Value::Object(single_values))
        .err()
        .unwrap_or_default();
    assert_eq!(capped.len(), MAX_ISSUES);
    assert!(
        capped
            .iter()
            .all(|issue| matches!(issue, ValidationIssue::ExpectedObject { field: _ })),
        "{capped:?}"
    );
    Ok(())
}

/// Asserts that a body was refused whole and that nothing of it was walked; a failure names
/// the number of issues only, as a refused body may have many.
fn assert_refused_whole((issues, looked): (Vec<ValidationIssue>, usize), what: &str) {
    assert!(
        issues == refused_whole("") && looked == 0,
        "{what}: {} issues, {looked} suggestions looked for",
        issues.len()
    );
}

/// A body over the member or depth bound is refused whole, at any depth of its members, and
/// nothing of it is walked.
#[test]
fn an_ordinary_body_over_the_bounds_is_refused_whole_and_not_walked() -> Result<(), Box<dyn Error>>
{
    for count in [MAX_NODES + 1, 10_000, 100_000] {
        assert_refused_whole(on_the_path(&unknown_keys(count))?, "members");
    }
    assert_refused_whole(
        at_the_root(&unknown_keys(10_000))?,
        "the root form holds the members of every depth together",
    );
    assert_refused_whole(on_the_path(&nested(8, 600))?, "members of every depth");
    assert_refused_whole(on_the_path(&nested(1_000, 4))?, "depth");
    assert_refused_whole(
        on_the_path(&nested(MAX_DEPTH + 1, 1))?,
        "depth bound plus one",
    );
    let (at_the_bound, looked) = on_the_path(&nested(MAX_DEPTH, 1))?;
    assert!(
        matches!(
            at_the_bound.as_slice(),
            [ValidationIssue::UnknownField {
                field: _,
                suggestion: _
            }]
        ) && looked == 1,
        "a body of exactly the depth bound is walked: {at_the_bound:?}"
    );
    Ok(())
}

/// The unknown-field issues of a POST of `body` to `path`, as the fields they name.
pub(super) fn unknown_fields(path: &str, body: &Value) -> Result<Vec<String>, Box<dyn Error>> {
    Ok(catalog()?
        .validate(path, HttpMethod::Post, body)
        .err()
        .unwrap_or_default()
        .into_iter()
        .filter_map(|issue| {
            if let ValidationIssue::UnknownField {
                field,
                suggestion: _,
            } = issue
            {
                Some(field)
            } else {
                None
            }
        })
        .collect())
}

/// The field of an issue is the member name cut to 64 characters, with an ellipsis, so a
/// pasted key is not echoed in full. A failure names the lengths only: a key may be 200 KiB.
#[test]
fn an_issue_shows_a_long_member_name_cut_to_sixty_four_characters() -> Result<(), Box<dyn Error>> {
    let cut = |name: &str| format!("{}\u{2026}", name.chars().take(64).collect::<String>());
    let check = |path: &str, body: &Value, expected: String| -> Result<(), Box<dyn Error>> {
        let fields = unknown_fields(path, body)?;
        let lengths = fields.iter().map(String::len).collect::<Vec<_>>();
        assert!(
            fields == [expected],
            "{path:?}: one field expected, byte lengths {lengths:?}"
        );
        Ok(())
    };
    let key = "k".repeat(200 * 1024);
    let shown = cut(&key);
    assert_eq!(shown.chars().count(), 65);
    check("ip hotspot host", &json!({&key: {}}), shown.clone())?;
    check("", &json!({&key: {}}), shown.clone())?;
    check(
        "",
        &json!({"ip": {"hotspot": {"host": {&key: {}}}}}),
        format!("ip.hotspot.host.{shown}"),
    )?;
    check(
        "",
        &json!({"show": {"rc": {"ip": {&key: {}}}}}),
        format!("show.rc.ip.{shown}"),
    )?;
    let wide = "\u{436}".repeat(100);
    check("ip hotspot host", &json!({&wide: {}}), cut(&wide))?;
    let exact = "k".repeat(64);
    check("ip hotspot host", &json!({&exact: {}}), exact)?;
    let over = "k".repeat(65);
    check("ip hotspot host", &json!({&over: {}}), cut(&over))?;
    Ok(())
}

/// The bounds leave room for a body naming every command of a line once, with every argument.
///
/// Such a body holds fewer members than the bound allows and nests far inside the depth bound,
/// and the widest namespace is a quarter of the bound at most, so the bounds never refuse a
/// body the catalog allows.
#[test]
fn the_bounds_leave_room_for_a_body_naming_every_command_of_a_line() -> Result<(), Box<dyn Error>> {
    for (major, minor) in [(4_u16, 3_u16), (5, 0), (5, 1)] {
        let catalog = Catalog::for_firmware_and_model(
            FirmwareVersion::new(major, minor, Stage::Release, 0, 0),
            None,
        )?;
        let (mut nodes, mut members, mut depth) = (BTreeSet::new(), 0_usize, 0_usize);
        let mut widest = (String::new(), 0_usize);
        for command in catalog.commands() {
            let words = command.path.split(' ').collect::<Vec<_>>();
            depth = depth.max(words.len() + 1);
            for count in 1..=words.len() {
                let _new = nodes.insert(words.iter().take(count).copied().collect::<Vec<_>>());
            }
            members += command.arguments.len() + usize::from(command.prefix_no);
        }
        members += nodes.len();
        for root in nodes.iter().filter_map(|words| words.first().copied()) {
            let namespace = catalog
                .commands()
                .filter(|command| command.path.split(' ').next() == Some(root))
                .map(|command| command.arguments.len() + usize::from(command.prefix_no))
                .sum::<usize>()
                + nodes
                    .iter()
                    .filter(|words| words.first() == Some(&root))
                    .count();
            if namespace > widest.1 {
                widest = (root.to_owned(), namespace);
            }
        }
        assert!(members < MAX_NODES, "{major}.{minor}: {members} members");
        assert!(depth * 2 <= MAX_DEPTH, "{major}.{minor}: {depth} levels");
        assert!(
            widest.1 * 4 <= MAX_NODES,
            "{major}.{minor}: {} holds {} members",
            widest.0,
            widest.1
        );
    }
    Ok(())
}
