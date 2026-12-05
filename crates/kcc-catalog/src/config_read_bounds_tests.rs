//! Todo 43a follow-up: the body of a `show rc` or `show sc` read is bounded before it is
//! walked, and a hostile body cannot make the validator do work in proportion to its size.
#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    reason = "test assertions report a broken validation bound"
)]

extern crate alloc;

use alloc::collections::BTreeSet;
use core::{error::Error, time::Duration};
use std::time::Instant;

use kcc_rci::version::{FirmwareVersion, Stage};
use serde_json::{Map, Value, json};

use crate::{
    Catalog, HttpMethod, Risk, ValidationIssue,
    validate::config_read::{
        MAX_ISSUES,
        bounds::{MAX_DEPTH, MAX_NODES},
        rule::lists_built,
    },
};

/// The 5.1 all-model catalog.
pub(super) fn catalog() -> Result<Catalog, Box<dyn Error>> {
    Ok(Catalog::for_firmware_and_model(
        FirmwareVersion::new(5, 1, Stage::Release, 0, 0),
        None,
    )?)
}

/// `count` empty members no catalog word names.
pub(super) fn unknown_keys(count: usize) -> Value {
    Value::Object(
        (0..count)
            .map(|index| (format!("k{index}"), json!({})))
            .collect(),
    )
}

/// An object `levels` objects deep (an empty object is one level) whose every level also
/// holds `width - 1` empty members; no key is a catalog word.
pub(super) fn nested(levels: usize, width: usize) -> Value {
    let mut inner = json!({});
    for level in 1..levels {
        let mut object = Map::new();
        for sibling in 1..width {
            let _old = object.insert(format!("s{level}-{sibling}"), json!({}));
        }
        let _old = object.insert(format!("n{level}"), inner);
        inner = Value::Object(object);
    }
    inner
}

/// The issues of a GET of `show rc ip http` with `body`.
fn path_issues(body: &Value) -> Result<Vec<ValidationIssue>, Box<dyn Error>> {
    Ok(catalog()?
        .validate("show rc ip http", HttpMethod::Get, body)
        .err()
        .unwrap_or_default())
}

/// The issues of the root form of a read of `body`.
fn root_issues(body: &Value) -> Result<Vec<ValidationIssue>, Box<dyn Error>> {
    Ok(catalog()?
        .validate("", HttpMethod::Post, &json!({"show": {"rc": body}}))
        .err()
        .unwrap_or_default())
}

/// What a body over a bound is refused with: one invalid value at the body.
pub(super) fn refused_whole(field: &str) -> Vec<ValidationIssue> {
    vec![ValidationIssue::InvalidValue {
        field: field.to_owned(),
    }]
}

/// The list of words a read may name next is built once for a node, and only when one of
/// its keys is unknown.
#[test]
fn the_list_of_next_words_is_built_once_per_node_and_only_for_an_unknown_key()
-> Result<(), Box<dyn Error>> {
    let catalog = catalog()?;
    let before = lists_built();
    let ok = catalog.validate("show rc ip", HttpMethod::Get, &json!({"http": {}}));
    assert!(ok.is_ok(), "{ok:?}");
    assert_eq!(lists_built(), before, "a valid body needs no list");

    let issues = path_issues(&unknown_keys(MAX_ISSUES * 2))?;
    assert_eq!(lists_built(), before + 1, "one node, one list");
    assert_eq!(issues.len(), MAX_ISSUES);

    let two = json!({
        "ip": unknown_keys(5),
        "interface": unknown_keys(5),
    });
    assert_ne!(root_issues(&two)?.len(), 0);
    assert_eq!(lists_built(), before + 3, "two more nodes, two more lists");
    Ok(())
}

/// A body with many unknown members reports a bounded number of issues.
#[test]
fn a_body_reports_a_bounded_number_of_issues() -> Result<(), Box<dyn Error>> {
    let issues = path_issues(&unknown_keys(MAX_ISSUES * 5))?;
    assert_eq!(issues.len(), MAX_ISSUES);
    assert!(
        issues.iter().all(|issue| matches!(
            issue,
            ValidationIssue::UnknownField {
                field: _,
                suggestion: _
            }
        )),
        "{issues:?}"
    );
    let nested_issues = root_issues(&json!({"ip": {"http": unknown_keys(MAX_ISSUES * 5)}}))?;
    assert_eq!(nested_issues.len(), MAX_ISSUES);
    Ok(())
}

/// A body over the member bound is refused whole, however large, and quickly.
#[test]
fn a_body_over_the_member_bound_is_refused_whole() -> Result<(), Box<dyn Error>> {
    let started = Instant::now();
    assert_eq!(path_issues(&unknown_keys(10_000))?, refused_whole(""));
    assert_eq!(root_issues(&unknown_keys(10_000))?, refused_whole(""));
    assert_eq!(path_issues(&unknown_keys(100_000))?, refused_whole(""));
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "a debug build answers three hostile bodies in far less than this"
    );
    assert_eq!(
        path_issues(&unknown_keys(MAX_NODES))?.len(),
        MAX_ISSUES,
        "a body of exactly the bound is walked"
    );
    assert_eq!(
        path_issues(&unknown_keys(MAX_NODES + 1))?,
        refused_whole("")
    );
    Ok(())
}

/// A body nested over the depth bound is refused whole, deep or not, without recursion.
#[test]
fn a_body_over_the_depth_bound_is_refused_whole() -> Result<(), Box<dyn Error>> {
    assert_eq!(path_issues(&nested(1_000, 4))?, refused_whole(""));
    assert_eq!(root_issues(&nested(MAX_DEPTH + 1, 1))?, refused_whole(""));
    let at_the_bound = path_issues(&nested(MAX_DEPTH, 1))?;
    assert!(
        matches!(
            at_the_bound.as_slice(),
            [ValidationIssue::UnknownField {
                field: _,
                suggestion: _
            }]
        ),
        "a body of exactly the depth bound is walked: {at_the_bound:?}"
    );
    Ok(())
}

/// The member bound counts the members of every depth, not only the top level: a body of
/// many levels that is wide at each of them is refused whole.
#[test]
fn the_member_bound_counts_nested_members() -> Result<(), Box<dyn Error>> {
    let (members, depth) = measure(&nested(8, 600));
    assert!(members > MAX_NODES, "{members}");
    assert!(depth <= MAX_DEPTH, "{depth}");
    assert_eq!(path_issues(&nested(8, 600))?, refused_whole(""));
    assert_eq!(root_issues(&nested(8, 600))?, refused_whole(""));
    Ok(())
}

/// How many members a body holds, and how deep it nests.
fn measure(value: &Value) -> (usize, usize) {
    value.as_object().map_or((0, 0), |object| {
        object.values().map(measure).fold(
            (object.len(), 1),
            |(members, depth), (child_members, child_depth)| {
                (
                    members.saturating_add(child_members),
                    depth.max(child_depth.saturating_add(1)),
                )
            },
        )
    })
}

/// A body naming every configuration path of a line once is within half of both bounds, so
/// the bounds never refuse a read the catalog allows.
#[test]
fn a_body_of_every_configuration_path_is_far_inside_the_bounds() -> Result<(), Box<dyn Error>> {
    for (major, minor) in [(4_u16, 3_u16), (5, 0), (5, 1)] {
        let catalog = Catalog::for_firmware_and_model(
            FirmwareVersion::new(major, minor, Stage::Release, 0, 0),
            None,
        )?;
        let prefixes = catalog
            .commands()
            .flat_map(|command| {
                let words = command.path.split(' ').collect::<Vec<_>>();
                (1..=words.len())
                    .map(|count| words.iter().take(count).copied().collect::<Vec<_>>())
                    .collect::<Vec<_>>()
            })
            .collect::<BTreeSet<_>>();
        let mut whole = Value::Object(Map::new());
        for words in prefixes {
            let path = format!("show rc {}", words.join(" "));
            let read = catalog.validate(&path, HttpMethod::Get, &json!({}));
            if read.is_ok_and(|request| request.risk == Risk::Read) {
                let mut node = &mut whole;
                for word in words {
                    node = node
                        .as_object_mut()
                        .ok_or("a node is an object")?
                        .entry(word.to_owned())
                        .or_insert_with(|| json!({}));
                }
            }
        }
        let (members, depth) = measure(&whole);
        assert!(members > 100, "{major}.{minor}: {members}");
        assert!(members * 2 < MAX_NODES, "{major}.{minor}: {members}");
        assert!(depth * 2 <= MAX_DEPTH, "{major}.{minor}: {depth}");
        let read = catalog.validate("", HttpMethod::Post, &json!({"show": {"rc": whole}}));
        assert!(read.is_ok(), "{major}.{minor}: {:?}", read.err());
    }
    Ok(())
}
