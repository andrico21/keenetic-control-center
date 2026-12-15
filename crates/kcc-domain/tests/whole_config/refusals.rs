//! (B) The reasons of the refusals.
//!
//! Every refusal of a real item is listed with the variant of its error and why that refusal
//! is right, so a write that cannot be planned on a real shape cannot hide among the
//! legitimate ones.

use alloc::collections::{BTreeMap, BTreeSet};

use crate::{
    capture::TestResult,
    operations::{key_of, run},
    outcome::Outcome,
    table,
};

/// The refusal table: `<DomainId>/<op> | <variant> | <seen on> | <why it is right>`, with
/// `Enum/Variant` for a change enum value and `<seen on>` one of [`EVERY_SOURCE`],
/// [`CAPTURE_ONLY`] and [`COMMITTED_ONLY`].
const REFUSALS: &str = include_str!("refusals.txt");

/// The refusal happens on the committed fixtures and on the capture alike.
const EVERY_SOURCE: &str = "every source";

/// The refusal needs an item only the capture holds.
const CAPTURE_ONLY: &str = "capture only";

/// The refusal needs an item the committed fixtures hold and the capture lacks.
const COMMITTED_ONLY: &str = "committed only";

/// The fewest words that make a reason more than a label.
const SHORTEST_REASON: usize = 5;

/// One listed refusal.
pub(crate) struct Row {
    /// Where it must happen: [`EVERY_SOURCE`], [`CAPTURE_ONLY`] or [`COMMITTED_ONLY`].
    pub seen_on: &'static str,
    /// Why the refusal is right.
    pub why: &'static str,
}

/// The listed refusals, keyed by operation and error variant.
pub(crate) fn rows() -> TestResult<BTreeMap<(String, String), Row>> {
    Ok(table::rows(REFUSALS, 4)?
        .into_iter()
        .map(|fields| {
            let at = |index: usize| fields.get(index).copied().unwrap_or_default();
            (
                (at(0).to_owned(), at(1).to_owned()),
                Row {
                    seen_on: at(2),
                    why: at(3),
                },
            )
        })
        .collect())
}

/// The problems of the `seen` refusals (operation, variant) against the `listed` ones.
///
/// A refusal with no row, a row that no longer happens (a `capture only` row counts on the
/// capture alone, a `committed only` row on the committed fixtures alone), a row with a bad
/// source column and a reason that is no sentence.
pub(crate) fn problems(
    seen: &BTreeSet<(String, String)>,
    listed: &BTreeMap<(String, String), Row>,
    on_capture: bool,
) -> Vec<String> {
    let mut found: Vec<String> = seen
        .iter()
        .filter(|pair| !listed.contains_key(*pair))
        .map(|(key, variant)| format!("{key}: refused with {variant}, no row in refusals.txt"))
        .collect();
    for ((key, variant), row) in listed {
        if ![EVERY_SOURCE, CAPTURE_ONLY, COMMITTED_ONLY].contains(&row.seen_on) {
            found.push(format!("{key} {variant}: source column `{}`", row.seen_on));
        }
        if row.why.split_whitespace().count() < SHORTEST_REASON {
            found.push(format!("{key} {variant}: the reason is not a sentence"));
        }
        let due = match row.seen_on {
            CAPTURE_ONLY => on_capture,
            COMMITTED_ONLY => !on_capture,
            _ => true,
        };
        if due && !seen.contains(&(key.clone(), variant.clone())) {
            found.push(format!("{key}: {variant} is listed but no longer happens"));
        }
    }
    found
}

/// Todo 31: a refusal with no row, a row that no longer happens, a capture-only row (due on
/// the capture only) and a reason that is a label are each reported.
#[test]
fn refusal_problems_name_unlisted_vanished_and_unexplained_refusals() {
    let row = |seen_on: &'static str, why: &'static str| Row { seen_on, why };
    let listed: BTreeMap<(String, String), Row> = [
        (
            ("Dhcp/pool".to_owned(), "DomainError::Validation".to_owned()),
            row(EVERY_SOURCE, "the catalog refuses a pool of that shape"),
        ),
        (
            ("Dhcp/gone".to_owned(), "DomainError::Validation".to_owned()),
            row(EVERY_SOURCE, "the catalog refuses what is no longer asked"),
        ),
        (
            ("Dhcp/real".to_owned(), "DomainError::Validation".to_owned()),
            row(CAPTURE_ONLY, "only the capture holds an item of this kind"),
        ),
        (
            (
                "Dhcp/label".to_owned(),
                "DomainError::Validation".to_owned(),
            ),
            row(EVERY_SOURCE, "refused"),
        ),
        (
            ("Dhcp/list".to_owned(), "DomainError::Validation".to_owned()),
            row(
                COMMITTED_ONLY,
                "only the committed fixtures hold a list of this kind",
            ),
        ),
    ]
    .into();
    let seen: BTreeSet<(String, String)> = [
        ("Dhcp/pool".to_owned(), "DomainError::Validation".to_owned()),
        (
            "Dhcp/label".to_owned(),
            "DomainError::Validation".to_owned(),
        ),
        ("Dhcp/new".to_owned(), "DomainError::Validation".to_owned()),
    ]
    .into();

    let committed = problems(&seen, &listed, false);
    let capture = problems(&seen, &listed, true);

    assert_eq!(
        committed,
        [
            "Dhcp/new: refused with DomainError::Validation, no row in refusals.txt",
            "Dhcp/gone: DomainError::Validation is listed but no longer happens",
            "Dhcp/label DomainError::Validation: the reason is not a sentence",
            "Dhcp/list: DomainError::Validation is listed but no longer happens",
        ]
    );
    assert!(
        capture.iter().all(|line| !line.contains("Dhcp/list")),
        "a committed-only row is not due on the capture"
    );
    assert_eq!(
        capture
            .iter()
            .filter(|line| line.contains("Dhcp/real"))
            .count(),
        1
    );
}

/// The number of targets of `key` the replay refused with `variant`.
async fn refused(key: &str, variant: &str) -> TestResult<usize> {
    let (outcomes, _, _) = run().await?;
    Ok(outcomes
        .iter()
        .filter(|replayed| {
            key_of(replayed) == key
                && matches!(&replayed.outcome, Outcome::Refused(found) if found == variant)
        })
        .count())
}

/// `Ok` when `count` is zero, else the failure naming `what`.
fn none(count: usize, what: &str) -> TestResult {
    if count == 0 {
        Ok(())
    } else {
        Err(format!("{what}: {count} targets refused").into())
    }
}

/// Todo 34: a static lease of the real router is planned.
///
/// A pool the router binds to an interface by its name (an alias) is placed by the
/// `interface-name` of `show interface`, so a lease inside that interface's subnet is
/// planned and none is refused as outside its pool.
#[tokio::test]
async fn static_leases_are_not_refused_as_outside_their_pool() -> TestResult {
    none(
        refused("Dhcp/static_lease", "DomainError::StaticLeaseOutsidePool").await?,
        "Dhcp/static_lease",
    )
}

/// Todo 34: the DNS rebind protection can be changed.
///
/// The catalog's `dns-proxy rebind-protect` has no argument (`auto` and `strict` are
/// keywords of its synopsis), so the planner names none: the keyword is in the line.
#[tokio::test]
async fn dns_rebind_protect_is_not_refused_by_the_catalog() -> TestResult {
    none(
        refused("DnsChange/RebindProtect", "DomainError::Validation").await?,
        "DnsChange/RebindProtect",
    )
}

/// Todo 34: a Wi-Fi channel number can be set.
///
/// The catalog's value table lists `number` next to `auto` as the kind of the other value,
/// so a channel number is a valid argument, not only `auto`.
#[tokio::test]
async fn a_wifi_channel_number_is_not_refused_by_the_catalog() -> TestResult {
    none(
        refused("Wifi/channel", "DomainError::Validation").await?,
        "Wifi/channel",
    )
}
