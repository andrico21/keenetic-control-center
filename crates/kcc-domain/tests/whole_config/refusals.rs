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
/// `Enum/Variant` for a change enum value and `<seen on>` one of [`EVERY_SOURCE`] and
/// [`CAPTURE_ONLY`].
const REFUSALS: &str = include_str!("refusals.txt");

/// The refusal happens on the committed fixtures and on the capture alike.
const EVERY_SOURCE: &str = "every source";

/// The refusal needs an item only the capture holds.
const CAPTURE_ONLY: &str = "capture only";

/// The fewest words that make a reason more than a label.
const SHORTEST_REASON: usize = 5;

/// One listed refusal.
pub(crate) struct Row {
    /// Where it must happen: [`EVERY_SOURCE`] or [`CAPTURE_ONLY`].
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
/// A refusal with no row, a row that no longer happens (on the capture a `capture only` row
/// counts too), a row with a bad source column and a reason that is no sentence.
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
        if ![EVERY_SOURCE, CAPTURE_ONLY].contains(&row.seen_on) {
            found.push(format!("{key} {variant}: source column `{}`", row.seen_on));
        }
        if row.why.split_whitespace().count() < SHORTEST_REASON {
            found.push(format!("{key} {variant}: the reason is not a sentence"));
        }
        let due = row.seen_on == EVERY_SOURCE || on_capture;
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
        ]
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

/// Todo 31, known defect: a static lease of the real router is planned.
///
/// A pool the router binds to an interface by its name (an alias) is never found among the
/// interface ids of `show interface`, so every lease is judged outside every pool and the
/// planner refuses it before anything is sent.
#[tokio::test]
#[ignore = "todo 31 finding F5: a static lease is refused as outside its pool when the pool binds its interface by name"]
async fn static_leases_are_not_refused_as_outside_their_pool() -> TestResult {
    none(
        refused("Dhcp/static_lease", "DomainError::StaticLeaseOutsidePool").await?,
        "Dhcp/static_lease",
    )
}

/// Todo 31, known defect: the DNS rebind protection can be changed.
///
/// The planner names a `mode` argument the catalog's `dns-proxy rebind-protect` lacks (auto
/// and strict are keywords of its synopsis), so the catalog refuses every change unsent.
#[tokio::test]
#[ignore = "todo 31 finding F6: the DNS rebind protection change is refused by the catalog (no mode argument)"]
async fn dns_rebind_protect_is_not_refused_by_the_catalog() -> TestResult {
    none(
        refused("DnsChange/RebindProtect", "DomainError::Validation").await?,
        "DnsChange/RebindProtect",
    )
}

/// Todo 31, known defect: a Wi-Fi channel number can be set.
///
/// The catalog types the `interface channel` argument as the keywords `auto` and `number`, so
/// a channel number is refused unsent and only `auto` can be set.
#[tokio::test]
#[ignore = "todo 31 finding F7: a Wi-Fi channel number is refused by the catalog (the argument is typed as the keywords auto and number)"]
async fn a_wifi_channel_number_is_not_refused_by_the_catalog() -> TestResult {
    none(
        refused("Wifi/channel", "DomainError::Validation").await?,
        "Wifi/channel",
    )
}
