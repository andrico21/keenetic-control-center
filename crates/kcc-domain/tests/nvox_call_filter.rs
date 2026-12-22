//! The incoming call filter of a SIP line: the numbers a line blocks (`blacklist`) or admits
//! (`whitelist`) are entries of the line's map. An entry is added, replaced and removed as one
//! catalog-validated line, read back from the running configuration; a number is bounded in the
//! domain, the line is named with its exact listed spelling, and no number reaches a log or a
//! `Debug`.

#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    clippy::tests_outside_test_module,
    reason = "integration tests use assertions and a boxed error result"
)]

#[path = "nvox_call_filter/guards.rs"]
mod guards;
#[path = "nvox_support/helpers.rs"]
#[expect(
    dead_code,
    reason = "each integration crate uses only the helpers it needs"
)]
mod nvox_support;
#[path = "nvox_call_filter/readback.rs"]
mod readback;
mod support;

use core::slice;

use kcc_domain::nvox::{
    self,
    call_filter::{EntryChange, FilterList, Number},
};
use kcc_testkit::{FaultInjection, model::Firmware};

use crate::{
    nvox_support::{held, run, seed, seeded, sent},
    support::{Fixture, PROFILES, TestResult},
};

/// A number built at run time: no phone number is a literal of the source.
pub(crate) fn number(index: u32) -> String {
    format!("+{}", 440_000_000_u32.saturating_add(index))
}

/// The line of `list` that holds `numbers` on `line-1`.
fn line_of(list: FilterList, numbers: &[String]) -> String {
    format!("nvox sip line-1 {} {}", list.word(), numbers.join("|"))
}

/// The lines of the router that begin with `prefix`, without the quotes a text word may carry.
fn router_lines(fixture: &Fixture, prefix: &str) -> TestResult<Vec<String>> {
    Ok(held(fixture, prefix)?
        .into_iter()
        .map(|line| line.replace('"', ""))
        .collect())
}

/// The lines the router received, without the quotes a text word carries.
fn received(fixture: &Fixture) -> Vec<String> {
    sent(fixture)
        .into_iter()
        .map(|line| line.replace('"', ""))
        .collect()
}

/// A router with the seed lines whose `line-1` blocks the numbers `held`.
pub(crate) async fn blocking(
    firmware: Firmware,
    faults: FaultInjection,
    numbers: &[String],
) -> TestResult<Fixture> {
    let fixture = seeded(firmware, faults).await?;
    if !numbers.is_empty() {
        seed(&fixture, &[&line_of(FilterList::Blacklist, numbers)]);
    }
    Ok(fixture)
}

pub(crate) fn parsed(text: &str) -> TestResult<Number> {
    Ok(Number::parse(text)?)
}

/// The router's words of the lists are matched in any letter case, and nothing else is a list.
#[tokio::test]
async fn the_lists_are_named_by_the_routers_words_in_any_letter_case() -> TestResult {
    for (word, list) in [
        ("blacklist", FilterList::Blacklist),
        ("BlackList", FilterList::Blacklist),
        ("WHITELIST", FilterList::Whitelist),
    ] {
        assert_eq!(FilterList::from_word(word), Some(list), "{word}");
    }
    for word in ["", "greylist", "black list", "sip.blacklist"] {
        assert_eq!(FilterList::from_word(word), None, "{word:?}");
    }
    Ok(())
}

/// An entry is added to the map as one line, read back, on every firmware that has the command;
/// the first entry of a list makes the list, and the allow list is its own option.
#[tokio::test]
async fn an_entry_is_added_to_the_list_and_read_back() -> TestResult {
    for firmware in PROFILES {
        let fixture = blocking(firmware, FaultInjection::default(), &[number(1)]).await?;
        let plan = nvox::plan_filter_entry(
            fixture.context(),
            "line-1",
            FilterList::Blacklist,
            &EntryChange::Add(parsed(&number(2))?),
        )
        .await?;
        let mut changes = fixture.changes().await?;

        run(&mut changes, &plan).await?;

        let both = line_of(FilterList::Blacklist, &[number(1), number(2)]);
        assert_eq!(
            router_lines(&fixture, "nvox sip line-1 blacklist")?,
            slice::from_ref(&both),
            "{firmware:?}"
        );
        assert_eq!(received(&fixture), [both], "{firmware:?}");
        let filters = nvox::read_call_filters(fixture.context()).await?;
        let first = filters.iter().find(|line| line.line == "line-1");
        assert_eq!(
            first.map(|line| line.blacklist.numbers.clone()),
            Some(vec![number(1), number(2)])
        );
        drop(changes);

        let empty = nvox::plan_filter_entry(
            fixture.context(),
            "line-2",
            FilterList::Whitelist,
            &EntryChange::Add(parsed(&number(3))?),
        )
        .await?;
        run(&mut fixture.changes().await?, &empty).await?;
        assert_eq!(
            router_lines(&fixture, "nvox sip line-2 whitelist")?,
            [format!("nvox sip line-2 whitelist {}", number(3))],
            "{firmware:?}"
        );
        fixture.shutdown().await?;
    }
    Ok(())
}

/// A removal takes exactly the entry named; the last entry takes the whole option away, and the
/// router that then answers the parent as it likes (the fake drops it) still reads as empty.
#[tokio::test]
async fn a_removal_takes_one_entry_and_the_last_entry_takes_the_option() -> TestResult {
    for firmware in PROFILES {
        let fixture =
            blocking(firmware, FaultInjection::default(), &[number(1), number(2)]).await?;
        let mut changes = fixture.changes().await?;
        let first = nvox::plan_filter_entry(
            fixture.context(),
            "line-1",
            FilterList::Blacklist,
            &EntryChange::Remove(parsed(&number(1))?),
        )
        .await?;
        run(&mut changes, &first).await?;
        assert_eq!(
            router_lines(&fixture, "nvox sip line-1 blacklist")?,
            [line_of(FilterList::Blacklist, &[number(2)])],
            "{firmware:?}"
        );

        let sole = nvox::plan_filter_entry(
            fixture.context(),
            "line-1",
            FilterList::Blacklist,
            &EntryChange::Remove(parsed(&number(2))?),
        )
        .await?;
        run(&mut changes, &sole).await?;

        assert!(
            router_lines(&fixture, "nvox sip line-1 blacklist")?.is_empty(),
            "{firmware:?}"
        );
        let filters = nvox::read_call_filters(fixture.context()).await?;
        assert!(
            filters.iter().all(|line| line.blacklist.numbers.is_empty()),
            "{firmware:?}"
        );
        drop(changes);
        fixture.shutdown().await?;
    }
    Ok(())
}

/// An edit replaces the entry in its place and keeps its neighbours.
#[tokio::test]
async fn an_edit_replaces_one_entry_in_place() -> TestResult {
    let fixture = blocking(
        PROFILES[1],
        FaultInjection::default(),
        &[number(1), number(2), number(3)],
    )
    .await?;
    let plan = nvox::plan_filter_entry(
        fixture.context(),
        "line-1",
        FilterList::Blacklist,
        &EntryChange::Replace {
            from: parsed(&number(2))?,
            to: parsed(&number(9))?,
        },
    )
    .await?;

    run(&mut fixture.changes().await?, &plan).await?;

    assert_eq!(
        router_lines(&fixture, "nvox sip line-1 blacklist")?,
        [line_of(
            FilterList::Blacklist,
            &[number(1), number(9), number(3)]
        )]
    );
    fixture.shutdown().await
}

/// A removal takes the entry it names wherever it stands in the list: the middle one and the
/// last one leave the others, in their order.
#[tokio::test]
async fn a_removal_takes_the_named_entry_from_the_middle_and_from_the_end() -> TestResult {
    for firmware in PROFILES {
        let fixture = blocking(
            firmware,
            FaultInjection::default(),
            &[number(1), number(2), number(3)],
        )
        .await?;
        let mut changes = fixture.changes().await?;
        for (gone, kept) in [(2, [number(1), number(3)].to_vec()), (3, vec![number(1)])] {
            let plan = nvox::plan_filter_entry(
                fixture.context(),
                "line-1",
                FilterList::Blacklist,
                &EntryChange::Remove(parsed(&number(gone))?),
            )
            .await?;
            run(&mut changes, &plan).await?;
            assert_eq!(
                router_lines(&fixture, "nvox sip line-1 blacklist")?,
                [line_of(FilterList::Blacklist, &kept)],
                "{firmware:?} without {gone}"
            );
        }
        drop(changes);
        fixture.shutdown().await?;
    }
    Ok(())
}

/// The switches of a line are read as the line's own: each list is enabled by its own option, and
/// the whitelist's phone book switch is a third one.
#[tokio::test]
async fn each_switch_is_read_from_its_own_option() -> TestResult {
    for firmware in PROFILES {
        let fixture = blocking(firmware, FaultInjection::default(), &[]).await?;
        seed(
            &fixture,
            &[
                "nvox sip line-1 enable-blacklist",
                "nvox sip line-1 enable-whitelist-phonebook",
                "nvox sip line-2 enable-whitelist",
            ],
        );

        let filters = nvox::read_call_filters(fixture.context()).await?;

        let switches = |id: &str| {
            filters.iter().find(|line| line.line == id).map(|line| {
                (
                    line.blacklist.enabled,
                    line.whitelist.enabled,
                    line.whitelist_phonebook,
                )
            })
        };
        assert_eq!(
            switches("line-1"),
            Some((true, false, true)),
            "{firmware:?}"
        );
        assert_eq!(
            switches("line-2"),
            Some((false, true, false)),
            "{firmware:?}"
        );
        fixture.shutdown().await?;
    }
    Ok(())
}
