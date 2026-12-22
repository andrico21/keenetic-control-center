//! What the call filter planner refuses before it sends anything.

#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    clippy::tests_outside_test_module,
    reason = "integration tests use assertions and a boxed error result"
)]

use kcc_domain::{
    DomainError,
    nvox::{
        self,
        call_filter::{EntryChange, FilterList, Number},
    },
};
use kcc_testkit::FaultInjection;

use crate::{
    blocking, number,
    nvox_support::{seed, seeded, sent},
    parsed,
    support::{PROFILES, TestResult},
};

/// A number is digits with one leading `+`, at most 32 characters: anything else is refused
/// before a request exists, and the refusal never carries the text.
#[tokio::test]
async fn a_number_outside_the_grammar_is_refused_without_a_request() -> TestResult {
    let hostile = [
        "",
        "+",
        "12 34",
        "12|34",
        "12;system reboot",
        "12\n34",
        "12\u{7}",
        "+12+34",
        "12-34",
        "1x2",
        "\u{663}\u{664}",
        &"7".repeat(33),
    ];
    for text in hostile {
        let refused = Number::parse(text);
        assert!(
            matches!(&refused, Err(DomainError::Validation { issues: _ })),
            "{text:?}: {refused:?}"
        );
        let shown = format!("{refused:?}");
        assert!(text.is_empty() || !shown.contains(text), "{shown}");
    }
    for allowed in ["0", "+1", "0123", &format!("+{}", "9".repeat(31))] {
        assert!(Number::parse(allowed).is_ok(), "{allowed}");
    }
    Ok(())
}

/// What the planner refuses, it refuses before it sends.
///
/// A line the router does not list with that exact spelling (a case variant, a number), an entry
/// that is there, one that is not, and an edit to a number the list holds.
#[tokio::test]
async fn the_planner_refuses_before_it_sends() -> TestResult {
    let listed: Vec<String> = (1..=3).map(number).collect();
    let fixture = blocking(PROFILES[1], FaultInjection::default(), &listed).await?;
    let ctx = fixture.context();
    let plan = async |line: &str, change: EntryChange| {
        nvox::plan_filter_entry(ctx, line, FilterList::Blacklist, &change).await
    };

    for line in ["LINE-1", "Line-1", "1", "line-9", ""] {
        let refused = plan(line, EntryChange::Add(parsed(&number(8))?)).await;
        assert!(
            matches!(
                refused,
                Err(DomainError::ItemAbsent | DomainError::Validation { issues: _ })
            ),
            "{line:?}: {refused:?}"
        );
    }
    let twice = plan("line-1", EntryChange::Add(parsed(&number(2))?)).await;
    assert!(matches!(twice, Err(DomainError::ItemExists)), "{twice:?}");
    let absent = plan("line-1", EntryChange::Remove(parsed(&number(8))?)).await;
    assert!(matches!(absent, Err(DomainError::ItemAbsent)), "{absent:?}");
    let missing = plan(
        "line-1",
        EntryChange::Replace {
            from: parsed(&number(8))?,
            to: parsed(&number(9))?,
        },
    )
    .await;
    assert!(
        matches!(missing, Err(DomainError::ItemAbsent)),
        "{missing:?}"
    );
    let same = plan(
        "line-1",
        EntryChange::Replace {
            from: parsed(&number(1))?,
            to: parsed(&number(2))?,
        },
    )
    .await;
    assert!(matches!(same, Err(DomainError::ItemExists)), "{same:?}");
    assert_eq!(sent(&fixture), Vec::<String>::new());
    fixture.shutdown().await
}

/// A list that would outgrow the 128 bytes the option takes is refused, nothing sent.
#[tokio::test]
async fn a_list_over_the_size_of_the_option_is_refused_before_it_sends() -> TestResult {
    let wide = |tag: u32| format!("+{tag}{}", "9".repeat(30));
    let full: Vec<String> = (1..=3).map(wide).collect();
    let fixture = blocking(PROFILES[1], FaultInjection::default(), &full).await?;

    let refused = nvox::plan_filter_entry(
        fixture.context(),
        "line-1",
        FilterList::Blacklist,
        &EntryChange::Add(parsed(&wide(4))?),
    )
    .await;

    assert!(
        matches!(refused, Err(DomainError::Validation { issues: _ })),
        "{refused:?}"
    );
    assert_eq!(sent(&fixture), Vec::<String>::new());
    fixture.shutdown().await
}

/// A list kcc cannot keep whole is never rewritten from what was read.
///
/// A text longer than the read keeps is refused and nothing is sent; a list of more numbers than a
/// page shows is shown as 64 and, as it outgrows the option, refused too.
#[tokio::test]
async fn a_list_kcc_cannot_keep_whole_is_never_rewritten_short() -> TestResult {
    let too_long = vec!["1234567".to_owned(); 40].join("|");
    let many = "0123456789"
        .chars()
        .cycle()
        .take(125)
        .map(String::from)
        .collect::<Vec<_>>()
        .join("|");
    let fixture = seeded(PROFILES[1], FaultInjection::default()).await?;
    seed(
        &fixture,
        &[
            &format!("nvox sip line-1 blacklist \"{too_long}\""),
            &format!("nvox sip line-2 blacklist \"{many}\""),
        ],
    );
    let ctx = fixture.context();

    let listed = nvox::read_call_filters(ctx).await?;
    let unread = nvox::plan_filter_entry(
        ctx,
        "line-1",
        FilterList::Blacklist,
        &EntryChange::Add(parsed(&number(1))?),
    )
    .await;
    let outgrown = nvox::plan_filter_entry(
        ctx,
        "line-2",
        FilterList::Blacklist,
        &EntryChange::Add(parsed(&number(1))?),
    )
    .await;

    let shown = |line: &str| {
        listed
            .iter()
            .find(|found| found.line == line)
            .map(|found| (found.blacklist.numbers.len(), found.blacklist.unreadable))
    };
    assert_eq!(shown("line-1"), Some((0, true)));
    assert_eq!(shown("line-2"), Some((64, false)));
    for refused in [&unread, &outgrown] {
        assert!(
            matches!(refused, Err(DomainError::Validation { issues: _ })),
            "{refused:?}"
        );
    }
    assert_eq!(sent(&fixture), Vec::<String>::new());
    fixture.shutdown().await
}
