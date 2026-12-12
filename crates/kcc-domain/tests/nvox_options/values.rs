//! What an option takes: bounds, plain words, an item's exact spelling, a keyword's catalog
//! spelling, quoted text, list rows and the switches the catalog cannot switch off.

use kcc_domain::{
    DomainError,
    nvox::{self, setting::Change, spec},
};
use kcc_testkit::FaultInjection;

use crate::{
    nvox_support::{held, run, seeded, sent},
    support::{PROFILES, TestResult},
};

/// A bad value is refused before anything is sent.
///
/// A value outside its bounds, a word that is not one plain CLI word, text with a control
/// character, the wrong number of values and an option nobody knows are refused before any
/// request: the router receives no line.
#[tokio::test]
async fn a_bad_value_is_refused_before_anything_is_sent() -> TestResult {
    for firmware in PROFILES {
        let fixture = seeded(firmware, FaultInjection::default()).await?;
        let router = fixture.context();
        let set =
            |values: &[&str]| Change::Set(values.iter().map(|word| (*word).to_owned()).collect());
        let long = "x".repeat(300);
        let cases = [
            ("sip-common.udp-port", None, set(&["0"])),
            ("sip-common.udp-port", None, set(&["65536"])),
            ("sip-common.udp-port", None, set(&["12ab"])),
            ("sip-common.udp-port", None, set(&["-1"])),
            ("sip-common.udp-port", None, set(&[])),
            ("sip-common.udp-port", None, set(&["5060", "5061"])),
            (
                "sip-common.stun-server",
                None,
                set(&["stun.example.invalid; reboot"]),
            ),
            ("sip-common.stun-server", None, set(&["two words"])),
            ("sip-common.stun-server", None, set(&["a|b"])),
            ("sip.login", Some("line-1"), set(&["user\"1"])),
            ("sip.login", Some("line-1"), set(&[long.as_str()])),
            ("sip.display-name", Some("line-1"), set(&["a\nreboot"])),
            ("sip.display-name", Some("line-1"), set(&[""])),
            ("sip.transport", Some("line-1"), set(&["carrier-pigeon"])),
            ("sip.disable", Some("line-1"), set(&["on"])),
            ("sip.nothing", Some("line-1"), set(&["1"])),
            ("sip.login", None, set(&["user-1"])),
            ("sip-common.udp-port", Some("line-1"), set(&["5060"])),
        ];
        for (key, item, change) in &cases {
            let outcome = nvox::plan_option(router, key, *item, change).await;
            assert!(
                outcome.is_err(),
                "{firmware:?} {key} {change:?}: {outcome:?}"
            );
        }
        assert_eq!(sent(&fixture), Vec::<String>::new(), "{firmware:?}");
        fixture.shutdown().await?;
    }
    Ok(())
}

/// An item is named by the spelling the router lists: another letter case, another spelling of
/// the id and an item the router lacks are refused as absent, and the line carries the listed
/// row's id.
#[tokio::test]
async fn an_item_is_named_by_its_exact_listed_spelling() -> TestResult {
    for firmware in PROFILES {
        let fixture = seeded(firmware, FaultInjection::default()).await?;
        let router = fixture.context();
        let set = Change::Set(vec!["user-9".to_owned()]);
        for typed in ["LINE-1", "Line-1", "line-9", "line-1 ", "1"] {
            let outcome = nvox::plan_option(router, "sip.login", Some(typed), &set).await;
            assert!(
                matches!(outcome, Err(DomainError::ItemAbsent)),
                "{firmware:?} {typed}: {outcome:?}"
            );
        }
        let plan = nvox::plan_option(router, "sip.login", Some("line-2"), &set).await?;
        let mut changes = fixture.changes().await?;
        run(&mut changes, &plan).await?;

        assert_eq!(
            sent(&fixture),
            ["nvox sip line-2 login user-9"],
            "{firmware:?}"
        );
        assert_eq!(
            held(&fixture, "nvox sip line-1")?.len(),
            3,
            "the other line is as it was"
        );
        drop(changes);
        fixture.shutdown().await?;
    }
    Ok(())
}

/// The catalog matches a keyword in any letter case and the router prints one spelling: the line
/// carries the catalog's spelling, so the read-back finds it.
#[tokio::test]
async fn a_keyword_is_spelled_as_the_catalog_spells_it() -> TestResult {
    for firmware in PROFILES {
        let fixture = seeded(firmware, FaultInjection::default()).await?;
        let plan = nvox::plan_option(
            fixture.context(),
            "sip.transport",
            Some("line-1"),
            &Change::Set(vec!["TCP".to_owned()]),
        )
        .await?;
        let mut changes = fixture.changes().await?;
        run(&mut changes, &plan).await?;

        assert_eq!(
            sent(&fixture),
            ["nvox sip line-1 transport tcp"],
            "{firmware:?}"
        );
        drop(changes);
        fixture.shutdown().await?;
    }
    Ok(())
}

/// Free text is sent as one quoted word and read back as the same words.
#[tokio::test]
async fn text_with_a_space_is_one_quoted_word() -> TestResult {
    for firmware in PROFILES {
        let fixture = seeded(firmware, FaultInjection::default()).await?;
        let plan = nvox::plan_option(
            fixture.context(),
            "sip.display-name",
            Some("line-2"),
            &Change::Set(vec!["Alice Smith".to_owned()]),
        )
        .await?;
        let mut changes = fixture.changes().await?;
        run(&mut changes, &plan).await?;

        assert_eq!(
            sent(&fixture),
            ["nvox sip line-2 display-name \"Alice Smith\""],
            "{firmware:?}"
        );
        drop(changes);
        fixture.shutdown().await?;
    }
    Ok(())
}

/// A switch the catalog gives no `no` form could be set and never unset: it is not offered, and
/// neither a set nor a reset is sent. A value option of the same command family is.
#[tokio::test]
async fn a_switch_without_a_no_form_is_not_offered() -> TestResult {
    let fixture = seeded(PROFILES[1], FaultInjection::default()).await?;
    let router = fixture.context();
    for key in [
        "dect-base.encryption",
        "fxs-port.disable",
        "dect-handset.deny-pickup",
    ] {
        let item = spec::find(key).ok_or("an option of the table")?;
        let id = item.scope.is_item().then_some(if key.starts_with("fxs") {
            "1"
        } else {
            "0000000001"
        });
        let set = nvox::plan_option(router, key, id, &Change::Set(Vec::new())).await;
        let reset = nvox::plan_option(router, key, id, &Change::Reset).await;
        assert!(!item.can_set(&router.catalog), "{key}");
        assert!(
            matches!(set, Err(DomainError::Validation { issues: _ })),
            "{key}: {set:?}"
        );
        assert!(
            matches!(reset, Err(DomainError::Validation { issues: _ })),
            "{key}: {reset:?}"
        );
    }
    assert_eq!(sent(&fixture), Vec::<String>::new());
    fixture.shutdown().await?;
    Ok(())
}

/// A list option adds a row per value and keeps the rows it has; a reset takes every row away,
/// and a reset with none is refused as absent.
#[tokio::test]
async fn a_list_option_adds_rows_and_a_reset_takes_them_all_away() -> TestResult {
    for firmware in PROFILES {
        let fixture = seeded(firmware, FaultInjection::default()).await?;
        let router = fixture.context();
        let none = nvox::plan_option(router, "sip.codec", Some("line-1"), &Change::Reset).await;
        let mut changes = fixture.changes().await?;
        for codec in ["g711a", "g722"] {
            let plan = nvox::plan_option(
                router,
                "sip.codec",
                Some("line-1"),
                &Change::Set(vec![codec.to_owned()]),
            )
            .await?;
            run(&mut changes, &plan).await?;
        }
        let twice = nvox::plan_option(
            router,
            "sip.codec",
            Some("line-1"),
            &Change::Set(vec!["G722".to_owned()]),
        )
        .await;
        let reset = nvox::plan_option(router, "sip.codec", Some("line-1"), &Change::Reset).await?;
        let kept = held(&fixture, "nvox sip line-1 codec")?;
        run(&mut changes, &reset).await?;

        assert!(matches!(none, Err(DomainError::ItemAbsent)), "{none:?}");
        assert_eq!(
            kept,
            ["nvox sip line-1 codec g711a", "nvox sip line-1 codec g722"],
            "{firmware:?}"
        );
        assert!(matches!(twice, Err(DomainError::ItemExists)), "{twice:?}");
        assert_eq!(
            held(&fixture, "nvox sip line-1 codec")?,
            Vec::<String>::new()
        );
        assert_eq!(held(&fixture, "nvox sip line-1 login")?.len(), 1);
        drop(changes);
        fixture.shutdown().await?;
    }
    Ok(())
}

/// Free text takes at most the bytes its option names: 64 bytes are planned, 65 are refused and
/// nothing is sent.
#[tokio::test]
async fn free_text_is_bounded_by_the_bytes_the_option_names() -> TestResult {
    for firmware in PROFILES {
        let fixture = seeded(firmware, FaultInjection::default()).await?;
        let router = fixture.context();
        let set = |len: usize| Change::Set(vec!["x".repeat(len)]);

        let fits = nvox::plan_option(router, "sip.display-name", Some("line-1"), &set(64)).await;
        let over = nvox::plan_option(router, "sip.display-name", Some("line-1"), &set(65)).await;

        assert!(fits.is_ok(), "{firmware:?}: {fits:?}");
        assert!(over.is_err(), "{firmware:?}: {over:?}");
        assert_eq!(sent(&fixture), Vec::<String>::new(), "{firmware:?}");
        fixture.shutdown().await?;
    }
    Ok(())
}
