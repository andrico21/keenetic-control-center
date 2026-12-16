//! The validation of a rule's fields: every bound and every hostile text is refused before
//! the planner reads or sends anything.

use kcc_domain::{
    DomainError,
    monitor::{
        plan,
        spec::{MAX_BUFFER_KB, MAX_CAPTURE_KB, MAX_TIMEOUT_MS, RawRule, RuleSpec},
    },
};

use crate::{
    helpers::{bounded, name},
    support::{Fixture, PROFILES, TestResult},
};

/// A field outside its bound is a typed refusal, whichever field it is.
#[test]
fn a_field_outside_its_bound_is_refused() {
    let over_buffer = (MAX_BUFFER_KB + 1).to_string();
    let over_capture = (MAX_CAPTURE_KB + 1).to_string();
    let over_timeout = (MAX_TIMEOUT_MS + 1).to_string();
    let refused = [
        RawRule {
            buffer_kb: Some("0"),
            ..RawRule::default()
        },
        RawRule {
            buffer_kb: Some(&over_buffer),
            ..RawRule::default()
        },
        RawRule {
            capture_kb: Some(&over_capture),
            ..RawRule::default()
        },
        RawRule {
            timeout_ms: Some("0"),
            ..RawRule::default()
        },
        RawRule {
            timeout_ms: Some(&over_timeout),
            ..RawRule::default()
        },
        RawRule {
            frame_bytes: Some("63"),
            ..RawRule::default()
        },
        RawRule {
            frame_bytes: Some("65536"),
            ..RawRule::default()
        },
        RawRule {
            buffer_kb: Some("-4"),
            ..RawRule::default()
        },
        RawRule {
            buffer_kb: Some("4k"),
            ..RawRule::default()
        },
        RawRule {
            direction: Some("sideways"),
            ..RawRule::default()
        },
        RawRule::default(),
    ];
    for raw in refused {
        let outcome = RuleSpec::parse(&raw);
        assert!(
            matches!(outcome, Err(DomainError::Validation { issues: _ })),
            "{raw:?}: {outcome:?}"
        );
    }
}

/// A filter with a character that could end the word or start another command is refused.
#[test]
fn a_filter_that_could_carry_a_second_command_is_refused() {
    for hostile in [
        "tcp\nreset",
        "tcp; reset",
        "tcp \"x",
        "tcp\\x",
        "tcp\tport",
        "\u{fc}",
    ] {
        let outcome = RuleSpec::parse(&RawRule {
            filter: Some(hostile),
            ..RawRule::default()
        });
        assert!(
            matches!(outcome, Err(DomainError::Validation { issues: _ })),
            "{hostile:?}"
        );
    }
}

/// A filter of blanks only would replace a real filter with an empty one: it is refused, as
/// is a filter over the longest the router's command takes, while the longest itself is kept.
#[test]
fn a_blank_or_overlong_filter_is_refused() -> TestResult {
    let longest = "a".repeat(200);
    let overlong = "a".repeat(201);
    for refused in ["", "   ", " \t", overlong.as_str()] {
        let outcome = RuleSpec::parse(&RawRule {
            filter: Some(refused),
            ..RawRule::default()
        });
        assert!(
            matches!(outcome, Err(DomainError::Validation { issues: _ })),
            "{} bytes: {outcome:?}",
            refused.len()
        );
    }
    drop(RuleSpec::parse(&RawRule {
        filter: Some(&longest),
        ..RawRule::default()
    })?);
    Ok(())
}

/// The directions are matched in any letter case, as the catalog matches a keyword.
#[test]
fn a_direction_is_matched_in_any_letter_case() -> TestResult {
    for word in ["IN", "Out", "BOTH"] {
        drop(RuleSpec::parse(&RawRule {
            direction: Some(word),
            ..RawRule::default()
        })?);
    }
    Ok(())
}

/// A refused field never reaches the router: the plan of a rule is built from a validated
/// spec only, so an invalid text makes no request at all.
#[tokio::test]
async fn a_refused_rule_sends_nothing() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn(firmware).await?;
        let outcome = RuleSpec::parse(&RawRule {
            timeout_ms: Some("0"),
            ..RawRule::default()
        });
        assert!(matches!(
            outcome,
            Err(DomainError::Validation { issues: _ })
        ));
        let accepted = bounded("1000", "1500")?;
        let _planned = plan::plan_set(fixture.context(), &name("Bridge0")?, &accepted).await;
        assert_eq!(
            fixture.commands_sent(),
            Vec::<String>::new(),
            "{firmware:?}: a plan sends no line"
        );
        fixture.shutdown().await?;
    }
    Ok(())
}
