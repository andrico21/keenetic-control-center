//! Registry coverage of the `nvox` writes: each is planned and applied through its real apply
//! path against a router that acknowledges every line and keeps nothing.

use std::process;

use kcc_app::workflow::{ChangeSet, WorkflowError};
use kcc_domain::{
    RouterCtx,
    nvox::{
        self,
        call_filter::{EntryChange, FilterList, Number},
        setting::Change,
        sip_add::LineSpec,
    },
};
use secrecy::SecretString;

use crate::support::{Fixture, TestResult};

/// A number built at run time: no phone number is a literal of the source.
fn number(index: u32) -> String {
    format!("+{}", 700_000_000_u32.saturating_add(index))
}

/// The lines the coverage router holds before the change: a SIP line with an account and a list of
/// two blocked numbers.
pub(super) fn seed(fixture: &Fixture) {
    let listed = format!("nvox sip line-1 blacklist {}|{}", number(1), number(2));
    for line in [
        "nvox sip line-1 login user-1",
        "nvox sip line-1 domain sip-1.example.invalid",
        listed.as_str(),
    ] {
        assert!(fixture.handle().configure(line), "{line}");
    }
}

/// Exercises `op` through its real apply path.
pub(super) async fn write(changes: &mut ChangeSet, router: &RouterCtx, op: &str) -> TestResult {
    if op == "line_add" {
        let spec = LineSpec::new(
            "line-67".to_owned(),
            "user-67".to_owned(),
            SecretString::from(format!("pw-{}", process::id())),
            "sip-67.example.invalid".to_owned(),
        );
        let outcome = nvox::apply_line_add(changes, router, &spec).await;
        assert!(
            outcome.is_err(),
            "line addition no-op escaped verification: {outcome:?}"
        );
        return Ok(());
    }
    let plan = match op {
        "option" => {
            nvox::plan_option(
                router,
                "sip.login",
                Some("line-1"),
                &Change::Set(vec!["user-67".to_owned()]),
            )
            .await?
        }
        "line_remove" => nvox::plan_line_remove(router, "line-1").await?,
        "filter_add" | "filter_remove" | "filter_edit" => {
            let change = match op {
                "filter_add" => EntryChange::Add(Number::parse(&number(3))?),
                "filter_remove" => EntryChange::Remove(Number::parse(&number(1))?),
                _ => EntryChange::Replace {
                    from: Number::parse(&number(2))?,
                    to: Number::parse(&number(4))?,
                },
            };
            nvox::plan_filter_entry(router, "line-1", FilterList::Blacklist, &change).await?
        }
        _ => return Err("uncovered nvox operation".into()),
    };
    let outcome = nvox::apply(changes, &plan).await;
    assert!(
        matches!(outcome, Err(WorkflowError::VerificationFailed { field: _ })),
        "nvox no-op escaped verification: {op}: {outcome:?}"
    );
    Ok(())
}
