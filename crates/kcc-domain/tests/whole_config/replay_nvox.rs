//! (B) Telephony: the options of each SIP line, phone port and the shared settings, the removal
//! of each SIP line, a synthetic line, a credential and the clear of the call history.
//!
//! They are replayed on the lines and ports of the configuration and on one synthetic SIP line.

use std::process;

use kcc_domain::{
    DomainId,
    nvox::{
        self,
        call_filter::{EntryChange, FilterList, Number},
        setting::Change,
        sip_add::LineSpec,
    },
};
use secrecy::SecretString;
use serde_json::Value;

use crate::{
    capture::TestResult,
    outcome,
    replay_net::applied,
    replay_ops::{Outcomes, Replayed, keys},
    support::Fixture,
};

/// The `nvox` operations: an option of each SIP line and phone port, the shared settings, the
/// removal of each line, a synthetic line addition and the clear of the call history.
pub(crate) async fn replay(fixture: &Fixture, rc: &Value, out: &mut Outcomes) -> TestResult {
    let router = fixture.context();
    let domain = DomainId::Nvox;
    let set = |value: &str| Change::Set(vec![value.to_owned()]);
    for id in keys(rc, "/nvox/sip") {
        let disabled = rc
            .pointer(&format!("/nvox/sip/{id}/disable"))
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let switch = if disabled {
            Change::Reset
        } else {
            Change::Set(Vec::new())
        };
        let plans = [
            nvox::plan_option(router, "sip.priority", Some(&id), &set("97")).await,
            nvox::plan_option(router, "sip.disable", Some(&id), &switch).await,
            nvox::plan_option(router, "sip.login", Some(&id), &Change::Reset).await,
        ];
        for plan in plans {
            out.push(Replayed::new(
                domain,
                "option",
                applied_plan(fixture, plan).await?,
            ));
        }
    }
    for id in keys(rc, "/nvox/fxs/port") {
        let plan = nvox::plan_option(router, "fxs-port.impedance", Some(&id), &set("300")).await;
        out.push(Replayed::new(
            domain,
            "option",
            applied_plan(fixture, plan).await?,
        ));
    }
    let shared = [
        nvox::plan_option(router, "sip-common.udp-port", None, &set("5062")).await,
        nvox::plan_option(router, "station.call-history.length", None, &set("40")).await,
    ];
    for plan in shared {
        out.push(Replayed::new(
            domain,
            "option",
            applied_plan(fixture, plan).await?,
        ));
    }
    let credential = Change::SetSecret(SecretString::from(format!("pw-{}", process::id())));
    let first = keys(rc, "/nvox/sip").into_iter().next();
    let secret = nvox::plan_option(router, "sip.password", first.as_deref(), &credential).await;
    out.push(Replayed::new(
        domain,
        "option",
        applied_plan(fixture, secret).await?,
    ));
    if let Some(id) = &first {
        filter_entries(fixture, id, out).await?;
    }
    for id in keys(rc, "/nvox/sip") {
        let removal = nvox::plan_line_remove(router, &id).await;
        out.push(Replayed::new(
            domain,
            "line_remove",
            applied_plan(fixture, removal).await?,
        ));
    }
    // A line addition is two changes and a static replay cannot follow them: it is planned.
    let line = LineSpec::new(
        "line-31".to_owned(),
        "user-31".to_owned(),
        SecretString::from(format!("pw-{}", process::id())),
        "sip-31.example.invalid".to_owned(),
    );
    let addition = nvox::plan_line_add(router, &line).await.map(drop);
    let planned = match addition {
        Ok(()) => outcome::Outcome::Planned,
        Err(error) => outcome::of::<()>(&Err(error)),
    };
    out.push(Replayed::new(domain, "line_add", planned));
    let clear = nvox::plan_history_clear(router);
    out.push(Replayed::new(
        domain,
        "history_clear",
        applied_plan(fixture, clear).await?,
    ));
    Ok(())
}

/// A number added to, edited in and removed from a blocked list of the line `line`, built at run
/// time. The replay router applies nothing, so it lists no number to edit or remove.
async fn filter_entries(fixture: &Fixture, line: &str, out: &mut Outcomes) -> TestResult {
    let number = |index: u32| format!("+{}", 700_000_000_u32.saturating_add(index));
    let router = fixture.context();
    let list = FilterList::Blacklist;
    for (op, change) in [
        ("filter_add", EntryChange::Add(Number::parse(&number(3))?)),
        (
            "filter_edit",
            EntryChange::Replace {
                from: Number::parse(&number(2))?,
                to: Number::parse(&number(4))?,
            },
        ),
        (
            "filter_remove",
            EntryChange::Remove(Number::parse(&number(1))?),
        ),
    ] {
        let plan = nvox::plan_filter_entry(router, line, list, &change).await;
        out.push(Replayed::new(
            DomainId::Nvox,
            op,
            applied_plan(fixture, plan).await?,
        ));
    }
    Ok(())
}

/// The outcome of applying `planned` in a change set of its own.
async fn applied_plan(
    fixture: &Fixture,
    planned: kcc_domain::Result<kcc_domain::ChangeOp>,
) -> TestResult<outcome::Outcome> {
    applied(fixture, planned, async |changes, _context, plan| {
        nvox::apply(changes, plan).await
    })
    .await
}
