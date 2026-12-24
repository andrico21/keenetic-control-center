//! (B) Router users, services, schedules and DNS, replayed on the items of the
//! configuration and on one synthetic item of each kind.

use kcc_domain::{
    DomainId,
    router_users::{self, protection::OwnLogins},
    schedules, services,
};
use kcc_testkit::DEFAULT_LOGIN;
use serde_json::Value;

use crate::{
    capture::TestResult,
    replay_ops::{Outcomes, Replayed, keys, rows, send, text},
    support::Fixture,
};

/// Every router user operation on every user of `rc`; kcc's own login stays protected.
async fn users(fixture: &Fixture, rc: &Value, out: &mut Outcomes) -> TestResult {
    let router = fixture.context();
    let domain = DomainId::RouterUsers;
    let own = OwnLogins::new(DEFAULT_LOGIN, None)?;
    let created = router_users::plan_create(router, "user-31", &["cli"])
        .and_then(|op| router_users::change_request(&op));
    out.push(Replayed::new(
        domain,
        "create",
        send(fixture, created).await?,
    ));
    for name in keys(rc, "/user") {
        let tagged = router_users::plan_tag(router, &name, &own, ("http", true))
            .and_then(|op| router_users::change_request(&op));
        out.push(Replayed::new(
            domain,
            "set_tag",
            send(fixture, tagged).await?,
        ));
        let password =
            router_users::plan_password(router, &name, &own, format!("pw-{}", 31_u8).into())
                .and_then(|op| router_users::change_request(&op));
        out.push(Replayed::new(
            domain,
            "set_password",
            send(fixture, password).await?,
        ));
        let deleted = router_users::plan_delete(router, &name, &own)
            .and_then(|op| router_users::change_request(&op));
        out.push(Replayed::new(
            domain,
            "delete",
            send(fixture, deleted).await?,
        ));
    }
    Ok(())
}

/// Every service of `rc` set to the state it has.
async fn services_ops(fixture: &Fixture, rc: &Value, out: &mut Outcomes) -> TestResult {
    let router = fixture.context();
    for (name, state) in rc
        .pointer("/service")
        .and_then(Value::as_object)
        .into_iter()
        .flatten()
    {
        let enabled = state.as_bool().unwrap_or(true);
        let planned = services::plan_service(router, name, enabled)
            .and_then(|op| services::change_request(&op));
        out.push(Replayed::new(
            DomainId::Services,
            "set_service",
            send(fixture, planned).await?,
        ));
    }
    Ok(())
}

/// A synthetic schedule, and a description on every schedule of `rc`.
async fn schedules_ops(fixture: &Fixture, rc: &Value, out: &mut Outcomes) -> TestResult {
    let router = fixture.context();
    let domain = DomainId::Schedules;
    let created =
        schedules::plan_create(router, "schedule-31").and_then(|op| schedules::change_request(&op));
    out.push(Replayed::new(
        domain,
        "create",
        send(fixture, created).await?,
    ));
    for name in keys(rc, "/schedule") {
        let described = schedules::plan_description(router, &name, "text-31")
            .and_then(|op| schedules::change_request(&op));
        out.push(Replayed::new(
            domain,
            "description",
            send(fixture, described).await?,
        ));
        let whole = schedules::plan_remove(router, &name)
            .await
            .and_then(|op| schedules::change_request(&op));
        out.push(Replayed::new(domain, "create", send(fixture, whole).await?));
        for row in rows(rc, &format!("/schedule/{name}/action")) {
            let number = |member: &str| {
                let found = text(row, member)?;
                found.parse().ok()
            };
            let kind = match text(row, "action").as_deref() {
                Some("stop") => schedules::ScheduleAction::Stop,
                Some(_) | None => schedules::ScheduleAction::Start,
            };
            let held = schedules::ActionTime::new(
                kind,
                number("min").unwrap_or_default(),
                number("hour").unwrap_or_default(),
                text(row, "dow").ok_or("a day list")?.parse()?,
            );
            let removed = schedules::plan_remove_action(router, &name, &held)
                .await
                .and_then(|op| schedules::change_request(&op));
            out.push(Replayed::new(
                domain,
                "action",
                send(fixture, removed).await?,
            ));
        }
    }
    Ok(())
}

/// Every administration operation this module drives.
pub(crate) async fn replay(fixture: &Fixture, rc: &Value, out: &mut Outcomes) -> TestResult {
    users(fixture, rc, out).await?;
    services_ops(fixture, rc, out).await?;
    schedules_ops(fixture, rc, out).await
}
