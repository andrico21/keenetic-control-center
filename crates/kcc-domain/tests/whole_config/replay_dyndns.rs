//! The dynamic DNS operations on every profile of the configuration, and the addition
//! planned against it.

use kcc_domain::{
    DomainId,
    dyndns::{
        self,
        create::ProfileSpec,
        plan,
        setting::Setting,
        values::{AccountName, DomainName, Interval, ProfileName, UpdateUrl},
    },
};
use secrecy::SecretString;
use serde_json::Value;

use crate::{
    capture::TestResult,
    outcome::{self, Outcome},
    replay_ops::{Outcomes, Replayed, go, keys},
    support::Fixture,
};

/// Every dynamic DNS operation on every profile of `rc` a name of kcc can address, and the
/// addition of a profile planned: its lines are sent one at a time, which a static replay
/// cannot follow.
pub(crate) async fn replay(fixture: &Fixture, rc: &Value, out: &mut Outcomes) -> TestResult {
    let router = fixture.context();
    let domain = DomainId::Dyndns;
    let host = DomainName::parse("host-31.example.invalid").ok_or("a domain name")?;
    for text in keys(rc, "/dyndns/profile") {
        let Some(name) = ProfileName::parse(&text) else {
            continue;
        };
        let settings = [
            ("service", Setting::Service("noip".to_owned())),
            ("domain", Setting::Domain(host.clone())),
            (
                "username",
                Setting::Username(AccountName::parse("user-31").ok_or("an account name")?),
            ),
            (
                "password",
                Setting::Password(SecretString::from("pw-31-pw-31".to_owned())),
            ),
            (
                "url",
                Setting::Url(
                    UpdateUrl::parse("https://dyn.example.invalid/update").ok_or("a URL")?,
                ),
            ),
            ("send_address", Setting::SendAddress),
            (
                "update_interval",
                Setting::UpdateInterval(Interval::new(0, 0, 30, 0).ok_or("an interval")?),
            ),
        ];
        for (op, setting) in settings {
            let planned = plan::plan_set(router, &name, &setting).await;
            go(
                fixture,
                out,
                (domain, op),
                planned.map(|operation| dyndns::change_request(&operation)),
            )
            .await?;
        }
        let removal = plan::plan_remove(router, &name).await;
        go(
            fixture,
            out,
            (domain, "remove"),
            removal.map(|operation| dyndns::change_request(&operation)),
        )
        .await?;
    }
    let spec = ProfileSpec::new(
        ProfileName::parse("profile-31").ok_or("a profile name")?,
        "noip".to_owned(),
        host,
    );
    let planned = match dyndns::plan_create(router, &spec).await {
        Ok(_operation) => Outcome::Planned,
        Err(error) => outcome::of::<()>(&Err(error)),
    };
    out.push(Replayed::new(domain, "create", planned));
    Ok(())
}
