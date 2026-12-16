//! Registry coverage of the dynamic DNS, wireless access list and packet capture writes: a
//! router that acknowledges a line and applies nothing never passes the read-back.

use kcc_app::workflow::{ChangeSet, WorkflowError};
use kcc_domain::{
    DomainId,
    dyndns::{
        self,
        add::AddError,
        create::ProfileSpec,
        plan,
        setting::Setting,
        values::{AccountName, DomainName, Interval, ProfileName, UpdateUrl},
    },
    monitor::{
        self,
        spec::{RawRule, RuleSpec},
    },
    verification,
    wifi::{
        acl::{AclAddress, AclType},
        acl_plan,
    },
};
use secrecy::SecretString;

use crate::support::{Fixture, TestResult};

/// Whether `result` is a read-back that does not show the change.
fn not_shown<T>(result: &Result<T, WorkflowError>) -> bool {
    matches!(result, Err(WorkflowError::VerificationFailed { field: _ }))
}

/// Gives the router the profile and the lists the writes of `domain` act on; the change set
/// must not exist yet, or its conflict check would refuse every write.
///
/// # Panics
///
/// Panics when the fake router refuses a line.
pub(super) fn prepare(fixture: &Fixture, domain: DomainId) {
    let lines: &[&str] = if domain == DomainId::Dyndns {
        &["dyndns profile coverage67 domain coverage.invalid"]
    } else if domain == DomainId::Monitor {
        &["monitor capture interface Bridge0 timeout 5000"]
    } else if domain == DomainId::Wifi {
        &[
            "interface WifiMaster0/AccessPoint0 mac access-list type deny",
            "interface WifiMaster0/AccessPoint0 mac access-list address 02:00:00:00:67:01",
        ]
    } else {
        &[]
    };
    for line in lines {
        assert!(fixture.handle().configure(line), "{line}");
    }
}

/// Drives the write `op` of `domain`, one of the domains of this file, against a router that
/// applies nothing.
///
/// # Panics
///
/// Panics when the write escapes the read-back.
pub(super) async fn write(
    fixture: &Fixture,
    changes: &mut ChangeSet,
    domain: DomainId,
    op: &str,
) -> TestResult {
    if domain == DomainId::Dyndns {
        dyndns_write(fixture, changes, op).await
    } else if domain == DomainId::Monitor {
        monitor_write(fixture, changes, op).await
    } else if domain == DomainId::Wifi {
        acl_write(fixture, changes, op).await
    } else {
        Err("not a domain of the leaf writes".into())
    }
}

/// Drives the dynamic DNS write `op` against a router that applies nothing.
///
/// # Panics
///
/// Panics when the write escapes the read-back.
pub(super) async fn dyndns_write(
    fixture: &Fixture,
    changes: &mut ChangeSet,
    op: &str,
) -> TestResult {
    let router = fixture.context();
    let name = ProfileName::parse("coverage67").ok_or("a profile name")?;
    let host = DomainName::parse("other.invalid").ok_or("a domain name")?;
    if op == "create" {
        let spec = ProfileSpec::new(
            ProfileName::parse("coverage68").ok_or("a profile name")?,
            "noip".to_owned(),
            host,
        );
        let result = dyndns::apply_create(changes, router, &spec).await;
        assert!(
            matches!(
                &result,
                Err(AddError::NotCreated { source })
                    if matches!(**source, WorkflowError::VerificationFailed { field: _ })
            ),
            "a no-op addition escaped verification: {result:?}"
        );
        return Ok(());
    }
    let operation = match op {
        "remove" => plan::plan_remove(router, &name).await?,
        "service" => plan::plan_set(router, &name, &Setting::Service("noip".to_owned())).await?,
        "domain" => plan::plan_set(router, &name, &Setting::Domain(host)).await?,
        "username" => {
            let user = AccountName::parse("user-67").ok_or("an account name")?;
            plan::plan_set(router, &name, &Setting::Username(user)).await?
        }
        "password" => {
            let secret = Setting::Password(SecretString::from("pw-67-pw-67".to_owned()));
            plan::plan_set(router, &name, &secret).await?
        }
        "url" => {
            let url = UpdateUrl::parse("https://dyn.invalid/update").ok_or("a URL")?;
            plan::plan_set(router, &name, &Setting::Url(url)).await?
        }
        "send_address" => plan::plan_set(router, &name, &Setting::SendAddress).await?,
        "update_interval" => {
            let every = Interval::new(0, 0, 30, 0).ok_or("an interval")?;
            plan::plan_set(router, &name, &Setting::UpdateInterval(every)).await?
        }
        _ => return Err("uncovered dynamic DNS operation".into()),
    };
    assert!(
        !operation.verify.is_empty(),
        "the plan of {op} has no read-back"
    );
    let result = changes.apply_cli(dyndns::change_request(&operation)).await;
    assert!(not_shown(&result), "a no-op {op} escaped verification");
    Ok(())
}

/// Drives the access list write `op` against a router that applies nothing.
///
/// # Panics
///
/// Panics when the write escapes the read-back.
pub(super) async fn acl_write(fixture: &Fixture, changes: &mut ChangeSet, op: &str) -> TestResult {
    let router = fixture.context();
    let name = "WifiMaster0/AccessPoint0".parse()?;
    let operation = match op {
        "acl_type" => acl_plan::plan_acl_type(router, &name, AclType::Permit).await?,
        "acl_address" => {
            let address = AclAddress::parse("02:00:00:00:67:02").ok_or("an address")?;
            acl_plan::plan_acl_add(router, &name, &address).await?
        }
        "acl_clear" => acl_plan::plan_acl_clear(router, &name).await?,
        _ => return Err("uncovered access list operation".into()),
    };
    assert!(
        !operation.verify.is_empty(),
        "the plan of {op} has no read-back"
    );
    let result = changes
        .apply_cli(acl_plan::acl_change_request(&name, &operation))
        .await;
    assert!(not_shown(&result), "a no-op {op} escaped verification");
    Ok(())
}

/// Drives the capture or cable-test write `op` against a router that applies nothing: a plan
/// with a read-back never passes it, and the cable test, which keeps no state, is a documented
/// action without one.
///
/// # Panics
///
/// Panics when the write escapes the read-back.
pub(super) async fn monitor_write(
    fixture: &Fixture,
    changes: &mut ChangeSet,
    op: &str,
) -> TestResult {
    let router = fixture.context();
    let name = "Bridge0".parse()?;
    let operation = match op {
        "rule" => {
            let spec = RuleSpec::parse(&RawRule {
                timeout_ms: Some("9000"),
                ..RawRule::default()
            })?;
            monitor::plan::plan_set(router, &name, &spec).await?
        }
        "start" => monitor::plan::plan_start(router, &name).await?,
        "reset" => monitor::plan::plan_reset(router, &name).await?,
        "cable_test" => {
            let port = "GigabitEthernet0/1".parse()?;
            let planned = monitor::plan::plan_cable_test(router, &port).await?;
            let path = planned
                .requests
                .first()
                .map(|request| request.path.as_str());
            assert!(
                path.and_then(verification::action_without_state).is_some(),
                "a cable test keeps no state and must be a documented action"
            );
            return Ok(());
        }
        _ => return Err("uncovered capture operation".into()),
    };
    assert!(
        !operation.verify.is_empty(),
        "the plan of {op} has no read-back"
    );
    let result = changes
        .apply_cli(monitor::change_request(&operation, name.as_str()))
        .await;
    assert!(not_shown(&result), "a no-op {op} escaped verification");
    Ok(())
}
