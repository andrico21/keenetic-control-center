//! The wireless access list operations on every segment and access point of the
//! configuration.

use kcc_domain::{
    DomainId,
    wifi::{
        acl::{AclAddress, AclType},
        acl_plan::{
            acl_change_request, plan_acl_add, plan_acl_clear, plan_acl_remove, plan_acl_type,
        },
    },
};
use kcc_rci::ObjectName;
use serde_json::Value;

use crate::{
    capture::TestResult,
    replay_ops::{Outcomes, go, keys},
    support::Fixture,
};

/// The first address of the list of `name` in `rc`, when it has one.
fn listed(rc: &Value, name: &str) -> Option<AclAddress> {
    rc.get("interface")?
        .get(name)?
        .get("mac")?
        .get("access-list")?
        .get("address")?
        .as_array()?
        .first()?
        .as_str()
        .and_then(AclAddress::parse)
}

/// Every access list operation on every segment and access point of `rc`: the type, adding
/// an address, and, where the list holds one, removing it and clearing the list.
pub(crate) async fn replay(fixture: &Fixture, rc: &Value, out: &mut Outcomes) -> TestResult {
    let router = fixture.context();
    let domain = DomainId::Wifi;
    let added = AclAddress::parse("02:00:00:00:31:01").ok_or("a client address")?;
    for text in keys(rc, "/interface")
        .into_iter()
        .filter(|name| name.contains("AccessPoint") || name.starts_with("Bridge"))
    {
        let object: ObjectName = text.parse()?;
        let request = |planned: kcc_domain::Result<kcc_domain::ChangeOp>| {
            planned.map(|operation| acl_change_request(&object, &operation))
        };
        let set = plan_acl_type(router, &object, AclType::Permit).await;
        go(fixture, out, (domain, "acl_type"), request(set)).await?;
        let add = plan_acl_add(router, &object, &added).await;
        go(fixture, out, (domain, "acl_address"), request(add)).await?;
        if let Some(address) = listed(rc, &text) {
            let remove = plan_acl_remove(router, &object, &address).await;
            go(fixture, out, (domain, "acl_address"), request(remove)).await?;
            let clear = plan_acl_clear(router, &object).await;
            go(fixture, out, (domain, "acl_clear"), request(clear)).await?;
        }
    }
    Ok(())
}
