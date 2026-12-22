//! The registry writes only KeeneticOS 5.2 has (VRRP tracking objects and a policy's routes by
//! domain list), through their real planners on a router that reports 5.2.

extern crate alloc;

use alloc::collections::BTreeSet;

use kcc_app::workflow::CliChangeRequest;
use kcc_domain::{
    ChangeOp, DomainId, RouterCtx, policies,
    routing::tracking::{model::VrrpTrack, plan},
    verification,
};
use serde_json::json;

#[path = "../../policies_dns_route/fixture.rs"]
mod fixture;

use crate::{support::TestResult, tests::checked};

/// The writes of the registry that no profile of `PROFILES` has the command of.
pub(super) const ONLY_ON_5_2: &[(DomainId, &str)] = &[
    (DomainId::Policies, "dns_route"),
    (DomainId::Routing, "track_ip_routing"),
    (DomainId::Routing, "track_list_boolean"),
    (DomainId::Routing, "vrrp_track"),
];

/// Whether `check_all` plans the write, so the per-profile loop leaves it alone.
pub(super) fn covers(domain: DomainId, op: &str) -> bool {
    ONLY_ON_5_2.contains(&(domain, op))
}

/// The configuration the 5.2-only writes act on: a policy, a domain list, a tracking object and
/// a VRRP group.
pub(super) const SEED: [&str; 4] = [
    "ip policy Coverage67",
    "object-group fqdn coverage67",
    "track ip-routing 67 interface ISP",
    "interface Bridge0 vrrp group 67",
];

/// The request the workflow sends for `operation`, with the verification the plan carries.
fn request(operation: &ChangeOp) -> TestResult<CliChangeRequest> {
    Ok(verification::complete(CliChangeRequest::new(
        operation.commands.clone(),
        Vec::new(),
        operation.permission,
        json!({"domain": "coverage"}),
    ))?)
}

/// Plans the 5.2-only write `op` of `domain` on `router` and checks that its request is
/// verified.
pub(super) async fn check(router: &RouterCtx, domain: DomainId, op: &str) -> TestResult {
    let operation = match (domain, op) {
        (DomainId::Policies, "dns_route") => {
            let route =
                policies::dns_route::model::PolicyDnsRoute::through_interface("coverage67", "ISP");
            policies::dns_route::plan::plan(router, "Coverage67", &route, true).await?
        }
        (DomainId::Routing, "track_ip_routing") => {
            plan::add_ip_routing(router, "68", "ISP").await?
        }
        (DomainId::Routing, "track_list_boolean") => {
            plan::add_list_boolean(router, "69", "and").await?
        }
        (DomainId::Routing, "vrrp_track") => {
            plan::attach(router, &VrrpTrack::new("Bridge0", 67, "67", 10)).await?
        }
        _ => return Err("uncovered 5.2 operation".into()),
    };
    checked(request(&operation)?)
}

/// Plans every 5.2-only write on a router that reports 5.2, and takes each off `unavailable`.
pub(super) async fn check_all(unavailable: &mut BTreeSet<String>) -> TestResult {
    let newer = fixture::spawn().await?;
    for line in SEED {
        assert!(newer.handle().configure(line), "{line}");
    }
    for (domain, name) in ONLY_ON_5_2 {
        let _first: bool = unavailable.remove(&format!("{domain:?}/{name}"));
        check(newer.context(), *domain, name)
            .await
            .map_err(|error| format!("5.2 {domain:?}/{name}: {error}"))?;
    }
    newer.shutdown().await?;
    Ok(())
}
