//! Registry coverage of the speed limits and the segment options.

use core::fmt::Debug;

use kcc_app::workflow::{ChangeSet, WorkflowError};
use kcc_domain::{
    RouterCtx,
    interfaces::ManagementVerdict,
    segments::options::{
        self,
        model::{IgmpRole, Ipv6Mode, Ipv6Subnet, SegmentOption},
    },
    traffic_shape::{
        self,
        model::{SegmentLimit, Shape, SpeedLimit},
    },
};

use crate::support::TestResult;

/// Fails unless `result` is the refusal of a change the router acknowledged and did not keep.
fn refused<T>(result: &Result<T, WorkflowError>, what: &str)
where
    T: Debug,
{
    assert!(
        matches!(result, Err(WorkflowError::VerificationFailed { field: _ })),
        "{what} no-op escaped verification: {result:?}"
    );
}

/// Exercises a client's or the unregistered clients' limit through its real apply path.
pub(super) async fn client_limit(
    changes: &mut ChangeSet,
    router: &RouterCtx,
    op: &str,
) -> TestResult {
    let shape = Shape::new(SpeedLimit::new(5_000)?);
    let plan = match op {
        "speed_limit" => traffic_shape::plan_client(router, "02:00:00:00:67:01".parse()?, &shape)?,
        "unregistered_speed_limit" => traffic_shape::plan_unregistered(router, &shape)?,
        _ => return Err("uncovered client operation".into()),
    };
    refused(&traffic_shape::apply(changes, &plan).await, "speed limit");
    Ok(())
}

/// Exercises a segment's limit or one of its options through its real apply path.
pub(super) async fn segment_option(
    changes: &mut ChangeSet,
    router: &RouterCtx,
    op: &str,
) -> TestResult {
    let bridge = "Bridge0".parse()?;
    if op == "speed_limit" {
        let limit = SegmentLimit::new(bridge, Shape::new(SpeedLimit::new(4_000)?));
        let plan =
            traffic_shape::plan_segment(router, &limit, ManagementVerdict::NotManagement).await?;
        refused(&traffic_shape::apply(changes, &plan).await, "segment limit");
        return Ok(());
    }
    let option = match op {
        "mdns" => SegmentOption::MdnsRelay { enabled: false },
        "igmp_proxy" => SegmentOption::IgmpFastLeave { enabled: true },
        "igmp_role" => SegmentOption::IgmpRole {
            interface: bridge,
            role: IgmpRole::Downstream,
            enabled: true,
        },
        "pppoe_pass" => SegmentOption::PppoePass {
            wan: "GigabitEthernet0/1".parse()?,
            lan: bridge,
        },
        "ipv6_subnet" => {
            let mut subnet = Ipv6Subnet::new("Coverage67".parse()?, bridge);
            subnet.mode = Some(Ipv6Mode::Slaac);
            SegmentOption::Ipv6Subnet(subnet)
        }
        _ => return Err("uncovered segment operation".into()),
    };
    let plan = options::plan_option(router, &option).await?;
    refused(&options::apply(changes, &plan).await, "segment option");
    Ok(())
}
