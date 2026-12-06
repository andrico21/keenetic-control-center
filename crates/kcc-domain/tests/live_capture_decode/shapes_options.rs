//! The speed limits and the segment options, decoded from the capture: one ignored test per
//! read. The checks are structural (every row has its key members), never a value.

use kcc_domain::{RouterCtx, segments::options, traffic_shape};

use crate::{capture::TestResult, decodes};

#[tokio::test]
#[ignore = "needs KCC_LIVE_CAPTURE_DIR"]
async fn live_traffic_shapes() -> TestResult {
    decodes(async |router: &RouterCtx| {
        let shapes = traffic_shape::read_shapes(router)
            .await
            .map_err(|error| error.to_string())?;
        let keyless = shapes
            .hosts
            .iter()
            .filter(|row| row.mac.is_none() || row.limit.rate.is_none())
            .count();
        let unlimited = shapes
            .interfaces
            .iter()
            .filter(|row| row.limit.as_ref().and_then(|limit| limit.rate).is_none())
            .count();
        if keyless == 0 && unlimited == 0 && !shapes.hosts.is_empty() {
            Ok(shapes)
        } else {
            Err(format!(
                "client rows without a MAC address or rate, segment rows without a rate, client rows: {keyless}, {unlimited}, {}",
                shapes.hosts.len()
            ))
        }
    })
    .await
}

#[tokio::test]
#[ignore = "needs KCC_LIVE_CAPTURE_DIR"]
async fn live_segment_options() -> TestResult {
    decodes(async |router: &RouterCtx| {
        let found = options::read_options(router)
            .await
            .map_err(|error| error.to_string())?;
        let unbound = found
            .ipv6_subnets
            .iter()
            .filter(|row| row.bind.is_none() || row.mode.is_none())
            .count();
        let roleless = found
            .igmp_roles
            .iter()
            .filter(|row| !(row.upstream || row.downstream || row.fork))
            .count();
        if unbound == 0 && roleless == 0 && !found.igmp_roles.is_empty() {
            Ok(found)
        } else {
            Err(format!(
                "subnets without a bind or mode, interfaces without a role, interfaces with one: {unbound}, {roleless}, {}",
                found.igmp_roles.len()
            ))
        }
    })
    .await
}
