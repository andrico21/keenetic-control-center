//! The tracking objects and a policy's routes by domain list against the capture of a
//! KeeneticOS 5.2 router (which keeps none: both answers are empty).

use kcc_domain::{RouterCtx, policies, routing};

use crate::{capture::TestResult, decodes, decodes_shown};

#[tokio::test]
#[ignore = "needs KCC_LIVE_CAPTURE_DIR"]
async fn live_routing_policy_dns_routes() -> TestResult {
    decodes(async |router: &RouterCtx| policies::dns_route::read::routes(router).await).await
}

#[tokio::test]
#[ignore = "needs KCC_LIVE_CAPTURE_DIR"]
async fn live_routing_tracking() -> TestResult {
    decodes_shown(
        &[("show-track-object", "track/object")],
        async |router: &RouterCtx| routing::tracking::read::tracking(router).await,
    )
    .await
}
