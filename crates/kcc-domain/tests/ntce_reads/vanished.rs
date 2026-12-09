//! A parent node that vanishes with its last child: whatever form a router prints it in, the
//! `ntce` configuration reads as empty rather than failing the planner that follows.

use kcc_domain::ntce::{self, configured::Configuration};
use kcc_testkit::FaultInjection;
use serde_json::json;

use crate::support::{Fixture, PROFILES, TestResult};

/// Every parent of the `ntce` node printed as `null`, one at a time, reads as an empty
/// configuration: the node, `IntelliQoS`, the statistics, the filter, its assignments and the
/// upstream limits.
#[tokio::test]
async fn a_parent_printed_as_null_reads_as_an_empty_configuration() -> TestResult {
    for firmware in PROFILES {
        for node in [
            json!(null),
            json!({"qos": null}),
            json!({"stats": null}),
            json!({"filter": null}),
            json!({"filter": {"assign": null}}),
            json!({"upstream": null}),
        ] {
            let fixture = Fixture::spawn_with_faults(
                firmware,
                FaultInjection::default().rc_override("/ntce", node.clone()),
            )
            .await?;

            let read = ntce::read_configuration(fixture.context()).await?;

            assert_eq!(read, Configuration::default(), "{firmware:?} {node}");
            fixture.shutdown().await?;
        }
    }
    Ok(())
}
