//! Todo 44 (B3, B4): the permission gate of the speed-limit and segment-option writes over MCP.

use kcc_app::permissions::{Permission, Role};
use serde_json::json;

use crate::{
    lab::TestResult,
    tests::{call, lab},
};

/// Todo 44 (B3, B4): a role without `Write` is `forbidden` for every new write and nothing
/// reaches the router.
#[tokio::test]
async fn a_reader_cannot_set_or_remove_a_limit_or_an_option() -> TestResult {
    let reader = Role::new(
        "reader".to_owned(),
        [Permission::Read],
        vec!["*".to_owned()],
    );
    let lab = lab(reader, &[]).await?;
    let before = lab.requests("lab-1")?;

    for (tool, op, arguments) in [
        (
            "kcc_clients_write",
            "speed_limit",
            json!({"mac": "02:00:00:00:44:01", "rate": 5000_u32}),
        ),
        (
            "kcc_clients_write",
            "unregistered_speed_limit",
            json!({"rate": 5000_u32}),
        ),
        (
            "kcc_segments_write",
            "speed_limit",
            json!({"interface": "Bridge0", "rate": 5000_u32}),
        ),
        ("kcc_segments_write", "mdns", json!({"enabled": false})),
        (
            "kcc_segments_write",
            "igmp_proxy",
            json!({"fast_leave": true}),
        ),
        (
            "kcc_segments_write",
            "igmp_role",
            json!({"interface": "Bridge0", "role": "fork", "enabled": true}),
        ),
        (
            "kcc_segments_write",
            "pppoe_pass",
            json!({"wan": "ISP", "lan": "Bridge0"}),
        ),
        (
            "kcc_segments_write",
            "ipv6_subnet",
            json!({"name": "Home", "interface": "Bridge0"}),
        ),
        (
            "kcc_segments_write",
            "ipv6_subnet",
            json!({"name": "Home", "remove": true}),
        ),
        (
            "kcc_dns_write",
            "filter_profile",
            json!({"interface": "Bridge0", "profile": "p", "remove": true}),
        ),
    ] {
        let reply = lab.call(tool, call(op, arguments), false).await?;
        assert_eq!(reply.error(), Some("forbidden"), "{tool} {op}: {reply:?}");
    }
    assert_eq!(lab.requests("lab-1")?, before, "nothing reached the router");
    lab.stop().await
}
