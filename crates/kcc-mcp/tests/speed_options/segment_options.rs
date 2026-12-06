//! Todo 44 (B3): the segment options over MCP.
//!
//! Each option is one `kcc_segments_write` call, `read_options` lists what was set, the
//! removing members take the pass-through and the subnet off, and the content filter of an
//! interface is taken off by `kcc_dns_write`.

use serde_json::json;

use crate::{
    lab::{TestResult, admin},
    tests::{call, lab, running, written},
};

/// Todo 44 (B3): each option is one call and `read_options` lists what was set.
///
/// The removing members take the pass-through and the subnet off, an unlisted one being
/// `validation_failed`; an op that is no removal refuses `remove: true`.
#[tokio::test]
async fn the_segment_options_are_set_read_and_removed() -> TestResult {
    let lab = lab(admin(), &[]).await?;
    for (op, arguments) in [
        ("mdns", json!({"enabled": false, "enforce": true})),
        (
            "igmp_proxy",
            json!({"fast_leave": true, "version": "igmp-v2"}),
        ),
        (
            "igmp_role",
            json!({"interface": "Bridge0", "role": "downstream", "enabled": true}),
        ),
        (
            "pppoe_pass",
            json!({"wan": "GigabitEthernet0/1", "lan": "Bridge0"}),
        ),
        (
            "ipv6_subnet",
            json!({"name": "Home", "interface": "Bridge0", "mode": "slaac", "prefix_length": 64_u32}),
        ),
    ] {
        let reply = lab
            .call("kcc_segments_write", call(op, arguments), false)
            .await?;
        assert_eq!(
            reply.value()?.get("applied"),
            Some(&json!(true)),
            "{reply:?}"
        );
    }
    let read = lab
        .call(
            "kcc_segments_read",
            json!({"host": "lab-1", "op": "read_options"}),
            false,
        )
        .await?;
    let options = read.value()?;
    assert_eq!(
        options.pointer("/value/mdns/disabled"),
        Some(&json!(true)),
        "{options}"
    );
    assert_eq!(
        options.pointer("/value/igmp/force"),
        Some(&json!("igmp-v2")),
        "{options}"
    );
    assert_eq!(
        options.pointer("/value/pppoe_pass/wan"),
        Some(&json!("GigabitEthernet0/1"))
    );
    assert_eq!(
        options.pointer("/value/ipv6_subnets/0/name"),
        Some(&json!("Home"))
    );

    let refused = lab
        .call(
            "kcc_segments_write",
            call("mdns", json!({"enabled": true, "remove": true})),
            false,
        )
        .await?;
    assert_eq!(refused.error(), Some("invalid_arguments"), "{refused:?}");
    let before = written(&lab)?.len();
    let unlisted = lab
        .call(
            "kcc_segments_write",
            call("ipv6_subnet", json!({"name": "Guest", "remove": true})),
            false,
        )
        .await?;
    assert_eq!(unlisted.error(), Some("validation_failed"), "{unlisted:?}");
    assert_eq!(written(&lab)?.len(), before);

    for (op, arguments) in [
        ("ipv6_subnet", json!({"name": "Home", "remove": true})),
        ("pppoe_pass", json!({"remove": true})),
    ] {
        let gone = lab
            .call("kcc_segments_write", call(op, arguments), false)
            .await?;
        assert_eq!(gone.value()?.get("applied"), Some(&json!(true)), "{gone:?}");
    }
    assert_eq!(running(&lab, "pppoe")?, Vec::<String>::new());
    assert_eq!(running(&lab, "ipv6 subnet")?, Vec::<String>::new());
    lab.stop().await
}

/// Todo 44 (B3): the content filter of an interface is taken off with `remove: true`.
///
/// The call is `kcc_dns_write` `filter_profile`, the other interface's filter staying; taking
/// off one the router does not list is `validation_failed` and sends nothing.
#[tokio::test]
async fn a_content_filter_is_taken_off_by_its_interface() -> TestResult {
    let lab = lab(
        admin(),
        &[
            "dns-proxy filter assign interface profile Bridge0 profile-1",
            "dns-proxy filter assign interface profile Bridge1 profile-2",
        ],
    )
    .await?;
    let removal = || {
        call(
            "filter_profile",
            json!({"interface": "Bridge0", "profile": "profile-1", "remove": true}),
        )
    };

    let gone = lab.call("kcc_dns_write", removal(), false).await?;
    assert_eq!(gone.value()?.get("applied"), Some(&json!(true)), "{gone:?}");

    assert_eq!(
        running(&lab, "filter assign")?,
        ["dns-proxy filter assign interface profile Bridge1 profile-2"]
    );
    let before = written(&lab)?.len();
    let again = lab.call("kcc_dns_write", removal(), false).await?;
    assert_eq!(again.error(), Some("validation_failed"), "{again:?}");
    assert_eq!(written(&lab)?.len(), before, "nothing was sent");
    lab.stop().await
}

/// Todo 44 (B4): a limit on the segment kcc reaches the router through is `confirm_required`
/// without `confirm`, setting or removing it, and nothing reaches the router.
#[tokio::test]
async fn a_limit_on_the_management_segment_needs_confirm_and_sends_nothing_without_it() -> TestResult
{
    let lab = lab(admin(), &["interface Bridge0 traffic-shape rate 4000"]).await?;
    let before = written(&lab)?.len();

    for arguments in [
        json!({"host": "lab-1", "op": "speed_limit", "interface": "Bridge0", "rate": 6000_u32}),
        json!({"host": "lab-1", "op": "speed_limit", "interface": "Bridge0", "remove": true}),
    ] {
        let reply = lab.call("kcc_segments_write", arguments, false).await?;
        assert_eq!(reply.error(), Some("confirm_required"), "{reply:?}");
    }

    assert_eq!(written(&lab)?.len(), before, "nothing was sent");
    assert_eq!(running(&lab, "traffic-shape")?, ["traffic-shape rate 4000"]);
    lab.stop().await
}
