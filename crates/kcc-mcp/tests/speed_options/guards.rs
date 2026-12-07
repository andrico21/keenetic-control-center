//! Todo 44: the guards of the speed limits and segment options over MCP.
//!
//! The last client limit is removed, a filter is taken off only by the exact interface name
//! and the profile it names, an interface the router lists in another spelling is
//! `validation_failed`, and so is a limit for an address no client has, each refusal sending
//! nothing.

use serde_json::json;

use crate::{
    lab::{TestResult, admin},
    tests::{call, lab, running, written},
};

/// Todo 44 (B4): the only client limit is removed and the call reports it applied, though the
/// router drops its `traffic-shape` node with the last row.
#[tokio::test]
async fn the_only_client_limit_is_removed_and_reported_applied() -> TestResult {
    let lab = lab(
        admin(),
        &["ip traffic-shape host 02:00:00:00:44:01 rate 5000"],
    )
    .await?;

    let gone = lab
        .call(
            "kcc_clients_write",
            call(
                "speed_limit",
                json!({"mac": "02:00:00:00:44:01", "remove": true}),
            ),
            false,
        )
        .await?;

    assert_eq!(gone.value()?.get("applied"), Some(&json!(true)), "{gone:?}");
    assert_eq!(running(&lab, "traffic-shape")?, Vec::<String>::new());
    lab.stop().await
}

/// Todo 44 (B3): a content filter is taken off by the exact interface name.
///
/// `Bridge1` and the other letter case of `Bridge10` name no assignment, are
/// `validation_failed` and send nothing.
#[tokio::test]
async fn a_filter_is_taken_off_only_by_the_exact_interface_name() -> TestResult {
    let lab = lab(
        admin(),
        &["dns-proxy filter assign interface profile Bridge10 profile-1"],
    )
    .await?;
    let before = written(&lab)?.len();

    for interface in ["Bridge1", "bridge10"] {
        let refused = lab
            .call(
                "kcc_dns_write",
                call(
                    "filter_profile",
                    json!({"interface": interface, "profile": "profile-1", "remove": true}),
                ),
                false,
            )
            .await?;
        assert_eq!(
            refused.error(),
            Some("validation_failed"),
            "{interface}: {refused:?}"
        );
    }

    assert_eq!(written(&lab)?.len(), before, "nothing was sent");
    assert_eq!(
        running(&lab, "filter assign")?,
        ["dns-proxy filter assign interface profile Bridge10 profile-1"]
    );
    lab.stop().await
}

/// Todo 44 (B3): a filter removal that names another profile than the assigned one is
/// `validation_failed` and sends nothing; the assigned name takes it off.
#[tokio::test]
async fn a_filter_removal_naming_another_profile_is_refused() -> TestResult {
    let lab = lab(
        admin(),
        &["dns-proxy filter assign interface profile Bridge0 profile-1"],
    )
    .await?;
    let removal = |profile: &str| {
        call(
            "filter_profile",
            json!({"interface": "Bridge0", "profile": profile, "remove": true}),
        )
    };
    let before = written(&lab)?.len();

    let refused = lab
        .call("kcc_dns_write", removal("profile-2"), false)
        .await?;

    assert_eq!(refused.error(), Some("validation_failed"), "{refused:?}");
    assert_eq!(written(&lab)?.len(), before, "nothing was sent");
    let gone = lab
        .call("kcc_dns_write", removal("profile-1"), false)
        .await?;
    assert_eq!(gone.value()?.get("applied"), Some(&json!(true)), "{gone:?}");
    assert_eq!(running(&lab, "filter assign")?, Vec::<String>::new());
    lab.stop().await
}

/// Todo 44 (B3, B4): a limit, a role, a pass-through pair and a filter name only interfaces
/// the router lists in their own spelling: `bridge0` is `validation_failed` and sends nothing.
#[tokio::test]
async fn an_interface_in_another_spelling_is_refused_and_nothing_is_sent() -> TestResult {
    let lab = lab(admin(), &[]).await?;
    let before = written(&lab)?.len();

    for (tool, op, arguments) in [
        (
            "kcc_segments_write",
            "speed_limit",
            json!({"interface": "bridge0", "rate": 4000_u32}),
        ),
        (
            "kcc_segments_write",
            "igmp_role",
            json!({"interface": "bridge0", "role": "downstream", "enabled": true}),
        ),
        (
            "kcc_segments_write",
            "pppoe_pass",
            json!({"wan": "GigabitEthernet0/1", "lan": "bridge0"}),
        ),
        (
            "kcc_dns_write",
            "filter_profile",
            json!({"interface": "bridge0", "profile": "profile-1"}),
        ),
    ] {
        let refused = lab.call(tool, call(op, arguments), false).await?;
        assert_eq!(
            refused.error(),
            Some("validation_failed"),
            "{op}: {refused:?}"
        );
    }

    assert_eq!(written(&lab)?.len(), before, "nothing was sent");
    lab.stop().await
}

/// The address of six octets as a router spells it. The addresses no client has are built at run
/// time: the repository holds no address outside the synthetic range as text.
fn mac_text(octets: [u8; 6]) -> String {
    let [first, second, third, fourth, fifth, sixth] = octets;
    format!("{first:02x}:{second:02x}:{third:02x}:{fourth:02x}:{fifth:02x}:{sixth:02x}")
}

/// Todo 44 (B4): a limit for a broadcast, multicast or all-zero address is `validation_failed`
/// and sends nothing.
#[tokio::test]
async fn a_limit_for_an_address_no_client_has_is_refused() -> TestResult {
    let lab = lab(admin(), &[]).await?;
    let before = written(&lab)?.len();

    for octets in [
        [0xff_u8; 6],
        [0x01, 0x00, 0x5e, 0x00, 0x00, 0x01],
        [0x00_u8; 6],
    ] {
        let mac = mac_text(octets);
        let refused = lab
            .call(
                "kcc_clients_write",
                call("speed_limit", json!({"mac": &mac, "rate": 5000_u32})),
                false,
            )
            .await?;
        assert_eq!(
            refused.error(),
            Some("validation_failed"),
            "{mac}: {refused:?}"
        );
    }

    assert_eq!(written(&lab)?.len(), before, "nothing was sent");
    lab.stop().await
}
