//! Todo 44: the guards of the speed-limit and segment-option pages.
//!
//! The last client limit is removed and audited as a success, a filter is taken off only by
//! the exact interface name, an interface the router lists in another spelling, a content
//! filter of an unknown kind and a limit for an address no client has are refused, each
//! refusal sending nothing.

use axum::http::StatusCode;

use crate::{
    support::{
        asked::commands_since,
        outcome::TestResult,
        page::{form, text},
        web::Fixture,
    },
    tests::running,
};

/// Todo 44 (B4): the only client limit is removed and listed no more, and the change is
/// audited as a success, though the router drops its `traffic-shape` node with the last row.
#[tokio::test]
async fn the_only_client_limit_is_removed_and_audited_as_a_success() -> TestResult {
    let fixture = Fixture::new().await?;
    assert!(
        fixture
            .handle()
            .configure("ip traffic-shape host 02:00:00:00:44:01 rate 5000")
    );
    let admin = fixture.login("admin").await?;

    let removed = fixture
        .post(
            "/ui/r/home/clients/speed-remove?mac=02%3A00%3A00%3A00%3A44%3A01",
            &admin,
            &form(&[("confirm", "yes")]),
        )
        .await?;

    assert_eq!(removed.status(), StatusCode::OK);
    let answer = text(removed).await?;
    assert!(!answer.contains("02:00:00:00:44:01"), "{answer}");
    assert_eq!(running(&fixture, "traffic-shape"), Vec::<String>::new());
    assert_eq!(fixture.audit_flushed().await, 0);
    assert_eq!(
        fixture.outcomes("web.clients_speed_limit_remove")?,
        ["success"]
    );
    Ok(())
}

/// Todo 44 (B3): a content filter is taken off by the exact interface name: `Bridge1` and the
/// other letter case of `Bridge10` name no assignment, are 404 and send nothing.
#[tokio::test]
async fn a_filter_is_taken_off_only_by_the_exact_interface_name() -> TestResult {
    let fixture = Fixture::new().await?;
    assert!(
        fixture
            .handle()
            .configure("dns-proxy filter assign interface profile Bridge10 profile-1")
    );
    let admin = fixture.login("admin").await?;
    let before = fixture.handle().request_log().len();

    for name in ["Bridge1", "bridge10"] {
        let refused = fixture
            .post(
                &format!("/ui/r/home/segments/options/filter-remove?name={name}&kind=profile"),
                &admin,
                &form(&[("confirm", "yes")]),
            )
            .await?;
        assert_eq!(refused.status(), StatusCode::NOT_FOUND, "{name}");
    }

    assert_eq!(commands_since(&fixture, before), Vec::<String>::new());
    assert_eq!(
        running(&fixture, "filter assign"),
        ["dns-proxy filter assign interface profile Bridge10 profile-1"]
    );
    Ok(())
}

/// Todo 44 (B3, B4): a limit, a role, a pass-through pair and a filter name only interfaces
/// the router lists in their own spelling: `bridge0` is not applied and sends nothing.
#[tokio::test]
async fn an_interface_in_another_spelling_is_refused_and_nothing_is_sent() -> TestResult {
    let fixture = Fixture::new().await?;
    let admin = fixture.login("admin").await?;
    let base = "/ui/r/home/segments/options";
    let before = fixture.handle().request_log().len();

    for (slug, pairs) in [
        ("speed", vec![("name", "bridge0"), ("rate", "4000")]),
        (
            "igmp-role",
            vec![("name", "bridge0"), ("role", "downstream"), ("state", "on")],
        ),
        (
            "pppoe-pass",
            vec![("wan", "GigabitEthernet0/1"), ("lan", "bridge0")],
        ),
        (
            "filter",
            vec![
                ("name", "bridge0"),
                ("kind", "profile"),
                ("filter", "profile-1"),
            ],
        ),
    ] {
        let refused = fixture
            .post(
                &format!("{base}/{slug}"),
                &admin,
                &form(&[pairs, vec![("confirm", "yes")]].concat()),
            )
            .await?;
        assert!(!refused.status().is_server_error(), "{slug}");
    }

    assert_eq!(commands_since(&fixture, before), Vec::<String>::new());
    Ok(())
}

/// Todo 44 (B3): a content filter of a kind that is neither `profile` nor `preset` is refused
/// under its field, never taken for a profile, and nothing is sent.
#[tokio::test]
async fn a_content_filter_of_an_unknown_kind_is_refused() -> TestResult {
    let fixture = Fixture::new().await?;
    assert!(
        fixture
            .handle()
            .configure("dns-proxy filter assign interface profile Bridge0 profile-1")
    );
    let admin = fixture.login("admin").await?;
    let base = "/ui/r/home/segments/options";
    let before = fixture.handle().request_log().len();

    let assign = fixture
        .post(
            &format!("{base}/filter"),
            &admin,
            &form(&[
                ("name", "Bridge0"),
                ("kind", "bogus"),
                ("filter", "profile-2"),
                ("confirm", "yes"),
            ]),
        )
        .await?;
    let remove = fixture
        .post(
            &format!("{base}/filter-remove?name=Bridge0&kind=bogus"),
            &admin,
            &form(&[("confirm", "yes")]),
        )
        .await?;

    assert_eq!(assign.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert_ne!(remove.status(), StatusCode::OK);
    assert_eq!(commands_since(&fixture, before), Vec::<String>::new());
    assert_eq!(
        running(&fixture, "filter assign"),
        ["dns-proxy filter assign interface profile Bridge0 profile-1"]
    );
    Ok(())
}

/// The address of six octets as a router spells it. The addresses no client has are built at run
/// time: the repository holds no address outside the synthetic range as text.
fn mac_text(octets: [u8; 6]) -> String {
    let [first, second, third, fourth, fifth, sixth] = octets;
    format!("{first:02x}:{second:02x}:{third:02x}:{fourth:02x}:{fifth:02x}:{sixth:02x}")
}

/// Todo 44 (B4): a limit for a broadcast, multicast or all-zero address is refused and sends
/// nothing.
#[tokio::test]
async fn a_limit_for_an_address_no_client_has_is_refused() -> TestResult {
    let fixture = Fixture::new().await?;
    let admin = fixture.login("admin").await?;
    let before = fixture.handle().request_log().len();

    for octets in [
        [0xff_u8; 6],
        [0x01, 0x00, 0x5e, 0x00, 0x00, 0x01],
        [0x00_u8; 6],
    ] {
        let mac = mac_text(octets);
        let refused = fixture
            .post(
                "/ui/r/home/clients/speed",
                &admin,
                &form(&[("mac", mac.as_str()), ("rate", "5000"), ("confirm", "yes")]),
            )
            .await?;
        assert_ne!(refused.status(), StatusCode::OK, "{mac}");
    }

    assert_eq!(commands_since(&fixture, before), Vec::<String>::new());
    Ok(())
}

/// Todo 44 (B3), the class of the unknown `kind`: a choice the dialog does not offer is refused.
///
/// An on or off choice, a role, an IGMP version or an IPv6 mode it does not know is refused under
/// its field with nothing sent, never taken for off, downstream or automatic; the offered words
/// are accepted in any letter case.
#[tokio::test]
async fn a_choice_the_dialog_does_not_know_is_refused_and_nothing_is_sent() -> TestResult {
    let fixture = Fixture::new().await?;
    let admin = fixture.login("admin").await?;
    let base = "/ui/r/home/segments/options";
    let before = fixture.handle().request_log().len();

    for (slug, pairs) in [
        ("mdns", vec![("relay", "maybe"), ("enforce", "off")]),
        ("mdns", vec![("relay", "true"), ("enforce", "off")]),
        ("mdns", vec![("relay", "on"), ("enforce", "1")]),
        (
            "igmp-proxy",
            vec![("fast_leave", "on"), ("version", "igmp-v3")],
        ),
        (
            "igmp-role",
            vec![("name", "Bridge0"), ("role", "sideways"), ("state", "on")],
        ),
        (
            "igmp-role",
            vec![("name", "Bridge0"), ("role", "upstream"), ("state", "yes")],
        ),
        (
            "ipv6-subnet",
            vec![("name", "Home"), ("bind", "Bridge0"), ("mode", "bogus")],
        ),
    ] {
        let refused = fixture
            .post(
                &format!("{base}/{slug}"),
                &admin,
                &form(&[pairs.clone(), vec![("confirm", "yes")]].concat()),
            )
            .await?;
        assert_eq!(
            refused.status(),
            StatusCode::UNPROCESSABLE_ENTITY,
            "{slug} {pairs:?}"
        );
    }
    assert_eq!(commands_since(&fixture, before), Vec::<String>::new());

    let accepted = fixture
        .post(
            &format!("{base}/mdns"),
            &admin,
            &form(&[("relay", "OFF"), ("enforce", "On"), ("confirm", "yes")]),
        )
        .await?;
    assert_eq!(accepted.status(), StatusCode::OK);
    assert_eq!(
        running(&fixture, "reflector"),
        ["reflector disable", "reflector enforce"]
    );
    Ok(())
}
