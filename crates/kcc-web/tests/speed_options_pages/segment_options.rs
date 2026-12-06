//! Todo 44 (B3, B4): the options of the segments page.
//!
//! Each option is written by its dialog and listed on the page, removals of items the router
//! does not list are 404 and send nothing, and a segment's limit is set and removed by its
//! interface.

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

/// Todo 44 (B3): each option is written by its dialog and listed on the page; removals of
/// items the router does not list are 404 and send nothing.
#[tokio::test]
async fn the_segment_options_are_written_listed_and_removed() -> TestResult {
    let fixture = Fixture::new().await?;
    let admin = fixture.login("admin").await?;
    let base = "/ui/r/home/segments/options";

    for (slug, pairs) in [
        ("mdns", vec![("relay", "off"), ("enforce", "on")]),
        (
            "igmp-proxy",
            vec![("fast_leave", "on"), ("version", "igmp-v2")],
        ),
        (
            "igmp-role",
            vec![("name", "Bridge0"), ("role", "downstream"), ("state", "on")],
        ),
        (
            "pppoe-pass",
            vec![("wan", "GigabitEthernet0/1"), ("lan", "Bridge0")],
        ),
        (
            "ipv6-subnet",
            vec![
                ("name", "Home"),
                ("bind", "Bridge0"),
                ("mode", "slaac"),
                ("prefix_length", "64"),
            ],
        ),
        (
            "filter",
            vec![
                ("name", "Bridge0"),
                ("kind", "profile"),
                ("filter", "profile-1"),
            ],
        ),
    ] {
        let response = fixture
            .post(
                &format!("{base}/{slug}"),
                &admin,
                &form(&[pairs, vec![("confirm", "yes")]].concat()),
            )
            .await?;
        assert_eq!(response.status(), StatusCode::OK, "{slug}");
    }
    let running = fixture.handle().running_config_text();
    for held in [
        "reflector disable",
        "reflector enforce",
        "fast-leave",
        "force igmp-v2",
        "igmp downstream",
        "pppoe pass through GigabitEthernet0/1 Bridge0",
        "ipv6 subnet Home",
        "dns-proxy filter assign interface profile Bridge0 profile-1",
    ] {
        assert!(running.contains(held), "{held}: {running}");
    }
    let page = text(fixture.get("/ui/r/home/segments", &admin).await?).await?;
    assert!(page.contains("id=\"segment-options\""), "{page}");
    for shown in ["Home", "GigabitEthernet0/1", "igmp-v2", "profile-1"] {
        assert!(page.contains(shown), "{shown}: {page}");
    }

    let before = fixture.handle().request_log().len();
    for path in [
        format!("{base}/ipv6-subnet-remove?name=Guest"),
        format!("{base}/filter-remove?name=Bridge1&kind=profile"),
        format!("{base}/speed-remove?name=Bridge0"),
    ] {
        let unlisted = fixture
            .post(&path, &admin, &form(&[("confirm", "yes")]))
            .await?;
        assert_eq!(unlisted.status(), StatusCode::NOT_FOUND, "{path}");
    }
    assert_eq!(commands_since(&fixture, before), Vec::<String>::new());

    for path in [
        format!("{base}/ipv6-subnet-remove?name=Home"),
        format!("{base}/pppoe-pass-remove"),
        format!("{base}/filter-remove?name=Bridge0&kind=profile"),
    ] {
        let removed = fixture
            .post(&path, &admin, &form(&[("confirm", "yes")]))
            .await?;
        assert_eq!(removed.status(), StatusCode::OK, "{path}");
    }
    let left = fixture.handle().running_config_text();
    for gone in ["ipv6 subnet Home", "pppoe pass", "filter assign"] {
        assert!(!left.contains(gone), "{gone}: {left}");
    }
    Ok(())
}

/// Todo 44 (B4): a segment's limit is set (after the management confirmation when the
/// segment carries kcc's connection) and removed by its interface.
#[tokio::test]
async fn a_segment_limit_is_set_and_removed_by_its_interface() -> TestResult {
    let fixture = Fixture::new().await?;
    let admin = fixture.login("admin").await?;
    let base = "/ui/r/home/segments/options";

    let set = fixture
        .post(
            &format!("{base}/speed"),
            &admin,
            &form(&[("name", "Bridge0"), ("rate", "4000"), ("confirm", "yes")]),
        )
        .await?;
    assert_eq!(set.status(), StatusCode::OK);
    assert_eq!(
        running(&fixture, "traffic-shape"),
        ["traffic-shape rate 4000"]
    );

    let removed = fixture
        .post(
            &format!("{base}/speed-remove?name=Bridge0"),
            &admin,
            &form(&[("confirm", "yes")]),
        )
        .await?;
    assert_eq!(removed.status(), StatusCode::OK);
    assert_eq!(running(&fixture, "traffic-shape"), Vec::<String>::new());
    Ok(())
}

/// Todo 44 (B4): a limit on the segment kcc reaches the router through is not written without
/// the confirmation, setting or removing it.
#[tokio::test]
async fn a_limit_on_the_management_segment_is_not_written_without_the_confirmation() -> TestResult {
    let fixture = Fixture::new().await?;
    assert!(
        fixture
            .handle()
            .configure("interface Bridge0 traffic-shape rate 4000")
    );
    let admin = fixture.login("admin").await?;
    let base = "/ui/r/home/segments/options";
    let before = fixture.handle().request_log().len();

    for (path, pairs) in [
        (
            format!("{base}/speed"),
            form(&[("name", "Bridge0"), ("rate", "6000")]),
        ),
        (format!("{base}/speed-remove?name=Bridge0"), form(&[])),
    ] {
        let unconfirmed = fixture.post(&path, &admin, &pairs).await?;
        assert_ne!(unconfirmed.status(), StatusCode::NOT_FOUND, "{path}");
    }

    assert_eq!(commands_since(&fixture, before), Vec::<String>::new());
    assert_eq!(
        running(&fixture, "traffic-shape"),
        ["traffic-shape rate 4000"]
    );
    Ok(())
}
