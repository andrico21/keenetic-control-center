//! The edit of a profile that is assigned, on the Web: never into a whitelist that names
//! nothing, and the profile of the management segment only after the confirmation and inside
//! the recovery timer.

use axum::http::StatusCode;

use crate::{
    support::{
        asked::{asks_first, commands_since, runs_in_timer},
        outcome::TestResult,
        page::form,
    },
    tests::{fixture, running},
};

/// The profiles of the tests: a blacklist assigned to a client, a whitelist of one rule assigned
/// to the bridge kcc's connection runs through.
const LINES: [&str; 5] = [
    "ntce filter profile profile-1 type deny",
    "ntce filter profile profile-2 type permit",
    "ntce filter profile profile-2 application app-1",
    "ntce filter assign host 02:00:00:00:59:01 profile-1",
    "ntce filter assign interface Bridge0 profile-2",
];

/// An assigned blacklist is not made a whitelist and the last rule of an assigned whitelist is
/// not removed: the dialog refuses, even confirmed, and nothing reaches the router.
#[tokio::test]
async fn an_assigned_profile_is_not_edited_into_a_whitelist_that_names_nothing() -> TestResult {
    let fixture = fixture().await?;
    for line in LINES {
        assert!(fixture.handle().configure(line), "{line}");
    }
    let admin = fixture.login("admin").await?;
    let before = fixture.handle().request_log().len();

    for (name, change, value) in [
        ("profile-1", "kind", "permit"),
        ("profile-2", "remove-application", "app-1"),
    ] {
        let refused = fixture
            .post(
                &format!("/ui/r/home/ntce/profile-edit?name={name}"),
                &admin,
                &form(&[("change", change), ("value", value), ("confirm", "yes")]),
            )
            .await?;
        assert_eq!(refused.status(), StatusCode::UNPROCESSABLE_ENTITY, "{name}");
    }

    assert_eq!(commands_since(&fixture, before), Vec::<String>::new());
    assert_eq!(running(&fixture, "type "), ["type deny", "type permit"]);
    Ok(())
}

/// What a profile assigned to the management segment does reaches every client behind it.
///
/// Its edit asks for the confirmation first and runs inside the recovery timer; a profile
/// assigned to a client only is an ordinary write.
#[tokio::test]
async fn an_edit_of_a_profile_on_the_management_segment_asks_first_and_runs_in_the_timer()
-> TestResult {
    let fixture = fixture().await?;
    for line in LINES {
        assert!(fixture.handle().configure(line), "{line}");
    }
    let admin = fixture.login("admin").await?;
    let segment = (
        "/ui/r/home/ntce/profile-edit?name=profile-2",
        &[("change", "description"), ("value", "text-2")][..],
    );

    let before = fixture.handle().request_log().len();
    let plain = fixture
        .post(
            "/ui/r/home/ntce/profile-edit?name=profile-1",
            &admin,
            &form(&[
                ("change", "description"),
                ("value", "text-1"),
                ("confirm", "yes"),
            ]),
        )
        .await?;
    assert_eq!(plain.status(), StatusCode::OK);
    assert!(
        commands_since(&fixture, before)
            .iter()
            .all(|line| !line.contains("fail-safe")),
        "a profile of a client alone is no management change"
    );

    drop(asks_first(&fixture, &admin, segment).await?);
    runs_in_timer(&fixture, &admin, segment, "router").await?;
    assert_eq!(
        running(&fixture, "description text"),
        ["description text-1", "description text-2"]
    );
    Ok(())
}

/// Assigning a profile to the management segment, and taking the assignment away, ask for the
/// confirmation first and run inside the recovery timer; nothing is sent before it.
#[tokio::test]
async fn a_segment_assignment_and_its_removal_ask_first_and_run_in_the_timer() -> TestResult {
    let fixture = fixture().await?;
    assert!(
        fixture
            .handle()
            .configure("ntce filter profile profile-1 type deny")
    );
    let admin = fixture.login("admin").await?;
    let assign = (
        "/ui/r/home/ntce/assign-interface",
        &[("interface", "Bridge0"), ("profile", "profile-1")][..],
    );
    let remove = (
        "/ui/r/home/ntce/assign-interface-remove",
        &[("interface", "Bridge0"), ("profile", "profile-1")][..],
    );

    drop(asks_first(&fixture, &admin, assign).await?);
    runs_in_timer(&fixture, &admin, assign, "router").await?;
    drop(asks_first(&fixture, &admin, remove).await?);
    runs_in_timer(&fixture, &admin, remove, "router").await?;

    assert_eq!(running(&fixture, "assign interface"), Vec::<String>::new());
    Ok(())
}
