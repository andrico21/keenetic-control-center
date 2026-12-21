//! What the router lists: the component, the profiles in each shape, the assignments and the
//! keyword groups.

use kcc_domain::ntce::keyword;
use kcc_testkit::FaultInjection;
use serde_json::json;

use crate::{
    ntce_support::seed,
    router::{seed_references, with_filter, without_filter},
    support::TestResult,
};

/// A router without the component lists nothing and says it lacks the component.
#[tokio::test]
async fn a_router_without_the_component_lists_nothing() -> TestResult {
    let fixture = without_filter().await?;
    let held = keyword::read_configuration(fixture.context()).await?;
    fixture.shutdown().await?;
    assert!(!held.installed);
    assert!(held.profiles.is_empty() && held.groups.is_empty());
    Ok(())
}

/// The profiles, assignments and groups come back as the router keeps them; a router that
/// answers `filter` as nothing lists an empty configuration.
#[tokio::test]
async fn the_profiles_assignments_and_groups_are_read() -> TestResult {
    let fixture = with_filter(FaultInjection::default()).await?;
    let empty = keyword::read_configuration(fixture.context()).await?;
    seed_references(&fixture);
    seed(
        &fixture,
        &[
            "ip hotspot filter profile profile-1 description \"two words\"",
            "ip hotspot filter profile profile-1 object-group words-1",
            "ip hotspot filter profile profile-1 schedule night",
            "ip hotspot filter profile profile-1 enable",
            "ip hotspot filter profile profile-2",
            "ip hotspot filter assign host 02:00:00:00:61:01 profile-1",
            "ip hotspot filter assign interface Bridge0 profile-2",
        ],
    );
    let held = keyword::read_configuration(fixture.context()).await?;
    fixture.shutdown().await?;

    assert!(empty.installed && empty.profiles.is_empty());
    let [first, second] = held.profiles.as_slice() else {
        return Err("two profiles".into());
    };
    assert_eq!(first.name, "profile-1");
    assert_eq!(first.description.as_deref(), Some("two words"));
    assert_eq!(first.object_group.as_deref(), Some("words-1"));
    assert_eq!(first.schedule.as_deref(), Some("night"));
    assert!(first.enabled && !second.enabled);
    assert_eq!(held.assignments.hosts.len(), 1);
    assert_eq!(held.assignments.interfaces.len(), 1);
    let groups: Vec<&str> = held
        .groups
        .iter()
        .map(|group| group.name.as_str())
        .collect();
    assert_eq!(groups, ["words-1", "words-2"]);
    Ok(())
}

/// A list of rows, one row and a null `filter` decode like the keyed map.
#[tokio::test]
async fn every_printed_shape_of_the_node_decodes() -> TestResult {
    for node in [
        json!({"hotspot": {"filter": {"profile": [{"name": "profile-1", "enable": true}]}}}),
        json!({"hotspot": {"filter": {"profile": {"name": "profile-1", "enable": true}}}}),
        json!({"hotspot": {"filter": {"profile": {"profile-1": {"enable": true}}, "assign": null}}}),
    ] {
        let fixture = with_filter(FaultInjection::default().rc_override("/ip", node)).await?;
        let held = keyword::read_configuration(fixture.context()).await?;
        fixture.shutdown().await?;
        let [row] = held.profiles.as_slice() else {
            return Err("one profile".into());
        };
        assert!(row.name == "profile-1" && row.enabled);
    }
    let fixture = with_filter(
        FaultInjection::default().rc_override("/ip", json!({"hotspot": {"filter": null}})),
    )
    .await?;
    let held = keyword::read_configuration(fixture.context()).await?;
    fixture.shutdown().await?;
    assert_eq!(held.profiles.len(), 0);
    Ok(())
}
