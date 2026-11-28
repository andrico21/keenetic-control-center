//! The connection policies of a real 5.1.10 answer: an object keyed by policy name.

use kcc_app::workflow::WorkflowError;
use kcc_domain::{
    DomainError,
    policies::{
        change::{apply, plan},
        model::{PolicyPermit, PolicyRateLimit, RateDirection},
        read,
    },
};
use kcc_testkit::{
    FakeRouter,
    model::{Firmware, Model, Profile},
};
use serde_json::{Value, json};

use crate::support::{Fixture, PROFILES, TestResult};

/// The real-shape `show ip policy` fixture (synthetic values).
fn real_policies() -> TestResult<Value> {
    Ok(serde_json::from_str(include_str!(
        "../../../kcc-testkit/fixtures/KN-1811/real-5.1.10/show-ip-policy.json"
    ))?)
}

/// Todo 16: the name-keyed policy object of a real router lists every policy under its
/// name, with its mark and its IPv4 and IPv6 table numbers.
#[tokio::test]
async fn a_name_keyed_policy_object_lists_every_policy() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn_with_show(firmware, [("ip/policy", real_policies()?)]).await?;

        let policies = read::policies(fixture.context()).await?;

        let names: Vec<Option<&str>> = policies
            .iter()
            .map(|policy| policy.name.as_deref())
            .collect();
        assert_eq!(names, [Some("Policy0"), Some("Policy1"), Some("Policy2")]);
        let [first, ..] = policies.as_slice() else {
            return Err("no policy".into());
        };
        assert_eq!(first.description.as_deref(), Some("policy-0"));
        assert_eq!(first.mark.as_deref(), Some("ffffaa0"));
        assert_eq!(first.table4, Some(42));
        assert_eq!(first.table6, Some(42));
        assert!(first.extra.contains_key("route4"), "unmodelled fields kept");
        fixture.shutdown().await?;
    }
    Ok(())
}

/// Todo 16: the previous answer, a list of named rows, still decodes.
#[tokio::test]
async fn a_list_of_named_policies_still_decodes() -> TestResult {
    let rows = json!([{"name": "Policy7", "description": "listed", "permit": true}]);
    let fixture = Fixture::spawn_with_show(Firmware::V5_1, [("ip/policy", rows)]).await?;

    let policies = read::policies(fixture.context()).await?;

    let [only] = policies.as_slice() else {
        return Err(format!("one policy: {policies:?}").into());
    };
    assert_eq!(only.name.as_deref(), Some("Policy7"));
    assert_eq!(only.permit, Some(true));
    assert_eq!(only.mark, None);
    fixture.shutdown().await?;
    Ok(())
}

/// Todo 16: a mistyped field of a policy, or an entry that is not an object, is reported
/// by index; the policy's name, the object's key, appears in no error text.
#[tokio::test]
async fn a_mistyped_policy_never_names_the_policy() -> TestResult {
    let planted = ["Planted", "Policy", "Name", "7"].join("");
    let mut mistyped = serde_json::Map::new();
    drop(mistyped.insert(planted.clone(), json!({"table4": "many"})));
    let mut scalar = serde_json::Map::new();
    drop(scalar.insert(planted.clone(), json!("many")));
    for (answer, path) in [(mistyped, "$[0].table4"), (scalar, "$")] {
        let fixture =
            Fixture::spawn_with_show(Firmware::V5_1, [("ip/policy", Value::Object(answer))])
                .await?;

        let outcome = read::policies(fixture.context()).await;

        let Err(error @ DomainError::UnreadableAnswer(detail)) = &outcome else {
            return Err(format!("expected UnreadableAnswer, got {outcome:?}").into());
        };
        assert_eq!(detail.path, path);
        let text = error.to_string();
        assert!(!text.contains(&planted), "{text}");
        assert!(!format!("{detail:?}").contains(&planted));
        fixture.shutdown().await?;
    }
    Ok(())
}

/// The real-shape `show rc ip policy` fixture's policies (synthetic values).
fn real_configured_policies() -> TestResult<Value> {
    let tree: Value = serde_json::from_str(include_str!(
        "../../../kcc-testkit/fixtures/KN-1811/real-5.1.10/show-rc-ip-policy.json"
    ))?;
    Ok(tree.pointer("/ip/policy").cloned().ok_or("no /ip/policy")?)
}

/// Todo 16: policy writes read back over the real `show rc ip policy` tree.
///
/// The tree holds an object per policy: a description, a permit and a rate limit it holds
/// read back as applied, and so does taking off an interface it marks `no` or not
/// `enabled`; permitting that interface does not, and neither does a permit with an
/// order, which the tree's rows do not show.
#[tokio::test]
async fn the_real_configured_policy_tree_verifies_policy_writes() -> TestResult {
    let builder = FakeRouter::builder(Profile::new(Model::Kn1811, Firmware::V5_1)?)
        .rc_fixture("/ip/policy", real_configured_policies()?);
    let fixture = Fixture::spawn_builder(builder, None).await?;
    let router = fixture.context();
    let operations = [
        plan::description(router, "Policy0", Some("policy-0"))?,
        plan::permit(router, "Policy0", &PolicyPermit::new("ISP"), true)?,
        plan::permit(router, "Policy1", &PolicyPermit::new("ISP"), false)?,
        plan::permit(router, "Policy1", &PolicyPermit::new("Bridge0"), false)?,
        plan::rate_limit(
            router,
            "Policy2",
            &PolicyRateLimit::fixed("ISP", RateDirection::Input, 1024),
            true,
        )?,
        plan::rate_limit(
            router,
            "Policy0",
            &PolicyRateLimit::automatic("ISP", RateDirection::Output),
            true,
        )?,
    ];
    let mut changes = fixture.changes().await?;

    for operation in &operations {
        let outcome = apply::apply(&mut changes, router, operation).await;
        assert!(outcome.is_ok(), "{operation:?}: {outcome:?}");
    }
    let refused = [
        (
            plan::permit(router, "Policy1", &PolicyPermit::new("ISP"), true)?,
            "/ip/policy/Policy1",
        ),
        (
            plan::permit(
                router,
                "Policy0",
                &PolicyPermit::new("Bridge0").with_order(1),
                true,
            )?,
            "/ip/policy/Policy0/permit/order",
        ),
        (
            plan::permit(
                router,
                "Policy0",
                &PolicyPermit::new("PPPoE0").with_order(1),
                true,
            )?,
            "/ip/policy/Policy0",
        ),
    ];
    for (operation, expected) in &refused {
        let outcome = apply::apply(&mut changes, router, operation).await;

        assert!(
            matches!(
                &outcome,
                Err(DomainError::Workflow(WorkflowError::VerificationFailed { field }))
                    if field == expected
            ),
            "{operation:?}: {outcome:?}"
        );
    }
    drop(changes);
    fixture.shutdown().await?;
    Ok(())
}
