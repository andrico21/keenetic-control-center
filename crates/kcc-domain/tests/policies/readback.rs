//! The policy read-back never reports a change the configured policy does not show: an
//! ordered permit needs its order, and a removal needs every row of its setting gone.

use kcc_app::workflow::WorkflowError;
use kcc_domain::{
    ChangeOp, DomainError, RouterCtx,
    policies::{
        change::{apply, plan},
        model::{PolicyPermit, PolicyRateLimit, PolicyRoute, RateDirection},
    },
};
use kcc_testkit::{
    FakeRouter,
    model::{Firmware, Model, Profile},
};
use serde_json::{Value, json};

use crate::support::{Fixture, TestResult};

/// What `apply` returned for `operation` over a router whose configured policies are the
/// static `tree`: `Ok(())`, or its error.
async fn applied(
    tree: Value,
    operation: impl FnOnce(&RouterCtx) -> Result<ChangeOp, DomainError>,
) -> TestResult<Result<(), DomainError>> {
    let builder = FakeRouter::builder(Profile::new(Model::Kn1811, Firmware::V5_1)?)
        .rc_fixture("/ip/policy", tree);
    let fixture = Fixture::spawn_builder(builder, None).await?;
    let router = fixture.context();
    let planned = operation(router)?;
    let mut changes = fixture.changes().await?;

    let outcome = apply::apply(&mut changes, router, &planned).await;

    drop(changes);
    fixture.shutdown().await?;
    Ok(outcome.map(drop))
}

/// The field of the verification error `apply` returned for `operation` over a router
/// whose configured policy `Policy7` is the static `entry`, or `None` when it succeeded.
async fn failed_field(
    entry: Value,
    operation: impl FnOnce(&RouterCtx) -> Result<ChangeOp, DomainError>,
) -> TestResult<Option<String>> {
    match applied(json!({"Policy7": entry}), operation).await? {
        Ok(()) => Ok(None),
        Err(DomainError::Workflow(WorkflowError::VerificationFailed { field })) => Ok(Some(field)),
        Err(other) => Err(format!("expected a verification failure, got {other:?}").into()),
    }
}

/// Removing the route to `198.51.100.0/24` through `ISP`, with `metric` when given.
fn removed_route(metric: Option<u32>) -> impl FnOnce(&RouterCtx) -> Result<ChangeOp, DomainError> {
    move |router| {
        let network = PolicyRoute::network("198.51.100.0", "255.255.255.0", "ISP");
        let removed = match metric {
            Some(value) => network.with_metric(value),
            None => network,
        };
        plan::route(router, "Policy7", &removed, false)
    }
}

/// An ordered permit of `interface`.
fn ordered(interface: &str, order: u32) -> PolicyPermit {
    PolicyPermit::new(interface).with_order(order)
}

/// Todo 16: an ordered permit is never verified by the interface's presence alone.
///
/// A permit row without an order (the 5.1.10 object form) cannot show the order, and a
/// row with another order shows a different one: both fail, naming the order. An
/// interface the policy does not permit at all fails on the policy.
#[tokio::test]
async fn an_ordered_permit_needs_its_order_in_the_read_back() -> TestResult {
    let object = json!({"permit": [{"enabled": true, "interface": "ISP", "no": false}]});
    let words = json!([["permit", "global", "ISP", "order", "0"]]);
    let order_field = Some("/ip/policy/Policy7/permit/order".to_owned());
    for entry in [object.clone(), words] {
        let field = failed_field(entry, |router| {
            plan::permit(router, "Policy7", &ordered("ISP", 5), true)
        })
        .await?;
        assert_eq!(field, order_field);
    }
    let absent = failed_field(object, |router| {
        plan::permit(router, "Policy7", &ordered("PPPoE0", 1), true)
    })
    .await?;
    assert_eq!(absent, Some("/ip/policy/Policy7".to_owned()));
    Ok(())
}

/// Todo 16: an ordered permit whose order the configured policy shows reads back as
/// applied, over the fake's own write and object projection.
#[tokio::test]
async fn an_ordered_permit_the_router_keeps_reads_back_as_applied() -> TestResult {
    let fixture = Fixture::spawn_builder(
        FakeRouter::builder(Profile::new(Model::Kn1811, Firmware::V5_1)?),
        None,
    )
    .await?;
    let router = fixture.context();
    let mut changes = fixture.changes().await?;

    for operation in [
        plan::create(router, "Policy7")?,
        plan::permit(router, "Policy7", &PolicyPermit::new("ISP"), true)?,
        plan::permit(router, "Policy7", &ordered("Bridge0", 1), true)?,
    ] {
        let outcome = apply::apply(&mut changes, router, &operation).await;
        assert!(outcome.is_ok(), "{operation:?}: {outcome:?}");
    }

    drop(changes);
    fixture.shutdown().await?;
    Ok(())
}

/// Todo 16: a removal reads back as applied only when no row of its setting remains,
/// whatever value the row holds, in the object form and in the command words alike.
#[tokio::test]
async fn a_removal_is_verified_by_the_setting_not_by_the_row() -> TestResult {
    let removed_description = |router: &RouterCtx| plan::description(router, "Policy7", None);
    let removed_automatic = |router: &RouterCtx| {
        plan::rate_limit(
            router,
            "Policy7",
            &PolicyRateLimit::automatic("ISP", RateDirection::Input),
            false,
        )
    };
    let removed_fixed = |router: &RouterCtx| {
        plan::rate_limit(
            router,
            "Policy7",
            &PolicyRateLimit::fixed("ISP", RateDirection::Input, 7),
            false,
        )
    };
    let limited = json!({"rate-limit": [{"interface": "ISP", "input": {"rate": "1024"}}]});
    let routed = json!({"route": [
        {"network": "198.51.100.0", "mask": "255.255.255.0", "interface": "ISP", "metric": 5_u32}
    ]});
    let policy = Some("/ip/policy/Policy7".to_owned());

    let outcomes = [
        failed_field(json!({"description": "keep"}), removed_description).await?,
        failed_field(json!([["description", "keep"]]), removed_description).await?,
        failed_field(limited.clone(), removed_automatic).await?,
        failed_field(limited, removed_fixed).await?,
        failed_field(
            json!([["permit", "global", "ISP", "order", "0"]]),
            |router| plan::permit(router, "Policy7", &ordered("ISP", 2), false),
        )
        .await?,
        failed_field(
            json!({"permit": [{"enabled": true, "interface": "ISP"}]}),
            |router| plan::permit(router, "Policy7", &ordered("ISP", 2), false),
        )
        .await?,
        failed_field(routed.clone(), removed_route(Some(9))).await?,
        failed_field(routed, removed_route(None)).await?,
    ];

    for (index, outcome) in outcomes.into_iter().enumerate() {
        assert_eq!(outcome, policy, "removal {index}");
    }
    let output_only = json!({"rate-limit": [{"interface": "ISP", "output": {"auto": true}}]});
    let gone = [
        failed_field(
            json!({"permit": [{"enabled": true, "interface": "ISP", "no": true}]}),
            |router| plan::permit(router, "Policy7", &ordered("ISP", 2), false),
        )
        .await?,
        failed_field(json!({"description": "keep"}), removed_route(Some(9))).await?,
        failed_field(output_only, removed_automatic).await?,
    ];
    for (index, outcome) in gone.into_iter().enumerate() {
        assert_eq!(outcome, None, "gone {index}");
    }
    Ok(())
}

/// Todo 16: a deleted policy reads back as deleted only when the configured policies no
/// longer hold it.
#[tokio::test]
async fn a_deleted_policy_is_verified_by_its_absence() -> TestResult {
    let removed = |router: &RouterCtx| plan::remove(router, "Policy7");

    let kept = failed_field(json!({"description": "keep"}), removed).await?;
    let gone = applied(json!({"Policy8": {"description": "keep"}}), removed).await?;

    assert_eq!(kept, Some("/ip/policy/Policy7".to_owned()));
    assert!(gone.is_ok(), "{gone:?}");
    Ok(())
}

/// Todo 16: a documented setting kcc does not write never blocks kcc's own writes.
///
/// A policy holding an IPv6 route or `permit auto` still verifies a description write,
/// while a member no catalog documents is still refused.
#[tokio::test]
async fn a_documented_member_kcc_does_not_write_does_not_block_a_write() -> TestResult {
    let described = |router: &RouterCtx| plan::description(router, "Policy7", Some("policy-7"));
    let route6 = json!({"route": [{"prefix": "2001:db8:1::/64", "interface": "ISP"}]});

    for entry in [
        json!({"description": "policy-7", "ipv6": route6}),
        json!({"description": "policy-7", "permit": [{"auto": true}]}),
        json!({"description": "policy-7", "permit": [{"auto": true, "no": true}]}),
    ] {
        assert_eq!(failed_field(entry, described).await?, None);
    }
    let unknown = json!({"Policy7": {"description": "policy-7", "member-9": true}});
    let refused = applied(unknown, described).await?;
    assert!(
        matches!(refused, Err(DomainError::InvalidResponse)),
        "{refused:?}"
    );
    Ok(())
}

/// The configured policy `Policy7` holding one route to `198.51.100.0/24` through `ISP`
/// with the extra members `flags`.
fn flagged_route(flags: &Value) -> TestResult<Value> {
    let mut row = json!({"network": "198.51.100.0", "mask": "255.255.255.0", "interface": "ISP"});
    let (Some(fields), Some(extra)) = (row.as_object_mut(), flags.as_object()) else {
        return Err("a route row and its flags are objects".into());
    };
    fields.extend(extra.clone());
    Ok(json!({"route": [row]}))
}

/// Todo 16 follow-up: a policy route the router keeps as `auto` or `reject` never reads
/// back as kcc's plain route, which writes neither word.
///
/// Adding the plain route over such a row fails, a row with both flags `false` verifies
/// it, a flag that is not a boolean is refused, and removing the plain route still fails
/// while a row with its destination and next hop remains, flagged or not.
#[tokio::test]
async fn a_policy_route_reads_back_with_its_auto_and_reject_flags() -> TestResult {
    let added = |router: &RouterCtx| {
        let route = PolicyRoute::network("198.51.100.0", "255.255.255.0", "ISP");
        plan::route(router, "Policy7", &route, true)
    };
    let policy = Some("/ip/policy/Policy7".to_owned());

    for flags in [json!({"reject": true}), json!({"auto": true})] {
        let entry = flagged_route(&flags)?;
        assert_eq!(failed_field(entry, added).await?, policy, "add {flags}");
    }
    for flags in [json!({}), json!({"auto": false, "reject": false})] {
        let entry = flagged_route(&flags)?;
        assert_eq!(failed_field(entry, added).await?, None, "add {flags}");
    }
    for flags in [json!({"reject": "true"}), json!({"auto": 1_u32})] {
        let tree = json!({"Policy7": flagged_route(&flags)?});
        let refused = applied(tree, added).await?;
        let invalid = matches!(refused, Err(DomainError::InvalidResponse));
        assert!(invalid, "{flags}: {refused:?}");
    }
    for flags in [
        json!({"reject": true}),
        json!({"auto": true, "metric": 5_u32, "reject": true}),
    ] {
        let entry = flagged_route(&flags)?;
        let removed = failed_field(entry, removed_route(None)).await?;
        assert_eq!(removed, policy, "remove {flags}");
    }
    let other_hop = json!({"route": [{"network": "198.51.100.0", "mask": "255.255.255.0",
        "interface": "PPPoE0", "reject": true}]});
    assert_eq!(failed_field(other_hop, removed_route(None)).await?, None);
    Ok(())
}
