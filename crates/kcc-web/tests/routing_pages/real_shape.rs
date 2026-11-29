//! The routing pages over the answers of a real 5.1.10 router (synthetic values).

use axum::http::StatusCode;
use kcc_i18n::keys;
use kcc_testkit::{FakeRouter, model::Profile};
use serde_json::Value;

use crate::{
    get, post,
    support::{
        outcome::TestResult,
        page::{en, html},
        web::{Browser, Fixture},
    },
};

/// The pages over a fake router answering `path` with the real-shape `fixture`.
async fn over(path: &str, fixture: &str) -> TestResult<Fixture> {
    let answer: Value = serde_json::from_str(fixture)?;
    Fixture::with_router(
        FakeRouter::builder(Profile::default())
            .show_fixture(path, answer)
            .reached_directly()
            .build()?,
    )
    .await
}

/// Todo 16: the policies page lists every policy of the router's name-keyed answer.
#[tokio::test]
async fn the_policies_page_lists_the_policies_of_a_name_keyed_answer() -> TestResult {
    let fixture = over(
        "ip/policy",
        include_str!("../../../kcc-testkit/fixtures/KN-1811/real-5.1.10/show-ip-policy.json"),
    )
    .await?;
    let viewer = fixture.login("viewer").await?;

    let page = get(
        &fixture,
        &viewer,
        "/ui/r/home/routing/policies",
        StatusCode::OK,
    )
    .await?;

    for name in ["Policy0", "Policy1", "Policy2", "policy-1"] {
        assert!(page.contains(name), "{name}: {page}");
    }
    Ok(())
}

/// Todo 16: the IPv6 routing table shows the routes of the router's `route6` envelope.
#[tokio::test]
async fn the_ipv6_table_shows_the_routes_of_the_route6_envelope() -> TestResult {
    let fixture = over(
        "ipv6/route",
        include_str!("../../../kcc-testkit/fixtures/KN-1811/real-5.1.10/show-ipv6-route.json"),
    )
    .await?;
    let viewer = fixture.login("viewer").await?;

    let table = get(
        &fixture,
        &viewer,
        "/ui/r/home/routing/table/ipv6",
        StatusCode::OK,
    )
    .await?;

    for destination in ["2001:db8:1::/64", "2001:db8:2::/64", "kernel"] {
        assert!(table.contains(destination), "{destination}: {table}");
    }
    Ok(())
}

/// The real-shape `show rc ip policy` tree's policies (synthetic values).
fn real_configured_policies() -> TestResult<Value> {
    let tree: Value = serde_json::from_str(include_str!(
        "../../../kcc-testkit/fixtures/KN-1811/real-5.1.10/show-rc-ip-policy.json"
    ))?;
    Ok(tree.pointer("/ip/policy").cloned().ok_or("no /ip/policy")?)
}

/// A fixture, and `admin` signed in, over a router whose configured policies are
/// `configured` over the real-shape `show ip policy` answer.
async fn policies_fixture(configured: Value) -> TestResult<(Fixture, Browser)> {
    let listed: Value = serde_json::from_str(include_str!(
        "../../../kcc-testkit/fixtures/KN-1811/real-5.1.10/show-ip-policy.json"
    ))?;
    let fixture = Fixture::with_router(
        FakeRouter::builder(Profile::default())
            .show_fixture("ip/policy", listed)
            .rc_fixture("/ip/policy", configured)
            .reached_directly()
            .build()?,
    )
    .await?;
    let admin = fixture.login("admin").await?;
    Ok((fixture, admin))
}

/// The policies page, as `admin` sees it, of a router whose configured policies are
/// `configured` over the real-shape `show ip policy` answer.
async fn policies_page(configured: Value) -> TestResult<String> {
    let (fixture, admin) = policies_fixture(configured).await?;
    get(&fixture, &admin, PAGE, StatusCode::OK).await
}

/// The policies page.
const PAGE: &str = "/ui/r/home/routing/policies";

/// Where the Remove action of a permitted interface points.
const REMOVE: &str = "/ui/r/home/routing/policy/unpermit?name=";

/// Todo 16: the policies page lists the permits of the real `show rc ip policy` tree.
///
/// The tree holds an object per policy; each permitted interface has Remove, and an
/// interface the tree marks `no` or not `enabled` is not listed.
#[tokio::test]
async fn the_policies_page_lists_the_permits_of_the_real_configured_tree() -> TestResult {
    let page = policies_page(real_configured_policies()?).await?;

    for (policy, interface) in [
        ("Policy0", "ISP"),
        ("Policy0", "Bridge0"),
        ("Policy2", "ISP"),
        ("Policy2", "Bridge0"),
    ] {
        let href = html(&format!("{REMOVE}{policy}&interface={interface}"));
        assert!(page.contains(&href), "{href}: {page}");
    }
    let denied = html(&format!("{REMOVE}Policy1&"));
    assert!(!page.contains(&denied), "{denied}: {page}");
    Ok(())
}

/// The real-shape configured tree with `member` set to `value` on `Policy1`.
fn with_member(member: &str, value: Value) -> TestResult<Value> {
    let mut configured = real_configured_policies()?;
    let policy = configured
        .pointer_mut("/Policy1")
        .and_then(Value::as_object_mut)
        .ok_or("no Policy1")?;
    drop(policy.insert(member.to_owned(), value));
    Ok(configured)
}

/// The contents of the data cells of the policy row headed `name` on `page`, in order.
fn data_cells<'page>(page: &'page str, name: &str) -> TestResult<Vec<&'page str>> {
    let head = format!(">{name}</th>");
    let row = page
        .split_once(&head)
        .and_then(|(_, rest)| rest.split_once("</tr>"))
        .ok_or_else(|| format!("no row for {name}"))?
        .0;
    row.split("<td")
        .skip(1)
        .map(|cell| {
            cell.split_once('>')
                .and_then(|(_, rest)| rest.split_once("</td>"))
                .map(|(inner, _)| inner)
                .ok_or_else(|| format!("an unclosed cell in {name}").into())
        })
        .collect()
}

/// Todo 16: a configured policy with a member kcc does not know is unreadable on its own.
///
/// Its row says so and offers no action, its dialogs and changes are refused, and every
/// other policy keeps its interfaces, its actions, its dialogs and its changes. Todo 16
/// follow-up: its multipath cell states no value kcc could not read.
#[tokio::test]
async fn a_configured_policy_with_an_unknown_member_is_unreadable_alone() -> TestResult {
    let (fixture, admin) = policies_fixture(with_member("member-9", Value::Bool(true))?).await?;
    let unreadable = en(keys::WEB_KIT_UNREADABLE);

    let page = get(&fixture, &admin, PAGE, StatusCode::OK).await?;

    for name in ["Policy0", "Policy1", "Policy2", "policy-1"] {
        assert!(page.contains(name), "{name}: {page}");
    }
    assert_eq!(page.matches(&unreadable).count(), 1, "{page}");
    for href in [
        format!("{REMOVE}Policy0&interface=ISP"),
        format!("{REMOVE}Policy2&interface=Bridge0"),
        "/ui/r/home/routing/policy/description?name=Policy0".to_owned(),
    ] {
        assert!(page.contains(&html(&href)), "{href}: {page}");
    }
    assert!(!page.contains("?name=Policy1"), "{page}");
    let muted = |key| format!(r#"<span class="muted">{}</span>"#, en(key));
    for (name, multipath) in [
        ("Policy0", muted(keys::COMMON_DISABLED)),
        ("Policy1", muted(keys::WEB_KIT_NOT_REPORTED)),
    ] {
        let cells = data_cells(&page, name)?;
        assert_eq!(
            cells.get(2).copied(),
            Some(multipath.as_str()),
            "{name}: {cells:?}"
        );
    }
    for (name, refused) in [("Policy0", false), ("Policy1", true)] {
        let dialog = format!("/ui/r/home/routing/policy/permit?name={name}");
        let opened = get(&fixture, &admin, &dialog, StatusCode::OK).await?;
        assert_eq!(opened.contains(&unreadable), refused, "{name}: {opened}");
        let describe = format!("/ui/r/home/routing/policy/description?name={name}");
        let fields = [("description", "policy-0")];
        let sent = post(&fixture, &admin, (&describe, &fields), StatusCode::OK).await?;
        let done = sent.contains(&en(keys::WEB_KIT_DONE_UNSAVED));
        assert_eq!(done, !refused, "{name}: {sent}");
    }
    Ok(())
}

/// Todo 16: a configured policy holding IPv6 routes, which the catalog documents and kcc
/// does not edit, reads like any other policy.
#[tokio::test]
async fn a_configured_policy_with_ipv6_routes_keeps_its_row() -> TestResult {
    let routes = serde_json::json!({"route": [{"prefix": "2001:db8:1::/64", "interface": "ISP"}]});

    let page = policies_page(with_member("ipv6", routes)?).await?;

    assert!(!page.contains(&en(keys::WEB_KIT_UNREADABLE)), "{page}");
    let href = html("/ui/r/home/routing/policy/description?name=Policy1");
    assert!(page.contains(&href), "{href}: {page}");
    Ok(())
}
