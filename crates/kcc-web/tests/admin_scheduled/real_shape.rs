//! The policy-switch choices over a real 5.1.10 policy answer (synthetic values).

use kcc_testkit::{FakeRouter, model::Profile};
use serde_json::Value;

use crate::{fixture::Scheduled, stub::Stub, support::outcome::TestResult};

/// Todo 16: the policy-switch dialog offers every policy of the router's name-keyed
/// `show ip policy` answer.
#[tokio::test]
async fn the_policy_switch_choices_list_the_policies_of_a_name_keyed_answer() -> TestResult {
    let answer: Value = serde_json::from_str(include_str!(
        "../../../kcc-testkit/fixtures/KN-1811/real-5.1.10/show-ip-policy.json"
    ))?;
    let builder = FakeRouter::builder(Profile::default()).show_fixture("ip/policy", answer);
    let fixture = Scheduled::over(Some(Stub::new()), builder).await?;
    let admin = fixture.login("admin").await?;

    let dialog = fixture
        .html(
            "/ui/admin/scheduled/new?router=home&kind=policy_switch",
            &admin,
        )
        .await?;

    for name in ["Policy0", "Policy1", "Policy2"] {
        assert!(
            dialog.contains(&format!("<option value=\"{name}\">")),
            "{name}: {dialog}"
        );
    }
    Ok(())
}

/// Todo 29: the policy-switch choices list the clients and policies of real answers.
///
/// Over a real-shaped `{"host":[...]}` answer and the name-keyed policy answer the dialog
/// lists the registered clients by name and MAC and every policy, and leaves out the
/// unregistered client.
#[tokio::test]
async fn the_policy_switch_choices_list_registered_clients_of_a_real_shaped_hotspot() -> TestResult
{
    let hotspot: Value = serde_json::from_str(include_str!(
        "../../../kcc-testkit/fixtures/KN-1811/real-5.1.10/show-ip-hotspot.json"
    ))?;
    let policies: Value = serde_json::from_str(include_str!(
        "../../../kcc-testkit/fixtures/KN-1811/real-5.1.10/show-ip-policy.json"
    ))?;
    let builder = FakeRouter::builder(Profile::default())
        .show_fixture("ip/hotspot", hotspot)
        .show_fixture("ip/policy", policies);
    let fixture = Scheduled::over(Some(Stub::new()), builder).await?;
    let admin = fixture.login("admin").await?;

    let dialog = fixture
        .html(
            "/ui/admin/scheduled/new?router=home&kind=policy_switch",
            &admin,
        )
        .await?;

    for (mac, name) in [
        ("02:00:00:00:13:01", "host-1"),
        ("02:00:00:00:13:03", "host-3"),
    ] {
        let option = format!("<option value=\"{mac}\">{name} ({mac})</option>");
        assert!(dialog.contains(&option), "{option}: {dialog}");
    }
    assert!(
        !dialog.contains("02:00:00:00:13:02"),
        "unregistered: {dialog}"
    );
    for name in ["Policy0", "Policy1", "Policy2"] {
        assert!(
            dialog.contains(&format!("<option value=\"{name}\">")),
            "{name}: {dialog}"
        );
    }
    Ok(())
}
