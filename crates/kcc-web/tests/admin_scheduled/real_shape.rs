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
