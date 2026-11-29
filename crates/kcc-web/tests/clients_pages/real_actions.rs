//! Client actions on a router answering the real KN-1811 5.1.10 `show ip hotspot` shape.

use axum::http::StatusCode;
use kcc_testkit::{
    FakeRouter,
    model::{Firmware, Model, Profile},
};
use serde_json::Value;

use crate::support::{
    outcome::TestResult,
    page::{form, text},
    web::Fixture,
};

/// The real-shape fixture's unregistered client.
const CLIENT: &str = "02:00:00:00:13:02";

/// `action` on [`CLIENT`].
fn action(action: &str) -> String {
    format!(
        "/ui/r/home/clients/{action}?mac={}",
        CLIENT.replace(':', "%3A")
    )
}

/// Todo 29: an access change and a policy change on a client of a real-shaped
/// `{"host":[...]}` answer are applied, read back and audited as successes.
///
/// The fixture lists the client as `deny`, so the `permit` read-back can fail.
#[tokio::test]
async fn access_and_policy_changes_apply_on_a_real_shaped_hotspot() -> TestResult {
    let hotspot: Value = serde_json::from_str(include_str!(
        "../../../kcc-testkit/fixtures/KN-1811/real-5.1.10/show-ip-hotspot.json"
    ))?;
    let fake = FakeRouter::builder(Profile::new(Model::Kn1811, Firmware::V5_1)?)
        .show_fixture("ip/hotspot", hotspot)
        .reached_directly()
        .build()?;
    let fixture = Fixture::with_router(fake).await?;
    let operator = fixture.login("operator").await?;

    for (slug, value, line, audit) in [
        (
            "access",
            "permit",
            format!("ip hotspot host {CLIENT} permit"),
            "web.clients_access",
        ),
        (
            "policy",
            "Policy0",
            format!("ip hotspot host {CLIENT} policy Policy0"),
            "web.clients_policy",
        ),
    ] {
        let response = fixture
            .post(&action(slug), &operator, &form(&[("value", value)]))
            .await?;
        assert_eq!(response.status(), StatusCode::OK, "{slug}");
        drop(text(response).await?);
        let running = fixture.handle().running_config_text();
        assert!(running.contains(&line), "{slug}: {running}");
        assert!(fixture.audited(audit, "success")?, "{slug}: audited");
    }
    Ok(())
}
