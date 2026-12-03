//! `kcc rci complete` shows the router's text as every router answer is shown: masked for
//! a role without `RevealSecrets` on the router, as written for one that holds it
//! (todo 41 fix round).

use core::error::Error;

use kcc_app::permissions::Permission;
use kcc_testkit::{DEFAULT_PASSWORD, FakeRouter, FaultInjection, Handle, model::Profile};
use serde_json::{Value, json};

use super::{
    permission_gates::add_role,
    support::{Env, TestResult, router},
};

/// A secret as a router would write it, built at run time.
fn blob() -> String {
    format!("{} {}", "ns3", "A".repeat(24))
}

/// A fake router that answers `show ` with the secret as a keyword, a description and the
/// hint, and an environment whose principal is the role `reader` holding `permissions`.
async fn lab(permissions: &[Permission]) -> Result<(Env, Handle), Box<dyn Error>> {
    let secret = blob();
    let planted = json!({
        "hint": secret,
        "command": {
            "probe": {"description": secret},
            secret.clone(): {"description": "x"},
        },
    });
    let (address, handle) = FakeRouter::builder(Profile::default())
        .faults(FaultInjection::default().help_answer("show ", planted))
        .build()?
        .serve(([127, 0, 0, 1], 0).into())
        .await?;
    let env = Env::new("")?;
    let password = env.write("router.password", DEFAULT_PASSWORD)?;
    env.write_config(&format!(
        "[cli]\nrole = \"reader\"\n{}",
        router("lab-1", address, &password)
    ))?;
    add_role(&env, "reader", permissions)?;
    Ok((env, handle))
}

/// Without `RevealSecrets` neither the text nor the JSON carries the secret.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn router_text_is_masked_without_reveal_secrets() -> TestResult {
    let (env, handle) = lab(&[Permission::Read]).await?;
    let text = env.kcc(&["rci", "complete", "show "])?;
    let json = env.kcc(&["--json", "rci", "complete", "show "])?;
    for run in [&text, &json] {
        assert_eq!(run.code, 0_i32, "{run:?}");
        assert!(
            !run.stdout.contains("AAAAAAAA") && run.stdout.contains("probe"),
            "{run:?}"
        );
    }
    let answer: Value = serde_json::from_str(&json.stdout)?;
    assert!(
        answer.pointer("/completions/0/keyword").is_some(),
        "the JSON still lists the keywords: {answer}"
    );
    handle.shutdown().await?;
    Ok(())
}

/// With `RevealSecrets` the answer is shown as the router wrote it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn router_text_is_shown_with_reveal_secrets() -> TestResult {
    let (env, handle) = lab(&[Permission::Read, Permission::RevealSecrets]).await?;
    let run = env.kcc(&["rci", "complete", "show "])?;
    assert_eq!(run.code, 0_i32, "{run:?}");
    assert!(
        run.stdout.matches(&"A".repeat(24)).count() >= 3,
        "the keyword, the description and the hint: {run:?}"
    );
    handle.shutdown().await?;
    Ok(())
}
