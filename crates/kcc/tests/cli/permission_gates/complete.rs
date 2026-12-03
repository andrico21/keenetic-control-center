//! `kcc rci complete` needs the `Read` permission on the router and nothing else.

use kcc_app::permissions::Permission;

use super::{TestResult, add_role, lab};

/// A role holding `Read` completes.
// NOT cancel-safe: fixture writes may apply before cancellation.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn read_alone_completes() -> TestResult {
    let (env, handle, _address) = lab("router", "reader").await?;
    add_role(&env, "reader", &[Permission::Read])?;
    let run = env.kcc(&["rci", "complete", "show i"])?;
    assert_eq!(run.code, 0_i32, "{run:?}");
    handle.shutdown().await?;
    Ok(())
}

/// A role without `Read` is refused before any router request.
// NOT cancel-safe: fixture writes may apply before cancellation.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_role_without_read_is_refused_before_any_router_request() -> TestResult {
    let (env, handle, _address) = lab("router", "blind").await?;
    add_role(&env, "blind", &[Permission::Write])?;
    let before = handle.request_log().len();
    let refused = env.kcc(&["rci", "complete", "show i"])?;
    assert_eq!(refused.code, 10_i32, "{refused:?}");
    assert_eq!(
        handle.request_log().len(),
        before,
        "a refused completion sends no request"
    );
    handle.shutdown().await?;
    Ok(())
}
