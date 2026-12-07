//! The dynamic DNS reads against the captured answers.

use kcc_domain::{RouterCtx, dyndns::read};
use kcc_testkit::capture::replay::Replay;

use crate::{
    capture::{TestResult, spawn},
    decodes,
};

/// The three dynamic DNS reads decode the committed real-shape fixtures: a profile that
/// holds only the address switch, one state row with an empty service, and the services the
/// router lists.
#[tokio::test]
#[expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
async fn the_committed_fixtures_decode_the_dynamic_dns_reads() -> TestResult {
    let (router, handle) = spawn(&Replay::committed()?).await?;

    let profiles = read::profiles(&router).await?;
    let [only] = profiles.as_slice() else {
        return Err(format!("{profiles:?}").into());
    };
    assert_eq!(only.name, "_profile-1");
    assert_eq!(only.send_address, Some(true));
    assert_eq!(only.service, None);
    assert!(!only.password_set);

    let state = read::state(&router).await?;
    let [row] = state.as_slice() else {
        return Err(format!("{state:?}").into());
    };
    assert_eq!(row.profile.as_deref(), Some("_profile-1"));
    assert_eq!(row.service.as_deref(), Some(""));
    assert!(row.status.is_some() && row.message6.is_some() && row.regtime.is_some());

    let updaters = read::updaters(&router).await?;
    let types: Vec<_> = updaters
        .iter()
        .map(|updater| updater.service.as_deref())
        .collect();
    assert_eq!(types, [Some("duckdns"), Some("noip"), Some("rucenter")]);
    assert!(
        updaters
            .iter()
            .all(|updater| updater.url.is_some() && updater.api.is_some())
    );
    handle.shutdown().await?;
    Ok(())
}

#[tokio::test]
#[ignore = "needs KCC_LIVE_CAPTURE_DIR"]
async fn live_dyndns_profiles() -> TestResult {
    decodes(async |router: &RouterCtx| read::profiles(router).await).await
}

#[tokio::test]
#[ignore = "needs KCC_LIVE_CAPTURE_DIR"]
async fn live_dyndns_state() -> TestResult {
    decodes(async |router: &RouterCtx| read::state(router).await).await
}

#[tokio::test]
#[ignore = "needs KCC_LIVE_CAPTURE_DIR"]
async fn live_dyndns_updaters() -> TestResult {
    decodes(async |router: &RouterCtx| read::updaters(router).await).await
}
