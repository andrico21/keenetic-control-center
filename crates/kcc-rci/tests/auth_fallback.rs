//! Sign-in against the router shapes of KeeneticOS 5.2.2 and its neighbours: a realm-less ndw4
//! offer beside ndw2 signs in with ndw4; an ndw4 header without an endpoint is passed over for
//! ndw2 (once-warned) in automatic mode only; a failed ndw4 exchange never continues with ndw2.
//! A first ndw4 phase that refuses the login is `auth_login_refused`'s.

#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
#![expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
#![expect(
    clippy::tests_outside_test_module,
    reason = "this integration-test crate contains only tests"
)]

#[path = "support/sign_in.rs"]
mod sign_in;

extern crate alloc;

use alloc::sync::Arc;
use core::{error::Error, sync::atomic::Ordering};

use kcc_rci::{AuthError, RciError, auth_options::Mode, observe::LoginScheme};
use kcc_testkit::{
    auth_fixture::{Ndw4Header, Options as Fixture},
    log_capture,
};
use reqwest::StatusCode;
use serde_json::json;
use sign_in::{LOG_ID, Schemes, Spawned, fixture, manager, passed_over};

/// Fallible integration-test result.
type TestResult = Result<(), Box<dyn Error + Send + Sync>>;

/// A named way the fake router fails the ndw4 exchange.
type Fault = (&'static str, fn(&mut Fixture));

/// A fixture without faults.
async fn clean(shape: Ndw4Header) -> Spawned {
    fixture(shape, |_options| {}).await
}

/// A realm-less ndw4 offer is signed in to with ndw4 in automatic and in explicit ndw4 mode.
///
/// The offer is the real 5.2.2 shape (`endpoint="/auth"` and `data`, beside a complete ndw2
/// challenge): the Argon2 exchange runs, a request works and nothing is warned about.
// NOT cancel-safe: owns a local router per mode.
#[tokio::test]
async fn a_realm_less_ndw4_offer_signs_in_with_ndw4() -> TestResult {
    for mode in [Mode::Auto, Mode::Ndw4] {
        let (logs, _guard) = log_capture::start();
        let (address, handle, counts) = clean(Ndw4Header::Keenetic52).await?;
        let schemes = Arc::new(Schemes::default());

        let response = manager(address, mode, &schemes)
            .await?
            .get("/rci/show/version")
            .await?;

        assert_eq!(response.status(), StatusCode::OK, "{mode:?}");
        assert_eq!(schemes.seen(), vec![Some(LoginScheme::Ndw4)], "{mode:?}");
        assert_eq!(counts.phase_two.load(Ordering::SeqCst), 1, "{mode:?}");
        assert_eq!(counts.phase_three.load(Ordering::SeqCst), 1, "{mode:?}");
        assert_eq!(counts.ndw2_posts.load(Ordering::SeqCst), 0, "{mode:?}");
        assert_eq!(logs.lines_at("WARN"), Vec::<String>::new(), "{mode:?}");
        handle.shutdown().await?;
    }
    Ok(())
}

/// A failed ndw4 exchange on the real 5.2.2 shape never continues with ndw2.
///
/// Whatever the fake router does to the exchange, the ndw2 password POST is never sent.
// NOT cancel-safe: owns a local router per fault.
#[tokio::test]
async fn a_failed_realm_less_ndw4_exchange_never_falls_back_to_ndw2() -> TestResult {
    let faults: [Fault; 3] = [
        ("forged server signature", |options| {
            options.tamper_signature = true;
        }),
        ("router refuses every phase", |options| {
            options.short_error = true;
        }),
        ("cost above the local ceiling", |options| {
            options.iterations = json!(17_u32);
        }),
    ];
    for (name, fault) in faults {
        let (logs, _guard) = log_capture::start();
        let (address, handle, counts) = fixture(Ndw4Header::Keenetic52, fault).await?;
        let schemes = Arc::new(Schemes::default());

        let result = manager(address, Mode::Auto, &schemes)
            .await?
            .ensure_session()
            .await;

        assert!(
            matches!(result, Err(RciError::Auth(_))),
            "{name}: {result:?}"
        );
        assert_eq!(counts.ndw2_posts.load(Ordering::SeqCst), 0, "{name}");
        assert_eq!(schemes.seen(), vec![None], "{name}");
        assert_eq!(passed_over(&logs), Vec::<String>::new(), "{name}");
        handle.shutdown().await?;
    }
    Ok(())
}

/// Automatic selection signs in with ndw2 when the ndw4 header names no endpoint.
///
/// A request works across two sign-ins; one WARN line names the scheme and the reason class for
/// the router and carries no value of the header.
// NOT cancel-safe: owns a local router through the whole scenario.
#[tokio::test]
async fn auto_passes_over_an_ndw4_header_without_an_endpoint_and_warns_once() -> TestResult {
    let (logs, _guard) = log_capture::start();
    let (address, handle, counts) = clean(Ndw4Header::Unusable).await?;
    let schemes = Arc::new(Schemes::default());
    let manager = manager(address, Mode::Auto, &schemes).await?;

    let response = manager.get("/rci/show/version").await?;
    manager.logout().await;
    let again = manager.get("/rci/show/version").await?;

    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(again.status(), StatusCode::OK);
    assert_eq!(counts.ndw2_posts.load(Ordering::SeqCst), 2);
    assert_eq!(counts.phase_two.load(Ordering::SeqCst), 0);
    assert_eq!(
        schemes.seen(),
        vec![Some(LoginScheme::Ndw2), Some(LoginScheme::Ndw2)]
    );
    let warnings = logs.lines_at("WARN");
    assert_eq!(warnings.len(), 1, "{warnings:?}");
    let line = warnings.first().map_or("", String::as_str);
    assert!(
        line.contains("scheme=x-ndw4-interactive")
            && line.contains("reason=\"no_endpoint\"")
            && line.contains(&format!("router={LOG_ID}")),
        "{line}"
    );
    for value in ["fixture", "e30", "AUTHFIXTURE", "/auth"] {
        assert!(!line.contains(value), "{value} in {line}");
    }
    handle.shutdown().await?;
    Ok(())
}

/// Explicit ndw4 refuses an ndw4 header without an endpoint before any password-derived request,
/// and never tries the ndw2 the router also offers.
// NOT cancel-safe: owns a local router through the whole scenario.
#[tokio::test]
async fn explicit_ndw4_refuses_a_header_without_an_endpoint() -> TestResult {
    let (logs, _guard) = log_capture::start();
    let (address, handle, counts) = clean(Ndw4Header::Unusable).await?;
    let schemes = Arc::new(Schemes::default());

    let result = manager(address, Mode::Ndw4, &schemes)
        .await?
        .ensure_session()
        .await;

    assert!(matches!(
        result,
        Err(RciError::Auth(AuthError::Unsupported))
    ));
    assert_eq!(counts.ndw2_posts.load(Ordering::SeqCst), 0);
    assert_eq!(counts.phase_two.load(Ordering::SeqCst), 0);
    assert_eq!(schemes.seen(), vec![None]);
    assert_eq!(passed_over(&logs), Vec::<String>::new());
    handle.shutdown().await?;
    Ok(())
}

/// Explicit ndw2 signs in with ndw2 beside the realm-less ndw4 offer and never starts ndw4.
// NOT cancel-safe: owns a local router through the whole scenario.
#[tokio::test]
async fn explicit_ndw2_never_touches_ndw4() -> TestResult {
    let (logs, _guard) = log_capture::start();
    let (address, handle, counts) = clean(Ndw4Header::Keenetic52).await?;
    let schemes = Arc::new(Schemes::default());

    let response = manager(address, Mode::Ndw2, &schemes)
        .await?
        .get("/rci/show/version")
        .await?;

    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(schemes.seen(), vec![Some(LoginScheme::Ndw2)]);
    assert_eq!(counts.ndw2_posts.load(Ordering::SeqCst), 1);
    assert_eq!(counts.phase_two.load(Ordering::SeqCst), 0);
    assert_eq!(counts.phase_three.load(Ordering::SeqCst), 0);
    assert_eq!(logs.lines_at("WARN"), Vec::<String>::new());
    handle.shutdown().await?;
    Ok(())
}
