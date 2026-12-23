//! Sign-in to a router that refuses the login at the first ndw4 phase, as KeeneticOS 5.2 does for
//! an account whose password predates 5.2: automatic selection signs in with ndw2 and remembers the
//! refusal (shared with the client's background sessions) until ndw2 refuses the password;
//! explicit ndw4 never falls back.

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

use kcc_rci::{
    AuthError, OutboundPolicy, RciClient, RciClientOptions, RciError, RciPath,
    auth::Credentials,
    auth_options::{Mode, Options},
    observe::LoginScheme,
};
use kcc_testkit::{
    auth_fixture::Ndw4Header, log_capture, ndw4_account::Ndw4Account,
    outbound::connect_manager_with_options,
};
use reqwest::StatusCode;
use secrecy::SecretString;
use serde_json::json;
use sign_in::{LOG_ID, Schemes, fixture, manager, passed_over};

/// Fallible integration-test result.
type TestResult = Result<(), Box<dyn Error + Send + Sync>>;

/// Automatic selection signs in with ndw2 when ndw4 refuses the login, and skips ndw4 next time.
///
/// A KeeneticOS 5.2.2 router refuses so an account whose password predates 5.2: ndw2 runs on a
/// fresh challenge, and the client's next sign-in goes straight to ndw2 without asking ndw4 again.
///
/// No proof is sent; the refused challenge's session is not reused (the fixture refuses ndw2 on
/// it). Across two sign-ins one WARN line names the scheme and the reason class, never a value.
// NOT cancel-safe: owns a local router through the whole scenario.
#[tokio::test]
async fn auto_signs_in_with_ndw2_when_ndw4_refuses_the_login_and_skips_ndw4_next_time() -> TestResult
{
    let (logs, _guard) = log_capture::start();
    let (address, handle, counts) = fixture(Ndw4Header::Keenetic52, |options| {
        options.ndw4_account = Ndw4Account::Legacy;
    })
    .await?;
    let schemes = Arc::new(Schemes::default());
    let manager = manager(address, Mode::Auto, &schemes).await?;

    let response = manager.get("/rci/show/version").await?;
    manager.logout().await;
    let again = manager.get("/rci/show/version").await?;

    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(again.status(), StatusCode::OK);
    assert_eq!(counts.refused_logins.load(Ordering::SeqCst), 1);
    assert_eq!(counts.auth_get.load(Ordering::SeqCst), 3);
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
            && line.contains("reason=\"login_refused\"")
            && line.contains(&format!("router={LOG_ID}")),
        "{line}"
    );
    for value in [
        "fixture",
        "e30",
        "AUTHFIXTURE",
        "admin",
        "challenge",
        "/auth",
    ] {
        assert!(!line.contains(value), "{value} in {line}");
    }
    handle.shutdown().await?;
    Ok(())
}

/// Explicit ndw4 does not sign in when the first ndw4 phase refuses the login: the error is
/// `Rejected`, the failure line names phase 1 and its class, and ndw2 is never tried.
// NOT cancel-safe: owns a local router through the whole scenario.
#[tokio::test]
async fn explicit_ndw4_never_falls_back_when_ndw4_refuses_the_login() -> TestResult {
    let (logs, _guard) = log_capture::start();
    let (address, handle, counts) = fixture(Ndw4Header::Keenetic52, |options| {
        options.ndw4_account = Ndw4Account::Legacy;
    })
    .await?;
    let schemes = Arc::new(Schemes::default());

    let result = manager(address, Mode::Ndw4, &schemes)
        .await?
        .ensure_session()
        .await;

    assert!(
        matches!(result, Err(RciError::Auth(AuthError::Rejected))),
        "{result:?}"
    );
    assert_eq!(counts.refused_logins.load(Ordering::SeqCst), 1);
    assert_eq!(counts.auth_get.load(Ordering::SeqCst), 1);
    assert_eq!(counts.ndw2_posts.load(Ordering::SeqCst), 0);
    assert_eq!(schemes.seen(), vec![None]);
    assert_eq!(passed_over(&logs), Vec::<String>::new());
    let failed = logs
        .lines_at("WARN")
        .into_iter()
        .filter(|line| line.contains("ndw4 exchange failed"))
        .collect::<Vec<_>>();
    assert_eq!(failed.len(), 1, "{failed:?}");
    let line = failed.first().map_or("", String::as_str);
    assert!(
        line.contains("phase=1") && line.contains("status=401") && line.contains("kind=no_data"),
        "{line}"
    );
    handle.shutdown().await?;
    Ok(())
}

/// After ndw2 refuses the password, automatic selection asks ndw4 again at the next sign-in, so a
/// password set again on the router (which gives the account its ndw4 form) is picked up.
// NOT cancel-safe: owns a local router through the whole scenario.
#[tokio::test]
async fn auto_asks_ndw4_again_after_ndw2_refuses_the_password() -> TestResult {
    let (address, handle, counts) = fixture(Ndw4Header::Keenetic52, |options| {
        options.ndw4_account = Ndw4Account::Legacy;
    })
    .await?;
    let credentials = Credentials::new("admin".to_owned(), SecretString::from("other".to_owned()));
    let manager = connect_manager_with_options(
        (
            format!("http://{address}").parse()?,
            &OutboundPolicy::default().with_loopback(true),
        ),
        Some(credentials),
        Options::default(),
    )
    .await?;

    let first = manager.ensure_session().await;
    let second = manager.ensure_session().await;

    for result in [first, second] {
        assert!(
            matches!(result, Err(RciError::Auth(AuthError::Rejected))),
            "{result:?}"
        );
    }
    assert_eq!(counts.refused_logins.load(Ordering::SeqCst), 2);
    assert_eq!(counts.ndw2_posts.load(Ordering::SeqCst), 2);
    handle.shutdown().await?;
    Ok(())
}

/// A client's background session shares what the client learnt: its sign-in goes straight to
/// ndw2 once ndw4 refused the client's login.
// NOT cancel-safe: owns a local router through the whole scenario.
#[tokio::test]
async fn a_background_session_skips_ndw4_once_ndw4_refused_the_login() -> TestResult {
    let (address, handle, counts) = fixture(Ndw4Header::Keenetic52, |options| {
        options.ndw4_account = Ndw4Account::Legacy;
    })
    .await?;
    let credentials = Credentials::new("admin".to_owned(), SecretString::from("admin".to_owned()));
    let options =
        RciClientOptions::default().with_outbound(OutboundPolicy::default().with_loopback(true));
    let client =
        RciClient::connect_with(format!("http://{address}").parse()?, credentials, options).await?;
    let path = RciPath::from_segments(["tools", "ping"])?;
    drop(client.get(&path, &()).await?);

    let started = client.start(path, &json!({})).await;

    assert!(started.is_ok(), "{started:?}");
    assert_eq!(counts.refused_logins.load(Ordering::SeqCst), 1);
    assert_eq!(counts.ndw2_posts.load(Ordering::SeqCst), 2);
    handle.shutdown().await?;
    Ok(())
}
