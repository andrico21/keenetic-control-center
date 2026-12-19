//! Authentication against a hostile or changed router: the ndw4 endpoint guard and key
//! cache, and the digest scheme-name and `qop` checks.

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

#[path = "support/auth_server.rs"]
mod auth_server;
#[path = "support/ndw4_rotating.rs"]
mod ndw4_rotating;

use core::{error::Error, net::SocketAddr};

use auth_server::{Recorder, Script, Seen};
use kcc_rci::{
    AuthError, OutboundPolicy, RciError,
    auth::Credentials,
    auth_options::{Mode, Options},
    session::Manager,
};
use kcc_testkit::outbound::{connect_manager, connect_manager_with_options};
use ndw4_rotating::Rotating;
use reqwest::{Method, StatusCode};
use secrecy::SecretString;

/// Fallible integration-test result.
type TestResult = Result<(), Box<dyn Error + Send + Sync>>;

/// The dummy identity both scripted routers accept.
fn credentials() -> Credentials {
    Credentials::new("admin".to_owned(), SecretString::from("admin".to_owned()))
}

/// A password-session manager for one loopback router.
async fn manager(address: SocketAddr) -> Result<Manager, Box<dyn Error + Send + Sync>> {
    Ok(connect_manager(
        format!("http://{address}").parse()?,
        credentials(),
        &OutboundPolicy::default().with_loopback(true),
    )
    .await?)
}

/// A digest-proxy manager for one loopback router.
async fn digest_manager(address: SocketAddr) -> Result<Manager, Box<dyn Error + Send + Sync>> {
    let mut options = Options::default();
    options.mode = Mode::DigestProxy;
    Ok(connect_manager_with_options(
        (
            format!("http://{address}").parse()?,
            &OutboundPolicy::default().with_loopback(true),
        ),
        Some(credentials()),
        options,
    )
    .await?)
}

/// Methods and paths only, for request-sequence assertions.
fn lines(requests: &[Seen]) -> Vec<(Method, String)> {
    requests
        .iter()
        .map(|(method, path, _authorization)| (method.clone(), path.clone()))
        .collect()
}

/// An endpoint off the router's origin path is refused before any phase is posted.
///
/// That is an absolute URL (any scheme, another host, userinfo), a network-path reference, a
/// path with a dot segment (plain, percent-encoded, or hidden by a TAB), a backslash, a
/// fragment, a query, an encoded slash or backslash, a space, or an empty
/// endpoint (typed, fails closed); an endpoint that only holds an escaped percent sign or an
/// escaped control byte stays literal and is posted to (the recorder sees it).
// NOT cancel-safe: owns a local router per table row.
#[tokio::test]
async fn ndw4_endpoint_guard_refuses_before_sending() -> TestResult {
    let probe = (Method::GET, "/auth".to_owned());
    for endpoint in [
        "//evil/x",
        "/a\\b",
        "/a#b",
        "http://evil.example/auth",
        "https://user@evil.example/x",
        "ftp://evil.example/x",
        "javascript:alert",
        "user@evil.example/x",
        "auth",
        "/..",
        "/a/../b",
        "/a/%2e%2E/b",
        "/a/./b",
        "/a/.\t./b",
        "/a b",
        "/a/%2f../b",
        "/a%5cb",
        "/a?b=c",
        "",
    ] {
        let router = Recorder::spawn(Script::Ndw4Endpoint(endpoint)).await?;

        let result = manager(router.address()).await?.ensure_session().await;

        assert!(
            matches!(result, Err(RciError::Auth(AuthError::Rejected))),
            "{endpoint} must be rejected"
        );
        assert_eq!(lines(&router.requests()), vec![probe.clone()], "{endpoint}");
    }
    for endpoint in ["/auth/elsewhere", "/a/%09b", "/a/%252e%252e/b"] {
        let router = Recorder::spawn(Script::Ndw4Endpoint(endpoint)).await?;
        let _refused = manager(router.address()).await?.ensure_session().await;
        assert_eq!(
            lines(&router.requests()),
            vec![probe.clone(), (Method::POST, endpoint.to_owned())],
            "{endpoint}"
        );
    }
    Ok(())
}

/// When the router changes its KDF parameters between logins, the second login
/// derives fresh keys and succeeds; reused keys would produce a proof the router refuses.
// NOT cancel-safe: owns a local router through both logins.
#[tokio::test]
async fn ndw4_key_cache_rederives_after_parameter_change() -> TestResult {
    let router = Rotating::spawn().await?;
    let manager = manager(router.address()).await?;

    manager.ensure_session().await?;
    assert!(
        manager.session().is_some(),
        "first login installs a session"
    );
    manager.logout().await;
    assert!(manager.session().is_none(), "logout clears the session");
    let second = manager.ensure_session().await;

    assert!(
        second.is_ok(),
        "login after the iteration change must succeed"
    );
    assert!(
        manager.session().is_some(),
        "second login installs a session"
    );
    Ok(())
}

/// The digest challenge must be named Digest and offer `qop=auth`.
// NOT cancel-safe: owns a local router per table row.
#[tokio::test]
async fn digest_requires_scheme_name_and_auth_qop() -> TestResult {
    let refused = [
        "Foo qop=\"auth\", realm=\"proxy\", nonce=\"abc\"",
        "Digest qop=\"auth-int\", realm=\"proxy\", nonce=\"abc\"",
    ];
    for challenge in refused {
        let router = Recorder::spawn(Script::Digest(challenge)).await?;

        let result = digest_manager(router.address())
            .await?
            .get("/rci/show/version")
            .await;

        assert!(
            matches!(result, Err(RciError::Auth(AuthError::Unsupported))),
            "{challenge} must be unsupported"
        );
        assert_eq!(
            router.requests().len(),
            1,
            "{challenge} must not be answered"
        );
    }
    let router = Recorder::spawn(Script::Digest(
        "Digest qop=\"auth,auth-int\", realm=\"proxy\", nonce=\"abc\"",
    ))
    .await?;

    let response = digest_manager(router.address())
        .await?
        .get("/rci/show/version")
        .await?;

    assert_eq!(response.status(), StatusCode::OK);
    let requests = router.requests();
    assert_eq!(requests.len(), 2, "one challenge, one signed replay");
    assert!(
        requests
            .last()
            .and_then(|(_method, _path, authorization)| authorization.as_deref())
            .is_some_and(|value| value.starts_with("Digest ") && value.contains(" qop=auth,")),
        "the replay is signed with qop=auth"
    );
    Ok(())
}
