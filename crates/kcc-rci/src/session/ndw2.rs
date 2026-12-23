//! The ndw2 sign-in: the password hash that answers the router's `x-ndw2-interactive` challenge.

use reqwest::{
    Method, StatusCode,
    header::{self, HeaderMap},
};
use secrecy::ExposeSecret as _;
use serde::Serialize;
use zeroize::Zeroizing;

use super::{Manager, lock, offered, parse_set_cookie, send};
use crate::{
    AuthError, LocalCause, RciError, TransportCause,
    auth::{Ndw2Challenge, ndw2_response},
    observe::LoginScheme,
};

/// Borrowed ndw2 login payload.
#[derive(Serialize)]
struct LoginBody<'value> {
    /// Account login.
    login: &'value str,
    /// Zeroizing response digest.
    password: &'value str,
}

/// Signs in with ndw2 on a fresh challenge: the router refused the login at ndw4's first
/// phase, which spends the session of the challenge that phase answered.
///
/// # Errors
///
/// Returns an answer other than 401, [`AuthError::Unsupported`] when it offers no ndw2, or the
/// ndw2 sign-in's failure.
// NOT cancel-safe: see `Manager::authenticate`.
pub(super) async fn sign_in_on_a_fresh_challenge(
    manager: &Manager,
) -> Result<LoginScheme, RciError> {
    let fresh = manager.get_auth().await?;
    if fresh.status() != StatusCode::UNAUTHORIZED {
        return Err(RciError::Http {
            status: fresh.status().as_u16(),
        });
    }
    let authenticate = offered(&fresh)?;
    let challenge = authenticate
        .ndw2()
        .ok_or(RciError::Auth(AuthError::Unsupported))?;
    sign_in(manager, challenge, fresh.headers()).await
}

/// Answers the ndw2 `challenge` whose session cookie the challenge's answer `headers` set.
///
/// # Errors
///
/// Returns a missing or mismatching session cookie or a refused login as
/// [`AuthError::Rejected`], or the password POST's failure.
// NOT cancel-safe: see `Manager::authenticate`.
pub(super) async fn sign_in(
    manager: &Manager,
    challenge: &Ndw2Challenge,
    headers: &HeaderMap,
) -> Result<LoginScheme, RciError> {
    let pending = parse_set_cookie(headers, Some(&challenge.session_cookie))?
        .ok_or(RciError::Auth(AuthError::Rejected))?;
    if pending.cookie_value.expose_secret() != challenge.session_id {
        return Err(RciError::Auth(AuthError::Rejected));
    }

    let response_hash = ndw2_response(&manager.credentials, &challenge.realm, &challenge.challenge);
    let body = Zeroizing::new(
        serde_json::to_string(&LoginBody {
            login: &manager.credentials.login,
            password: &response_hash,
        })
        .map_err(|_error| RciError::Transport(TransportCause::Local(LocalCause::Serialize)))?,
    );
    let request = manager
        .client
        .post(manager.url("/auth"))
        .header(header::COOKIE, pending.header_value()?)
        .header(header::CONTENT_TYPE, "application/json")
        .body(body.to_string());
    let login_response =
        send::send(request, &manager.journal.label(&Method::POST, "/auth")).await?;
    if login_response.status() == StatusCode::UNAUTHORIZED {
        return Err(RciError::Auth(AuthError::Rejected));
    }
    if !login_response.status().is_success() {
        return Err(RciError::Http {
            status: login_response.status().as_u16(),
        });
    }
    *lock(&manager.session) = Some(pending.into());
    Ok(LoginScheme::Ndw2)
}
