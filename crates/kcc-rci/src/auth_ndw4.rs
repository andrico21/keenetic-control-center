//! Three-phase ndw4 mutual authentication over header-carried replies.

use alloc::sync::Arc;
use core::fmt;

use base64::{Engine as _, engine::general_purpose::STANDARD};
use reqwest::{Client, Method, Response, StatusCode, header};
use serde::Serialize;
use subtle::ConstantTimeEq as _;
use tokio::sync::Mutex;

use crate::{
    AuthError, LocalCause, RciError, TransportCause,
    auth::{Credentials, Ndw4Challenge},
    ndw4_keys::{Keys, Parameters},
    ndw4_reply::{Caps, Reply},
    session::{Session, journal::Journal, parse_set_cookie, send::send},
};

/// One cached parameter set; its manager binds the router, login, and password.
#[derive(Debug, Default)]
pub(crate) struct Cache(Mutex<Option<(Parameters, Arc<Keys>)>>);

/// Borrowed transport and identity for an exchange.
pub(crate) struct Exchange<'session> {
    /// Redirect-disabled manager client.
    pub client: &'session Client,
    /// Validated router origin.
    pub origin: &'session str,
    /// Immutable manager credentials.
    pub credentials: &'session Credentials,
    /// Local Argon2 ceilings.
    pub caps: Caps,
    /// Keys bound to this manager's router and credentials.
    pub cache: &'session Cache,
    /// Log identity of the manager.
    pub journal: &'session Journal,
}

impl fmt::Debug for Exchange<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self {
            client: _,
            origin: _,
            credentials: _,
            caps,
            cache: _,
            journal: _,
        } = self;
        f.debug_struct("Exchange")
            .field("caps", caps)
            .finish_non_exhaustive()
    }
}

/// Every phase has a login and nonce; proof fields are mutually exclusive on the wire.
#[derive(Serialize)]
struct Phase<'value> {
    /// Account name.
    login: &'value str,
    /// Client or combined nonce.
    nonce: &'value str,
    /// Client proof in phase two.
    #[serde(skip_serializing_if = "Option::is_none")]
    proof: Option<&'value str>,
    /// Signature confirmation in phase three.
    #[serde(rename = "signature-proof", skip_serializing_if = "Option::is_none")]
    signature_proof: Option<&'value str>,
}

/// Whether `endpoint` is a path on the router's own origin.
///
/// It holds printable ASCII only, one leading slash, no backslash, fragment, query, encoded slash
/// or backslash, and no dot segment written plainly or percent-encoded. The URL it forms must keep
/// exactly this path, so no parser normalisation can move the request.
fn stays_on_origin(origin: &str, endpoint: &str) -> bool {
    endpoint.bytes().all(|byte| byte.is_ascii_graphic())
        && endpoint.starts_with('/')
        && !endpoint.starts_with("//")
        && !endpoint.contains(['\\', '#', '?'])
        && !endpoint.split('/').any(|segment| {
            matches!(
                segment.to_ascii_lowercase().replace("%2e", ".").as_str(),
                "." | ".."
            )
        })
        && !endpoint.to_ascii_lowercase().contains("%2f")
        && !endpoint.to_ascii_lowercase().contains("%5c")
        && reqwest::Url::parse(&format!("{origin}{endpoint}"))
            .is_ok_and(|url| url.path() == endpoint)
}

impl Exchange<'_> {
    /// Authenticates, verifying the server before sending the final confirmation.
    ///
    /// # Errors
    /// Returns typed rejection, cost, signature, or transport errors.
    // NOT cancel-safe: cancellation may leave a remote handshake; no local session is published until verified.
    pub(crate) async fn authenticate(
        &self,
        challenge: &Ndw4Challenge,
        initial: &Response,
    ) -> Result<Session, RciError> {
        if !stays_on_origin(self.origin, &challenge.endpoint) {
            return Err(RciError::Auth(AuthError::Rejected));
        }
        let url = format!("{}{}", self.origin, challenge.endpoint);
        let mut pending = parse_set_cookie(initial.headers(), None)?.map(Session::from);
        let mut nonce_bytes = [0_u8; 16];
        getrandom::fill(&mut nonce_bytes)
            .map_err(|_error| RciError::Transport(TransportCause::Local(LocalCause::Random)))?;
        let client_nonce = STANDARD.encode(nonce_bytes);
        let login = self.credentials.login.as_str();
        let first = self
            .post(
                &url,
                &Phase {
                    login,
                    nonce: &client_nonce,
                    proof: None,
                    signature_proof: None,
                },
                &mut pending,
            )
            .await?;
        let parsed = Reply::decode(first.headers())?.challenge(login, &client_nonce, self.caps)?;
        let keys = {
            let mut cached = self.cache.0.lock().await;
            let keys = match cached.as_ref() {
                Some((parameters, keys)) if *parameters == parsed.parameters => Arc::clone(keys),
                Some(_) | None => {
                    let derived =
                        Arc::new(Keys::derive(self.credentials, parsed.parameters).await?);
                    *cached = Some((parsed.parameters, Arc::clone(&derived)));
                    derived
                }
            };
            drop(cached);
            keys
        };
        let proof = keys.proof(&parsed.message)?;
        let second = self
            .post(
                &url,
                &Phase {
                    login,
                    nonce: &parsed.nonce,
                    proof: Some(&proof),
                    signature_proof: None,
                },
                &mut pending,
            )
            .await?;
        let signature = Reply::decode(second.headers())?.signature()?;
        let decoded = STANDARD
            .decode(&signature)
            .map_err(|_error| RciError::Auth(AuthError::ServerSignatureMismatch))?;
        let expected = keys.signature(&parsed.message)?;
        if !bool::from(expected.as_slice().ct_eq(&decoded)) {
            return Err(RciError::Auth(AuthError::ServerSignatureMismatch));
        }
        let confirmation = keys.proof(&format!("{};signature4={signature}", parsed.message))?;
        let third = self
            .post(
                &url,
                &Phase {
                    login,
                    nonce: &parsed.nonce,
                    proof: None,
                    signature_proof: Some(&confirmation),
                },
                &mut pending,
            )
            .await?;
        if third.headers().contains_key("x-ndm-data") {
            drop(Reply::decode(third.headers())?);
        }
        if third.status() != StatusCode::OK {
            return Err(RciError::Auth(AuthError::Rejected));
        }
        let mut session = pending.ok_or(RciError::Auth(AuthError::Rejected))?;
        let check = send(
            self.client
                .get(format!("{}/auth", self.origin))
                .header(header::COOKIE, session.header_value()?),
            &self.journal.label(&Method::GET, "/auth"),
        )
        .await?;
        if check.status() != StatusCode::OK {
            return Err(RciError::Auth(AuthError::Rejected));
        }
        session.refresh_from_headers(check.headers())?;
        Ok(session)
    }

    /// Sends one phase and carries forward any refreshed session cookie.
    ///
    /// # Errors
    /// Returns transport or malformed-cookie errors.
    // NOT cancel-safe: a phase may be processed before cancellation.
    async fn post(
        &self,
        url: &str,
        phase: &Phase<'_>,
        pending: &mut Option<Session>,
    ) -> Result<Response, RciError> {
        let mut request = self.client.post(url).json(phase);
        if let Some(session) = pending.as_ref() {
            request = request.header(header::COOKIE, session.header_value()?);
        }
        let endpoint = url.strip_prefix(self.origin).unwrap_or_default();
        let response = send(request, &self.journal.label(&Method::POST, endpoint)).await?;
        match pending {
            Some(session) => session.refresh_from_headers(response.headers())?,
            None => *pending = parse_set_cookie(response.headers(), None)?.map(Session::from),
        }
        Ok(response)
    }
}

#[cfg(test)]
#[expect(
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
mod tests {
    use super::stays_on_origin;

    /// Bytes a header can hardly carry (CR, LF, NUL) or a parser silently drops are refused.
    #[test]
    fn endpoints_with_control_or_non_ascii_bytes_are_refused() {
        for endpoint in [
            "/a/.\r./b",
            "/a/.\n./b",
            "/a/.\t./b",
            "/a\0b",
            "/a b",
            "/\u{ff0e}",
            "/\u{e9}",
        ] {
            assert!(
                !stays_on_origin("http://192.0.2.1", endpoint),
                "{endpoint:?}"
            );
        }
        assert!(stays_on_origin("http://192.0.2.1:8080", "/auth/x-1_2"));
    }
}
