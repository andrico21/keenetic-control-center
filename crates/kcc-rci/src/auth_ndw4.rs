//! Three-phase ndw4 mutual authentication over header-carried replies.

use alloc::sync::Arc;
use core::{
    fmt,
    sync::atomic::{AtomicBool, Ordering},
};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use reqwest::{Client, Method, Response, StatusCode, header};
use serde::Serialize;
use subtle::ConstantTimeEq as _;
use tokio::sync::Mutex;

use crate::{
    AuthError, LocalCause, RciError, TransportCause,
    auth::{Credentials, Ndw4Challenge},
    ndw4_endpoint::stays_on_origin,
    ndw4_failure::{Failure, Fault, Stage, set_cookie_count},
    ndw4_keys::{Keys, Parameters},
    ndw4_reply::{Caps, Reply},
    session::{Session, journal::Journal, parse_set_cookie, send::send},
};

/// What the router taught the ndw4 sign-in of one router, login and password: a manager binds
/// them, and its background sessions share it.
#[derive(Debug, Default)]
pub(crate) struct Cache {
    /// The keys of one parameter set.
    keys: Mutex<Option<(Parameters, Arc<Keys>)>>,
    /// Whether the router refused the login at the first phase.
    login_refused: AtomicBool,
}

impl Cache {
    /// Whether the router refused the login at the first phase, so automatic selection skips ndw4.
    pub(crate) fn login_refused(&self) -> bool {
        self.login_refused.load(Ordering::Relaxed)
    }

    /// Records whether the router refuses the login at the first phase.
    pub(crate) fn set_login_refused(&self, refused: bool) {
        self.login_refused.store(refused, Ordering::Relaxed);
    }
}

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

/// The signature in the router's answer to the proof, once it matches the one the password yields.
///
/// # Errors
/// Returns the unreadable, absent or mismatching signature.
fn verified_signature(keys: &Keys, message: &str, answer: &Response) -> Result<String, Failure> {
    let signature = Reply::decode(answer.headers())
        .and_then(Reply::signature)
        .map_err(|fault| Failure::answered(Stage::Proof, answer, fault))?;
    let decoded = STANDARD
        .decode(&signature)
        .map_err(|_error| Failure::answered(Stage::Proof, answer, Fault::SignatureEncoding))?;
    let expected = keys
        .signature(message)
        .map_err(|error| Failure::raised(Stage::Proof, error))?;
    if !bool::from(expected.as_slice().ct_eq(&decoded)) {
        return Err(Failure::answered(
            Stage::Proof,
            answer,
            Fault::SignatureMismatch,
        ));
    }
    Ok(signature)
}

impl Exchange<'_> {
    /// Logs `failure` of the exchange that `initial` challenged once, as the step that failed, its
    /// status and its class, and returns the error the sign-in ends with.
    pub(crate) fn failed(&self, failure: Failure, initial: &Response) -> RciError {
        self.journal
            .ndw4_failed(&failure, set_cookie_count(initial.headers()));
        failure.into_error()
    }

    /// Authenticates: runs the three phases, verifying the server before sending the final
    /// confirmation, and the session check.
    ///
    /// # Errors
    /// Returns the step that ended the exchange and why; the caller passes it to [`Self::failed`]
    /// unless it signs in otherwise after a refused login ([`Failure::login_refused`]).
    // NOT cancel-safe: cancellation may leave a remote handshake; no local session is published until verified.
    pub(crate) async fn authenticate(
        &self,
        challenge: &Ndw4Challenge,
        initial: &Response,
    ) -> Result<Session, Failure> {
        if !stays_on_origin(self.origin, &challenge.endpoint) {
            return Err(Failure::unanswered(
                Stage::Challenge,
                Fault::EndpointRefused,
            ));
        }
        let url = format!("{}{}", self.origin, challenge.endpoint);
        let mut pending = parse_set_cookie(initial.headers(), None)
            .map_err(|error| Failure::unanswered(Stage::Challenge, Fault::Cookie(error)))?
            .map(Session::from);
        let mut nonce_bytes = [0_u8; 16];
        getrandom::fill(&mut nonce_bytes).map_err(|_error| {
            Failure::raised(
                Stage::Challenge,
                RciError::Transport(TransportCause::Local(LocalCause::Random)),
            )
        })?;
        let client_nonce = STANDARD.encode(nonce_bytes);
        let login = self.credentials.login.as_str();
        let first = self
            .post(
                Stage::Challenge,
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
        let parsed = Reply::decode(first.headers())
            .and_then(|reply| reply.challenge(login, &client_nonce, self.caps))
            .map_err(|fault| Failure::answered(Stage::Challenge, &first, fault))?;
        let keys = self
            .keys(parsed.parameters)
            .await
            .map_err(|error| Failure::raised(Stage::Proof, error))?;
        let proof = keys
            .proof(&parsed.message)
            .map_err(|error| Failure::raised(Stage::Proof, error))?;
        let second = self
            .post(
                Stage::Proof,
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
        let signature = verified_signature(&keys, &parsed.message, &second)?;
        let confirmation = keys
            .proof(&format!("{};signature4={signature}", parsed.message))
            .map_err(|error| Failure::raised(Stage::Confirmation, error))?;
        let third = self
            .post(
                Stage::Confirmation,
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
            drop(
                Reply::decode(third.headers())
                    .map_err(|fault| Failure::answered(Stage::Confirmation, &third, fault))?,
            );
        }
        if third.status() != StatusCode::OK {
            return Err(Failure::answered(
                Stage::Confirmation,
                &third,
                Fault::Status,
            ));
        }
        self.check(pending).await
    }

    /// Proves the session the three phases produced with a `GET /auth`.
    ///
    /// # Errors
    /// Returns the check's failure: no cookie, no answer or a status other than 200.
    // NOT cancel-safe: see `authenticate`.
    async fn check(&self, pending: Option<Session>) -> Result<Session, Failure> {
        let cookie_fault = |error| Failure::unanswered(Stage::SessionCheck, Fault::Cookie(error));
        let mut session =
            pending.ok_or_else(|| cookie_fault(RciError::Auth(AuthError::Rejected)))?;
        let check = send(
            self.client.get(format!("{}/auth", self.origin)).header(
                header::COOKIE,
                session.header_value().map_err(cookie_fault)?,
            ),
            &self.journal.label(&Method::GET, "/auth"),
        )
        .await
        .map_err(|error| Failure::raised(Stage::SessionCheck, error))?;
        if check.status() != StatusCode::OK {
            return Err(Failure::answered(
                Stage::SessionCheck,
                &check,
                Fault::Status,
            ));
        }
        session
            .refresh_from_headers(check.headers())
            .map_err(|error| {
                Failure::answered(Stage::SessionCheck, &check, Fault::Cookie(error))
            })?;
        Ok(session)
    }

    /// The keys for `parameters`: the cached ones when they were derived from the same, else new.
    ///
    /// # Errors
    /// Returns the derivation's error.
    // cancel-safe: the cache is replaced only after a derivation completed.
    async fn keys(&self, parameters: Parameters) -> Result<Arc<Keys>, RciError> {
        let mut cached = self.cache.keys.lock().await;
        let keys = match cached.as_ref() {
            Some((held, keys)) if *held == parameters => Arc::clone(keys),
            Some(_) | None => {
                let derived = Arc::new(Keys::derive(self.credentials, parameters).await?);
                *cached = Some((parameters, Arc::clone(&derived)));
                derived
            }
        };
        drop(cached);
        Ok(keys)
    }

    /// Sends one phase and carries forward any refreshed session cookie.
    ///
    /// # Errors
    /// Returns the request that got no answer or a cookie that cannot be used.
    // NOT cancel-safe: a phase may be processed before cancellation.
    async fn post(
        &self,
        stage: Stage,
        url: &str,
        phase: &Phase<'_>,
        pending: &mut Option<Session>,
    ) -> Result<Response, Failure> {
        let mut request = self.client.post(url).json(phase);
        if let Some(session) = pending.as_ref() {
            request = request.header(
                header::COOKIE,
                session
                    .header_value()
                    .map_err(|error| Failure::unanswered(stage, Fault::Cookie(error)))?,
            );
        }
        let endpoint = url.strip_prefix(self.origin).unwrap_or_default();
        let response = send(request, &self.journal.label(&Method::POST, endpoint))
            .await
            .map_err(|error| Failure::raised(stage, error))?;
        match pending {
            Some(session) => session.refresh_from_headers(response.headers()),
            None => parse_set_cookie(response.headers(), None).map(|cookie| {
                *pending = cookie.map(Session::from);
            }),
        }
        .map_err(|error| Failure::answered(stage, &response, Fault::Cookie(error)))?;
        Ok(response)
    }
}
